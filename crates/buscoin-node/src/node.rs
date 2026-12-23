use crate::mempool::{Mempool, MempoolError};
use crate::miner::mine_parallel;
use crate::p2p::noise::{accept_noise, connect_noise, generate_static_keypair, NoiseTransport};
use crate::p2p::peer::{
    perform_hello_handshake, spawn_peer_io, HandshakeError, LocalHello, PeerHello, PeerId,
    BAN_THRESHOLD, HANDSHAKE_TIMEOUT, PENALTY_INVALID_BLOCK, PENALTY_INVALID_TX, PENALTY_MALFORMED,
};
use crate::p2p::protocol::NetMessage;
use buscoin_core::consensus::{validate_block_structure, ConsensusError};
use buscoin_core::params::{CHAIN_ID, MAX_TXS_PER_BLOCK, PROTOCOL_VERSION};
use buscoin_core::pow::meets_target;
use buscoin_core::types::{AccountState, Address, Block, BlockHeader, Hash, Transaction};
use buscoin_storage::{ChainStore, StorageError, SubmitOutcome};
use rand::RngCore;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

const SEEN_CAP: usize = 10_000;
const ORPHAN_CAP: usize = 64;
const MAX_HEADERS_PER_MSG: usize = 2_000;
const GET_BLOCKS_CHUNK: usize = 64;
const BAN_DURATION: Duration = Duration::from_secs(300);
const MAX_OUTBOUND_QUEUE: usize = 256;
const ACTOR_QUEUE_CAP: usize = 1_024;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub db_path: std::path::PathBuf,
    pub listen_addr: SocketAddr,
    pub mine: bool,
    pub miner_pubkey: Address,
    pub miner_threads: usize,
}

#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub genesis_hash: Hash,
    pub tip_hash: Hash,
    pub height: u64,
    pub state_root: Hash,
    pub tip_work: [u8; 32],
    pub target: [u8; 32],
    pub emitted_supply: u64,
    pub mempool_len: usize,
    pub peer_count: usize,
    pub orphan_count: usize,
    pub total_supply: u64,
}

#[derive(Clone, Debug)]
pub struct AccountInfo {
    pub address: Address,
    pub confirmed_balance: u64,
    pub confirmed_nonce: u64,
    pub next_pending_nonce: u64,
    pub pending_outgoing_total: u64,
}

#[derive(Debug)]
pub enum NodeError {
    Storage(StorageError),
    Consensus(ConsensusError),
    Mempool(MempoolError),
    Network(String),
    ActorClosed,
    MineCancelled,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage error: {e}"),
            Self::Consensus(e) => write!(f, "consensus error: {e}"),
            Self::Mempool(e) => write!(f, "mempool error: {e}"),
            Self::Network(e) => write!(f, "network error: {e}"),
            Self::ActorClosed => write!(f, "node actor closed"),
            Self::MineCancelled => write!(f, "mining cancelled"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<StorageError> for NodeError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

impl From<ConsensusError> for NodeError {
    fn from(e: ConsensusError) -> Self {
        Self::Consensus(e)
    }
}

impl From<MempoolError> for NodeError {
    fn from(e: MempoolError) -> Self {
        Self::Mempool(e)
    }
}

pub enum ActorMsg {
    AcceptInbound {
        stream: TcpStream,
        remote_addr: SocketAddr,
    },
    ConnectPeer {
        addr: SocketAddr,
        reply: oneshot::Sender<Result<(), NodeError>>,
    },
    DisconnectPeer {
        addr: SocketAddr,
        reply: oneshot::Sender<usize>,
    },
    PeerConnected {
        remote_addr: SocketAddr,
        hello: PeerHello,
        remote_static: [u8; 32],
        transport: NoiseTransport,
        reply: Option<oneshot::Sender<Result<(), NodeError>>>,
    },
    PeerDisconnected {
        peer_id: PeerId,
    },
    PeerDecodeError {
        peer_id: PeerId,
        reason: String,
    },
    PeerMessage {
        peer_id: PeerId,
        msg: NetMessage,
    },
    SubmitTx {
        tx: Transaction,
        reply: oneshot::Sender<Result<Hash, NodeError>>,
    },
    MineOneBlock {
        miner_pubkey: Address,
        reply: oneshot::Sender<Result<Hash, NodeError>>,
    },
    BlockMined {
        block: Option<Block>,
    },
    GetStatus {
        reply: oneshot::Sender<Result<NodeStatus, NodeError>>,
    },
    GetAccount {
        addr: Address,
        reply: oneshot::Sender<Result<AccountState, NodeError>>,
    },
    GetAccountInfo {
        addr: Address,
        reply: oneshot::Sender<Result<AccountInfo, NodeError>>,
    },
    GetBlock {
        hash: Hash,
        reply: oneshot::Sender<Result<Option<Block>, NodeError>>,
    },
    GetBlockByHeight {
        height: u64,
        reply: oneshot::Sender<Result<Option<Block>, NodeError>>,
    },
    GetTipHeader {
        reply: oneshot::Sender<Result<BlockHeader, NodeError>>,
    },
    IsBanned {
        ip: IpAddr,
        reply: oneshot::Sender<bool>,
    },
    Shutdown,
}

#[derive(Clone)]
pub struct NodeHandle {
    tx: mpsc::Sender<ActorMsg>,
    pub listen_addr: SocketAddr,
    pub node_nonce: u64,
}

impl NodeHandle {
    pub async fn spawn(config: NodeConfig) -> Result<Self, NodeError> {
        let store = ChainStore::open(&config.db_path)?;
        store.ensure_default_genesis()?;

        let listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| NodeError::Network(e.to_string()))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| NodeError::Network(e.to_string()))?;

        let node_nonce = rand::rngs::OsRng.next_u64();
        let noise_kp = generate_static_keypair()
            .map_err(|e| NodeError::Network(format!("noise keygen failed: {e}")))?;
        let (tx, rx) = mpsc::channel(ACTOR_QUEUE_CAP);

        let mut actor = ChainActor::new(
            store,
            listen_addr,
            node_nonce,
            noise_kp.private,
            config.mine,
            config.miner_pubkey,
            config.miner_threads.max(1),
            tx.clone(),
        );

        // Spawn TCP listener forwarding inbound sockets to the single actor.
        let accept_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote_addr)) => {
                        if accept_tx
                            .send(ActorMsg::AcceptInbound {
                                stream,
                                remote_addr,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });

        tokio::spawn(async move {
            actor.run(rx).await;
        });

        Ok(Self {
            tx,
            listen_addr,
            node_nonce,
        })
    }

    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<(), NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::ConnectPeer { addr, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn disconnect_peer(&self, addr: SocketAddr) -> Result<usize, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::DisconnectPeer { addr, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn submit_tx(&self, tx: Transaction) -> Result<Hash, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::SubmitTx { tx, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn mine_one_block(&self, miner_pubkey: Address) -> Result<Hash, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::MineOneBlock {
                miner_pubkey,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn status(&self) -> Result<NodeStatus, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetStatus { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn tip_hash(&self) -> Result<Hash, NodeError> {
        Ok(self.status().await?.tip_hash)
    }

    pub async fn height(&self) -> Result<u64, NodeError> {
        Ok(self.status().await?.height)
    }

    pub async fn mempool_len(&self) -> Result<usize, NodeError> {
        Ok(self.status().await?.mempool_len)
    }

    pub async fn account(&self, addr: Address) -> Result<AccountState, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetAccount { addr, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn account_info(&self, addr: Address) -> Result<AccountInfo, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetAccountInfo { addr, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block(&self, hash: Hash) -> Result<Option<Block>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetBlock { hash, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetBlockByHeight { height, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn tip_header(&self) -> Result<BlockHeader, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetTipHeader { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn is_banned(&self, ip: IpAddr) -> Result<bool, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::IsBanned { ip, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(ActorMsg::Shutdown).await;
    }
}

struct BoundedSet<T> {
    set: HashSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: Eq + std::hash::Hash + Copy> BoundedSet<T> {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn contains(&self, val: &T) -> bool {
        self.set.contains(val)
    }

    fn insert(&mut self, val: T) -> bool {
        if self.set.contains(&val) {
            return false;
        }
        if self.cap == 0 {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(val);
        self.set.insert(val);
        true
    }
}

struct OrphanPool {
    by_hash: HashMap<Hash, (Block, Option<PeerId>)>,
    by_parent: HashMap<Hash, Vec<Hash>>,
    order: VecDeque<Hash>,
    cap: usize,
}

impl OrphanPool {
    fn new(cap: usize) -> Self {
        Self {
            by_hash: HashMap::new(),
            by_parent: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn len(&self) -> usize {
        self.by_hash.len()
    }

    fn insert(&mut self, block: Block, source: Option<PeerId>) {
        let hash = block.hash();
        if self.by_hash.contains_key(&hash) || self.cap == 0 {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(old_hash) = self.order.pop_front() {
                self.remove_entry(&old_hash);
            }
        }
        let parent = block.header.prev_hash;
        self.by_parent.entry(parent).or_default().push(hash);
        self.by_hash.insert(hash, (block, source));
        self.order.push_back(hash);
    }

    fn remove_entry(&mut self, hash: &Hash) {
        if let Some((blk, _)) = self.by_hash.remove(hash) {
            let parent = blk.header.prev_hash;
            if let Some(children) = self.by_parent.get_mut(&parent) {
                children.retain(|h| h != hash);
                if children.is_empty() {
                    self.by_parent.remove(&parent);
                }
            }
        }
    }

    fn take_children(&mut self, parent: &Hash) -> Vec<(Block, Option<PeerId>)> {
        let Some(child_hashes) = self.by_parent.remove(parent) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(child_hashes.len());
        for h in child_hashes {
            if let Some(entry) = self.by_hash.remove(&h) {
                self.order.retain(|x| *x != h);
                out.push(entry);
            }
        }
        out
    }
}

struct PeerEntry {
    remote_addr: SocketAddr,
    listen_addr: SocketAddr,
    #[allow(dead_code)]
    remote_static: [u8; 32],
    out_tx: mpsc::Sender<NetMessage>,
    disconnect_tx: watch::Sender<bool>,
    score: u32,
    #[allow(dead_code)]
    tip_height: u64,
    #[allow(dead_code)]
    tip_work: [u8; 32],
}

struct ChainActor {
    store: ChainStore,
    mempool: Mempool,
    peers: HashMap<PeerId, PeerEntry>,
    banned_ips: HashMap<IpAddr, Instant>,
    seen_blocks: BoundedSet<Hash>,
    seen_txs: BoundedSet<Hash>,
    orphans: OrphanPool,
    listen_addr: SocketAddr,
    node_nonce: u64,
    noise_private: Vec<u8>,
    mine_enabled: bool,
    miner_pubkey: Address,
    miner_threads: usize,
    miner_cancel: Arc<AtomicBool>,
    mining_in_flight: bool,
    next_peer_id: PeerId,
    self_tx: mpsc::Sender<ActorMsg>,
}

impl ChainActor {
    #[allow(clippy::too_many_arguments)]
    fn new(
        store: ChainStore,
        listen_addr: SocketAddr,
        node_nonce: u64,
        noise_private: Vec<u8>,
        mine_enabled: bool,
        miner_pubkey: Address,
        miner_threads: usize,
        self_tx: mpsc::Sender<ActorMsg>,
    ) -> Self {
        Self {
            store,
            mempool: Mempool::new(),
            peers: HashMap::new(),
            banned_ips: HashMap::new(),
            seen_blocks: BoundedSet::new(SEEN_CAP),
            seen_txs: BoundedSet::new(SEEN_CAP),
            orphans: OrphanPool::new(ORPHAN_CAP),
            listen_addr,
            node_nonce,
            noise_private,
            mine_enabled,
            miner_pubkey,
            miner_threads,
            miner_cancel: Arc::new(AtomicBool::new(false)),
            mining_in_flight: false,
            next_peer_id: 1,
            self_tx,
        }
    }

    async fn run(&mut self, mut rx: mpsc::Receiver<ActorMsg>) {
        if self.mine_enabled {
            self.maybe_start_mining();
        }

        while let Some(msg) = rx.recv().await {
            match msg {
                ActorMsg::AcceptInbound {
                    stream,
                    remote_addr,
                } => self.handle_accept_inbound(stream, remote_addr),
                ActorMsg::ConnectPeer { addr, reply } => self.handle_connect_peer(addr, reply),
                ActorMsg::DisconnectPeer { addr, reply } => {
                    let count = self.disconnect_matching_peers(addr);
                    let _ = reply.send(count);
                }
                ActorMsg::PeerConnected {
                    remote_addr,
                    hello,
                    remote_static,
                    transport,
                    reply,
                } => {
                    let res =
                        self.handle_peer_connected(remote_addr, hello, remote_static, transport);
                    if let Some(r) = reply {
                        let _ = r.send(res);
                    }
                }
                ActorMsg::PeerDisconnected { peer_id } => {
                    if self.peers.remove(&peer_id).is_some() {
                        tracing::debug!(peer_id, "peer disconnected");
                    }
                }
                ActorMsg::PeerDecodeError { peer_id, reason } => {
                    tracing::warn!(peer_id, %reason, "malformed P2P message");
                    self.penalize_peer(peer_id, PENALTY_MALFORMED);
                }
                ActorMsg::PeerMessage { peer_id, msg } => {
                    self.handle_peer_message(peer_id, msg);
                }
                ActorMsg::SubmitTx { tx, reply } => {
                    let res = self.process_tx(tx, None);
                    let _ = reply.send(res);
                }
                ActorMsg::MineOneBlock {
                    miner_pubkey,
                    reply,
                } => {
                    self.handle_mine_one_block(miner_pubkey, reply);
                }
                ActorMsg::BlockMined { block } => {
                    self.mining_in_flight = false;
                    if let Some(blk) = block {
                        let _ = self.process_block(blk, None);
                    }
                    if self.mine_enabled {
                        self.maybe_start_mining();
                    }
                }
                ActorMsg::GetStatus { reply } => {
                    let _ = reply.send(self.build_status());
                }
                ActorMsg::GetAccount { addr, reply } => {
                    let _ = reply.send(self.store.get_account(&addr).map_err(NodeError::from));
                }
                ActorMsg::GetAccountInfo { addr, reply } => {
                    let res = self.store.get_account(&addr).map(|acct| {
                        let (next_pending_nonce, pending_outgoing_total) =
                            self.mempool.pending_summary(&addr, acct.nonce);
                        AccountInfo {
                            address: addr,
                            confirmed_balance: acct.balance,
                            confirmed_nonce: acct.nonce,
                            next_pending_nonce,
                            pending_outgoing_total,
                        }
                    });
                    let _ = reply.send(res.map_err(NodeError::from));
                }
                ActorMsg::GetBlock { hash, reply } => {
                    let _ = reply.send(self.store.get_block(&hash).map_err(NodeError::from));
                }
                ActorMsg::GetBlockByHeight { height, reply } => {
                    let res = self
                        .store
                        .canonical_hash_at(height)
                        .and_then(|opt| match opt {
                            Some(h) => self.store.get_block(&h),
                            None => Ok(None),
                        });
                    let _ = reply.send(res.map_err(NodeError::from));
                }
                ActorMsg::GetTipHeader { reply } => {
                    let _ = reply.send(self.store.tip_header().map_err(NodeError::from));
                }
                ActorMsg::IsBanned { ip, reply } => {
                    let _ = reply.send(self.is_ip_banned(ip));
                }
                ActorMsg::Shutdown => {
                    self.miner_cancel.store(true, Ordering::Relaxed);
                    for entry in self.peers.values() {
                        let _ = entry.disconnect_tx.send(true);
                    }
                    self.peers.clear();
                    break;
                }
            }
        }
    }

    fn is_ip_banned(&mut self, ip: IpAddr) -> bool {
        if let Some(&until) = self.banned_ips.get(&ip) {
            if Instant::now() < until {
                return true;
            }
            self.banned_ips.remove(&ip);
        }
        false
    }

    fn local_hello(&self) -> Result<LocalHello, StorageError> {
        let genesis_hash = self.store.genesis_hash()?;
        let (_, tip_meta) = self.store.tip_meta()?;
        Ok(LocalHello {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            genesis_hash,
            tip_height: tip_meta.height,
            tip_work: tip_meta.cumulative_work,
            listen_port: self.listen_addr.port(),
            node_nonce: self.node_nonce,
        })
    }

    fn handle_accept_inbound(&mut self, stream: TcpStream, remote_addr: SocketAddr) {
        if self.is_ip_banned(remote_addr.ip()) {
            tracing::debug!(%remote_addr, "rejected inbound connection from banned IP");
            return;
        }
        let Ok(local) = self.local_hello() else {
            return;
        };
        let tx = self.self_tx.clone();
        let noise_priv = self.noise_private.clone();
        tokio::spawn(async move {
            let res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let (mut transport, remote_static) = accept_noise(stream, &noise_priv)
                    .await
                    .map_err(|e| e.to_string())?;
                let hello = perform_hello_handshake(&mut transport, &local)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>((transport, remote_static, hello))
            })
            .await;

            match res {
                Ok(Ok((transport, remote_static, hello))) => {
                    let _ = tx
                        .send(ActorMsg::PeerConnected {
                            remote_addr,
                            hello,
                            remote_static,
                            transport,
                            reply: None,
                        })
                        .await;
                }
                Ok(Err(err)) => {
                    tracing::debug!(%remote_addr, error = %err, "inbound Noise/Hello handshake failed");
                }
                Err(_) => {
                    tracing::debug!(%remote_addr, "inbound handshake timed out");
                }
            }
        });
    }

    fn handle_connect_peer(
        &mut self,
        addr: SocketAddr,
        reply: oneshot::Sender<Result<(), NodeError>>,
    ) {
        if self.is_ip_banned(addr.ip()) {
            let _ = reply.send(Err(NodeError::Network(format!(
                "IP {} is banned",
                addr.ip()
            ))));
            return;
        }
        let Ok(local) = self.local_hello() else {
            let _ = reply.send(Err(NodeError::Storage(StorageError::NotInitialized)));
            return;
        };
        let tx = self.self_tx.clone();
        let noise_priv = self.noise_private.clone();
        tokio::spawn(async move {
            let stream = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = reply.send(Err(NodeError::Network(e.to_string())));
                    return;
                }
            };
            let res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let (mut transport, remote_static) = connect_noise(stream, &noise_priv)
                    .await
                    .map_err(|e| e.to_string())?;
                let hello = perform_hello_handshake(&mut transport, &local)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>((transport, remote_static, hello))
            })
            .await;

            match res {
                Ok(Ok((transport, remote_static, hello))) => {
                    let _ = tx
                        .send(ActorMsg::PeerConnected {
                            remote_addr: addr,
                            hello,
                            remote_static,
                            transport,
                            reply: Some(reply),
                        })
                        .await;
                }
                Ok(Err(err)) => {
                    let _ = reply.send(Err(NodeError::Network(err)));
                }
                Err(_) => {
                    let _ =
                        reply.send(Err(NodeError::Network(HandshakeError::Timeout.to_string())));
                }
            }
        });
    }

    fn handle_peer_connected(
        &mut self,
        remote_addr: SocketAddr,
        hello: PeerHello,
        remote_static: [u8; 32],
        transport: NoiseTransport,
    ) -> Result<(), NodeError> {
        if self.is_ip_banned(remote_addr.ip()) {
            return Err(NodeError::Network("peer IP is banned".into()));
        }
        if hello.node_nonce == self.node_nonce {
            return Err(NodeError::Network("self-connection rejected".into()));
        }

        let peer_id = self.next_peer_id;
        self.next_peer_id += 1;

        let listen_addr = SocketAddr::new(remote_addr.ip(), hello.listen_port);
        let (out_tx, out_rx) = mpsc::channel(MAX_OUTBOUND_QUEUE);
        let (disconnect_tx, disconnect_rx) = watch::channel(false);

        spawn_peer_io(
            peer_id,
            remote_addr,
            transport,
            self.self_tx.clone(),
            out_rx,
            disconnect_rx,
        );

        let entry = PeerEntry {
            remote_addr,
            listen_addr,
            remote_static,
            out_tx,
            disconnect_tx,
            score: 0,
            tip_height: hello.tip_height,
            tip_work: hello.tip_work,
        };
        self.peers.insert(peer_id, entry);

        // Headers-first sync trigger when peer advertises strictly greater cumulative work.
        if let Ok((_, local_meta)) = self.store.tip_meta() {
            if hello.tip_work > local_meta.cumulative_work {
                if let Ok(locator) = self.store.build_block_locator() {
                    self.send_to(peer_id, NetMessage::GetHeaders { locator });
                }
            }
        }
        Ok(())
    }

    fn disconnect_matching_peers(&mut self, addr: SocketAddr) -> usize {
        let ids: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.remote_addr == addr || p.listen_addr == addr)
            .map(|(&id, _)| id)
            .collect();
        let count = ids.len();
        for id in ids {
            self.disconnect_peer_id(id);
        }
        count
    }

    fn disconnect_peer_id(&mut self, peer_id: PeerId) {
        if let Some(entry) = self.peers.remove(&peer_id) {
            let _ = entry.disconnect_tx.send(true);
        }
    }

    fn penalize_peer(&mut self, peer_id: PeerId, penalty: u32) {
        let should_ban = if let Some(entry) = self.peers.get_mut(&peer_id) {
            entry.score = entry.score.saturating_add(penalty);
            if entry.score >= BAN_THRESHOLD {
                Some(entry.remote_addr.ip())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ip) = should_ban {
            tracing::warn!(peer_id, %ip, "banning misbehaving peer");
            self.banned_ips.insert(ip, Instant::now() + BAN_DURATION);
            self.disconnect_peer_id(peer_id);
        }
    }

    fn send_to(&self, peer_id: PeerId, msg: NetMessage) {
        if let Some(entry) = self.peers.get(&peer_id) {
            let _ = entry.out_tx.try_send(msg);
        }
    }

    fn broadcast(&self, msg: NetMessage, except: Option<PeerId>) {
        for (&id, entry) in &self.peers {
            if Some(id) == except {
                continue;
            }
            let _ = entry.out_tx.try_send(msg.clone());
        }
    }

    fn handle_peer_message(&mut self, peer_id: PeerId, msg: NetMessage) {
        match msg {
            NetMessage::Hello { .. } => {
                self.penalize_peer(peer_id, PENALTY_MALFORMED);
            }
            NetMessage::Ping(nonce) => {
                self.send_to(peer_id, NetMessage::Pong(nonce));
            }
            NetMessage::Pong(_) => {}
            NetMessage::GetPeers => {
                let addrs: Vec<SocketAddr> = self
                    .peers
                    .iter()
                    .filter(|(&id, _)| id != peer_id)
                    .map(|(_, e)| e.listen_addr)
                    .collect();
                self.send_to(peer_id, NetMessage::Peers(addrs));
            }
            NetMessage::Peers(_) => {
                // Deliberately do not auto-dial discovered peers so topology stays explicit.
            }
            NetMessage::GetHeaders { locator } => {
                match self
                    .store
                    .headers_after_locator(&locator, MAX_HEADERS_PER_MSG)
                {
                    Ok(headers) => self.send_to(peer_id, NetMessage::Headers(headers)),
                    Err(err) => tracing::warn!(error = %err, "headers_after_locator failed"),
                }
            }
            NetMessage::Headers(headers) => {
                self.handle_headers(peer_id, headers);
            }
            NetMessage::GetBlocks(hashes) => {
                for hash in hashes.into_iter().take(GET_BLOCKS_CHUNK) {
                    if let Ok(Some(block)) = self.store.get_block(&hash) {
                        self.send_to(peer_id, NetMessage::Block(block));
                    }
                }
            }
            NetMessage::Block(block) => {
                let _ = self.process_block(block, Some(peer_id));
            }
            NetMessage::NewTx(tx) => {
                let _ = self.process_tx(tx, Some(peer_id));
            }
        }
    }

    fn handle_headers(&mut self, peer_id: PeerId, headers: Vec<BlockHeader>) {
        if headers.is_empty() {
            return;
        }
        if headers.len() > MAX_HEADERS_PER_MSG {
            self.penalize_peer(peer_id, PENALTY_INVALID_BLOCK);
            return;
        }

        // Verify linkage and PoW across the returned header batch.
        let mut prev_hash: Option<Hash> = None;
        let mut prev_height: Option<u64> = None;
        let mut needed = Vec::new();

        for hdr in &headers {
            if hdr.version != PROTOCOL_VERSION || !meets_target(&hdr.hash(), &hdr.target) {
                self.penalize_peer(peer_id, PENALTY_INVALID_BLOCK);
                return;
            }
            if let (Some(ph), Some(pheight)) = (prev_hash, prev_height) {
                if hdr.prev_hash != ph || hdr.height != pheight + 1 {
                    self.penalize_peer(peer_id, PENALTY_INVALID_BLOCK);
                    return;
                }
            }
            let h = hdr.hash();
            if !self.store.has_block(&h).unwrap_or(false) {
                needed.push(h);
            }
            prev_hash = Some(h);
            prev_height = Some(hdr.height);
        }

        for chunk in needed.chunks(GET_BLOCKS_CHUNK) {
            self.send_to(peer_id, NetMessage::GetBlocks(chunk.to_vec()));
        }
    }

    fn process_tx(&mut self, tx: Transaction, source: Option<PeerId>) -> Result<Hash, NodeError> {
        let tx_id = tx.tx_id();
        if source.is_some() && self.seen_txs.contains(&tx_id) {
            return Err(NodeError::Mempool(MempoolError::DuplicateTx));
        }

        match self.mempool.insert(tx.clone(), &self.store) {
            Ok(id) => {
                self.seen_txs.insert(id);
                self.broadcast(NetMessage::NewTx(tx), source);
                Ok(id)
            }
            Err(err) => {
                if let Some(pid) = source {
                    // Do not penalize benign duplicates or transient fee/balance races;
                    // penalize invalid signatures or zero-amount spam.
                    if matches!(
                        err,
                        MempoolError::InvalidSignature
                            | MempoolError::ZeroAmount
                            | MempoolError::TxTooLarge { .. }
                    ) {
                        self.penalize_peer(pid, PENALTY_INVALID_TX);
                    }
                }
                Err(NodeError::Mempool(err))
            }
        }
    }

    fn process_block(
        &mut self,
        block: Block,
        source: Option<PeerId>,
    ) -> Result<SubmitOutcome, NodeError> {
        let hash = block.hash();
        if source.is_some()
            && (self.seen_blocks.contains(&hash) || self.store.has_block(&hash).unwrap_or(false))
        {
            return Ok(SubmitOutcome::AlreadyKnown);
        }

        if let Err(err) = validate_block_structure(&block) {
            if let Some(pid) = source {
                self.penalize_peer(pid, PENALTY_INVALID_BLOCK);
            }
            return Err(NodeError::Consensus(err));
        }

        let now = unix_now();
        match self.store.submit_block(block.clone(), now) {
            Ok(outcome) => {
                self.seen_blocks.insert(hash);
                let advanced = matches!(
                    outcome,
                    SubmitOutcome::ExtendedCanonical { .. } | SubmitOutcome::Reorged { .. }
                );
                if advanced {
                    self.handle_canonical_advance(&outcome, &block, source);
                    self.drain_orphans(hash);
                }
                Ok(outcome)
            }
            Err(StorageError::UnknownParent) => {
                self.orphans.insert(block, source);
                if let Some(pid) = source {
                    if let Ok(locator) = self.store.build_block_locator() {
                        self.send_to(pid, NetMessage::GetHeaders { locator });
                    }
                }
                Ok(SubmitOutcome::AlreadyKnown)
            }
            Err(StorageError::Consensus(err)) => {
                if let Some(pid) = source {
                    self.penalize_peer(pid, PENALTY_INVALID_BLOCK);
                }
                Err(NodeError::Consensus(err))
            }
            Err(err) => Err(NodeError::Storage(err)),
        }
    }

    fn handle_canonical_advance(
        &mut self,
        outcome: &SubmitOutcome,
        block: &Block,
        source: Option<PeerId>,
    ) {
        let resurrected_candidates: Option<(Vec<Transaction>, HashSet<Hash>)> = match outcome {
            SubmitOutcome::Reorged {
                reverted_txs,
                applied_tx_ids,
                ..
            } => Some((
                reverted_txs.clone(),
                applied_tx_ids.iter().copied().collect(),
            )),
            _ => None,
        };

        self.mempool.on_chain_update(outcome, &self.store);

        // If a reorg resurrected orphaned transactions back into the mempool,
        // relay them so peers on the winning branch can include them.
        if let Some((reverted_txs, applied_set)) = resurrected_candidates {
            for tx in reverted_txs {
                let id = tx.tx_id();
                if !applied_set.contains(&id) && self.mempool.contains(&id) {
                    self.seen_txs.insert(id);
                    self.broadcast(NetMessage::NewTx(tx), None);
                }
            }
        }

        // Cancel active background miner so it restarts on the new tip.
        self.miner_cancel.store(true, Ordering::Relaxed);

        // Gossip the accepted block to all peers except its origin.
        self.broadcast(NetMessage::Block(block.clone()), source);
    }

    fn drain_orphans(&mut self, initial_parent: Hash) {
        let mut queue = VecDeque::new();
        queue.push_back(initial_parent);

        while let Some(parent_hash) = queue.pop_front() {
            let children = self.orphans.take_children(&parent_hash);
            for (child, child_src) in children {
                let child_hash = child.hash();
                if self.store.has_block(&child_hash).unwrap_or(false) {
                    continue;
                }
                let now = unix_now();
                match self.store.submit_block(child.clone(), now) {
                    Ok(outcome) => {
                        self.seen_blocks.insert(child_hash);
                        if matches!(
                            outcome,
                            SubmitOutcome::ExtendedCanonical { .. } | SubmitOutcome::Reorged { .. }
                        ) {
                            self.handle_canonical_advance(&outcome, &child, child_src);
                            queue.push_back(child_hash);
                        }
                    }
                    Err(StorageError::UnknownParent) => {
                        self.orphans.insert(child, child_src);
                    }
                    Err(StorageError::Consensus(_)) => {
                        if let Some(pid) = child_src {
                            self.penalize_peer(pid, PENALTY_INVALID_BLOCK);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "orphan attach storage error");
                    }
                }
            }
        }
    }

    fn build_template_for_tip(&self, miner_pubkey: Address) -> Result<Block, NodeError> {
        let tip_hdr = self.store.tip_header()?;
        let parent_hash = tip_hdr.hash();
        let timestamp = unix_now().max(tip_hdr.timestamp.saturating_add(1));
        let txs = self
            .mempool
            .select_for_block(MAX_TXS_PER_BLOCK, &self.store);
        let base_state = self.store.snapshot_accounts()?;
        Ok(self.store.build_block_template(
            parent_hash,
            miner_pubkey,
            timestamp,
            txs,
            &base_state,
        )?)
    }

    fn handle_mine_one_block(
        &mut self,
        miner_pubkey: Address,
        reply: oneshot::Sender<Result<Hash, NodeError>>,
    ) {
        let template = match self.build_template_for_tip(miner_pubkey) {
            Ok(t) => t,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let threads = self.miner_threads;
        let actor_tx = self.self_tx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        tokio::task::spawn_blocking(move || {
            let Some(report) = mine_parallel(template.header, cancel, threads) else {
                let _ = reply.send(Err(NodeError::MineCancelled));
                return;
            };
            let mined = Block {
                header: report.header,
                transactions: template.transactions,
            };
            let hash = mined.hash();
            if actor_tx
                .blocking_send(ActorMsg::BlockMined { block: Some(mined) })
                .is_ok()
            {
                let _ = reply.send(Ok(hash));
            } else {
                let _ = reply.send(Err(NodeError::ActorClosed));
            }
        });
    }

    fn maybe_start_mining(&mut self) {
        if !self.mine_enabled || self.mining_in_flight {
            return;
        }
        let Ok(template) = self.build_template_for_tip(self.miner_pubkey) else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.miner_cancel = Arc::clone(&cancel);
        self.mining_in_flight = true;

        let threads = self.miner_threads;
        let actor_tx = self.self_tx.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(report) = mine_parallel(template.header, cancel, threads) {
                let mined = Block {
                    header: report.header,
                    transactions: template.transactions,
                };
                let _ = actor_tx.blocking_send(ActorMsg::BlockMined { block: Some(mined) });
            } else {
                let _ = actor_tx.blocking_send(ActorMsg::BlockMined { block: None });
            }
        });
    }

    fn build_status(&self) -> Result<NodeStatus, NodeError> {
        let genesis_hash = self.store.genesis_hash()?;
        let (tip_hash, meta) = self.store.tip_meta()?;
        let header = self.store.tip_header()?;
        let total_supply: u64 = self
            .store
            .snapshot_accounts()?
            .values()
            .map(|a| a.balance)
            .sum();
        Ok(NodeStatus {
            genesis_hash,
            tip_hash,
            height: meta.height,
            state_root: header.state_root,
            tip_work: meta.cumulative_work,
            target: header.target,
            emitted_supply: meta.emitted_supply,
            mempool_len: self.mempool.len(),
            peer_count: self.peers.len(),
            orphan_count: self.orphans.len(),
            total_supply,
        })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Convenience helper for callers/tests to open a path as `PathBuf`.
#[allow(dead_code)]
pub fn db_exists(path: &Path) -> bool {
    path.exists()
}
