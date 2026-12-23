use crate::mempool::{Mempool, MempoolError, MempoolSnapshot};
use crate::miner::mine_parallel_for_network;
use crate::p2p::config::{
    should_enforce_subnet, subnet_of, BanList, P2pConfig, SubnetPrefix, TokenBucket,
};
use crate::p2p::noise::{
    accept_noise, connect_noise, derive_node_id, generate_static_keypair, load_or_create_node_key,
    NoiseTransport,
};
use crate::p2p::peer::{
    perform_hello_handshake, spawn_peer_io, HandshakeError, LocalHello, PeerDirection, PeerHello,
    PeerId, BAN_THRESHOLD, PENALTY_INVALID_BLOCK, PENALTY_INVALID_TX, PENALTY_MALFORMED,
    PENALTY_RATE_LIMIT,
};
use crate::p2p::peer_book::{is_valid_peer_addr, PeerBook};
use crate::p2p::protocol::{NetMessage, MAX_PEERS_PER_MSG};
use buscoin_core::consensus::{validate_block_structure_for_network, ConsensusError};
use buscoin_core::params::{Network, MAX_TXS_PER_BLOCK, PROTOCOL_VERSION};
use buscoin_core::pow::meets_target_for_network;
use buscoin_core::types::{AccountState, Address, Block, BlockHeader, Hash, Transaction};
use buscoin_storage::{
    AccountProofBundle, BlockDetails, BlockId, BlockSummary, ChainStore, StorageError,
    SubmitOutcome,
};
use rand::RngCore;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

const SEEN_CAP: usize = 10_000;
const ORPHAN_CAP: usize = 64;
const MAX_HEADERS_PER_MSG: usize = 2_000;
const GET_BLOCKS_CHUNK: usize = 64;
const MAX_OUTBOUND_QUEUE: usize = 256;
const ACTOR_QUEUE_CAP: usize = 1_024;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub network: Network,
    pub db_path: PathBuf,
    pub node_key_path: Option<PathBuf>,
    pub peer_book_path: Option<PathBuf>,
    pub listen_addr: SocketAddr,
    pub seeds: Vec<SocketAddr>,
    pub seed_hosts: Vec<String>,
    pub p2p: P2pConfig,
    pub mine: bool,
    pub miner_pubkey: Address,
    pub miner_threads: usize,
}

impl NodeConfig {
    pub fn for_test(db_path: PathBuf, listen_addr: SocketAddr, miner_pubkey: Address) -> Self {
        Self::for_network_test(Network::Devnet, db_path, listen_addr, miner_pubkey)
    }

    pub fn for_network_test(
        network: Network,
        db_path: PathBuf,
        listen_addr: SocketAddr,
        miner_pubkey: Address,
    ) -> Self {
        Self {
            network,
            db_path,
            node_key_path: None,
            peer_book_path: None,
            listen_addr,
            seeds: Vec::new(),
            seed_hosts: Vec::new(),
            p2p: P2pConfig::default(),
            mine: false,
            miner_pubkey,
            miner_threads: 2,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub network: Network,
    pub chain_id: u32,
    pub node_id: Hash,
    pub genesis_hash: Hash,
    pub tip_hash: Hash,
    pub height: u64,
    pub state_root: Hash,
    pub tip_work: [u8; 32],
    pub target: [u8; 32],
    pub emitted_supply: u64,
    pub mempool_len: usize,
    pub peer_count: usize,
    pub inbound_peers: usize,
    pub outbound_peers: usize,
    pub orphan_count: usize,
    pub total_supply: u64,
}

#[derive(Clone, Debug)]
pub enum TxLookupStatus {
    Confirmed {
        block_hash: Hash,
        height: u64,
        confirmations: u64,
        tx_index: u32,
        tx: Transaction,
    },
    Pending {
        tx: Transaction,
    },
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
    AutoDialFailed {
        addr: SocketAddr,
    },
    PeerConnected {
        remote_addr: SocketAddr,
        direction: PeerDirection,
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
        frame_len: usize,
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
    GetAccountProof {
        addr: Address,
        reply: oneshot::Sender<Result<AccountProofBundle, NodeError>>,
    },
    GetBlock {
        hash: Hash,
        reply: oneshot::Sender<Result<Option<Block>, NodeError>>,
    },
    GetBlockByHeight {
        height: u64,
        reply: oneshot::Sender<Result<Option<Block>, NodeError>>,
    },
    GetRecentBlocks {
        limit: usize,
        before_height: Option<u64>,
        reply: oneshot::Sender<Result<Vec<BlockSummary>, NodeError>>,
    },
    GetBlockDetails {
        id: BlockId,
        reply: oneshot::Sender<Result<Option<BlockDetails>, NodeError>>,
    },
    GetTxStatus {
        txid: Hash,
        reply: oneshot::Sender<Result<Option<TxLookupStatus>, NodeError>>,
    },
    GetMempoolSnapshot {
        top_n: usize,
        reply: oneshot::Sender<MempoolSnapshot>,
    },
    SeedAddrsResolved {
        addrs: Vec<SocketAddr>,
    },
    GetTipHeader {
        reply: oneshot::Sender<Result<BlockHeader, NodeError>>,
    },
    GetPeerBookAddrs {
        reply: oneshot::Sender<Vec<SocketAddr>>,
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
    pub network: Network,
    pub listen_addr: SocketAddr,
    pub node_nonce: u64,
    pub node_id: Hash,
}

impl NodeHandle {
    pub async fn spawn(config: NodeConfig) -> Result<Self, NodeError> {
        let store = ChainStore::open_for_network(&config.db_path, config.network)?;
        store.ensure_default_genesis()?;

        let noise_kp = match &config.node_key_path {
            Some(path) => load_or_create_node_key(path)
                .map_err(|e| NodeError::Network(format!("node key load/create failed: {e}")))?,
            None => generate_static_keypair()
                .map_err(|e| NodeError::Network(format!("noise keygen failed: {e}")))?,
        };
        let local_static_pubkey: [u8; 32] = noise_kp
            .public
            .as_slice()
            .try_into()
            .map_err(|_| NodeError::Network("noise static pubkey must be 32 bytes".into()))?;
        let node_id = derive_node_id(&local_static_pubkey);

        let listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| NodeError::Network(e.to_string()))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| NodeError::Network(e.to_string()))?;

        let node_nonce = rand::rngs::OsRng.next_u64();
        let (tx, rx) = mpsc::channel(ACTOR_QUEUE_CAP);
        let (accept_stop_tx, mut accept_stop_rx) = watch::channel(false);

        let identity = NodeIdentity {
            node_nonce,
            node_id,
            noise_private: noise_kp.private,
            local_static_pubkey,
        };

        let mut actor = ChainActor::new(
            store,
            &config,
            listen_addr,
            identity,
            tx.clone(),
            accept_stop_tx,
        );

        let accept_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_stop_rx.changed() => {
                        if *accept_stop_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        match res {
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
                }
            }
        });

        tokio::spawn(async move {
            actor.run(rx).await;
        });

        Ok(Self {
            tx,
            network: config.network,
            listen_addr,
            node_nonce,
            node_id,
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

    pub async fn account_proof(&self, addr: Address) -> Result<AccountProofBundle, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetAccountProof { addr, reply })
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

    pub async fn get_recent_blocks(
        &self,
        limit: usize,
        before_height: Option<u64>,
    ) -> Result<Vec<BlockSummary>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetRecentBlocks {
                limit,
                before_height,
                reply,
            })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_block_details(&self, id: BlockId) -> Result<Option<BlockDetails>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetBlockDetails { id, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_tx_status(&self, txid: Hash) -> Result<Option<TxLookupStatus>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetTxStatus { txid, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn get_mempool_snapshot(&self, top_n: usize) -> Result<MempoolSnapshot, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetMempoolSnapshot { top_n, reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)
    }

    pub async fn tip_header(&self) -> Result<BlockHeader, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetTipHeader { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)?
    }

    pub async fn peer_book_addrs(&self) -> Result<Vec<SocketAddr>, NodeError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorMsg::GetPeerBookAddrs { reply })
            .await
            .map_err(|_| NodeError::ActorClosed)?;
        rx.await.map_err(|_| NodeError::ActorClosed)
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
        if self.set.contains(&val) || self.cap == 0 {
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
    direction: PeerDirection,
    remote_static: [u8; 32],
    out_tx: mpsc::Sender<NetMessage>,
    disconnect_tx: watch::Sender<bool>,
    score: u32,
    msg_bucket: TokenBucket,
    byte_bucket: TokenBucket,
    #[allow(dead_code)]
    tip_height: u64,
    #[allow(dead_code)]
    tip_work: [u8; 32],
}

struct ChainActor {
    network: Network,
    store: ChainStore,
    mempool: Mempool,
    peers: HashMap<PeerId, PeerEntry>,
    ban_list: BanList,
    inbound_rate_limiters: HashMap<IpAddr, TokenBucket>,
    peer_book: PeerBook,
    seed_hosts: Vec<String>,
    last_dns_lookup: Option<Instant>,
    dns_lookup_in_flight: bool,
    dialing_addrs: HashSet<SocketAddr>,
    discovery_cursor: usize,
    p2p: P2pConfig,
    seen_blocks: BoundedSet<Hash>,
    seen_txs: BoundedSet<Hash>,
    orphans: OrphanPool,
    listen_addr: SocketAddr,
    node_nonce: u64,
    node_id: Hash,
    noise_private: Vec<u8>,
    local_static_pubkey: [u8; 32],
    mine_enabled: bool,
    miner_pubkey: Address,
    miner_threads: usize,
    miner_cancel: Arc<AtomicBool>,
    mining_in_flight: bool,
    next_peer_id: PeerId,
    self_tx: mpsc::Sender<ActorMsg>,
    accept_stop_tx: watch::Sender<bool>,
}

struct NodeIdentity {
    node_nonce: u64,
    node_id: Hash,
    noise_private: Vec<u8>,
    local_static_pubkey: [u8; 32],
}

impl ChainActor {
    fn new(
        store: ChainStore,
        config: &NodeConfig,
        listen_addr: SocketAddr,
        identity: NodeIdentity,
        self_tx: mpsc::Sender<ActorMsg>,
        accept_stop_tx: watch::Sender<bool>,
    ) -> Self {
        let p2p = config.p2p.clone();
        let ban_list = BanList::new(p2p.max_bans, p2p.ban_duration);
        let mut peer_book = PeerBook::load_or_new(
            config.peer_book_path.clone(),
            p2p.max_peer_book,
            p2p.reconnect_base_delay,
            p2p.reconnect_max_delay,
        );
        for &seed in &config.seeds {
            if seed != listen_addr {
                peer_book.add_seed(seed);
            }
        }

        Self {
            network: config.network,
            store,
            mempool: Mempool::new(),
            peers: HashMap::new(),
            ban_list,
            inbound_rate_limiters: HashMap::new(),
            peer_book,
            seed_hosts: config.seed_hosts.clone(),
            last_dns_lookup: None,
            dns_lookup_in_flight: false,
            dialing_addrs: HashSet::new(),
            discovery_cursor: 0,
            p2p,
            seen_blocks: BoundedSet::new(SEEN_CAP),
            seen_txs: BoundedSet::new(SEEN_CAP),
            orphans: OrphanPool::new(ORPHAN_CAP),
            listen_addr,
            node_nonce: identity.node_nonce,
            node_id: identity.node_id,
            noise_private: identity.noise_private,
            local_static_pubkey: identity.local_static_pubkey,
            mine_enabled: config.mine,
            miner_pubkey: config.miner_pubkey,
            miner_threads: config.miner_threads.max(1),
            miner_cancel: Arc::new(AtomicBool::new(false)),
            mining_in_flight: false,
            next_peer_id: 1,
            self_tx,
            accept_stop_tx,
        }
    }

    async fn run(&mut self, mut rx: mpsc::Receiver<ActorMsg>) {
        if self.mine_enabled {
            self.maybe_start_mining();
        }
        if !self.seed_hosts.is_empty() {
            self.spawn_dns_seed_lookup();
        }

        let mut discovery_tick = tokio::time::interval(self.p2p.peer_discovery_interval);
        discovery_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        discovery_tick.tick().await; // skip immediate tick at t=0

        let mut dial_tick = tokio::time::interval(self.p2p.dial_interval);
        dial_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        if self.peer_book.dial_candidates(&HashSet::new()).is_empty() {
            dial_tick.tick().await;
        }

        loop {
            tokio::select! {
                _ = discovery_tick.tick() => {
                    self.run_peer_discovery_tick();
                    if self.count_direction(PeerDirection::Outbound) == 0 && !self.seed_hosts.is_empty() {
                        self.spawn_dns_seed_lookup();
                    }
                }
                _ = dial_tick.tick() => {
                    self.run_outbound_dial_tick();
                    if self.count_direction(PeerDirection::Outbound) == 0
                        && !self.seed_hosts.is_empty()
                        && self.last_dns_lookup.is_none_or(|t| t.elapsed() >= self.p2p.reconnect_base_delay.max(Duration::from_secs(10)))
                    {
                        self.spawn_dns_seed_lookup();
                    }
                }
                maybe_msg = rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    if self.handle_actor_msg(msg) {
                        break;
                    }
                }
            }
        }
    }

    fn handle_actor_msg(&mut self, msg: ActorMsg) -> bool {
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
            ActorMsg::AutoDialFailed { addr } => {
                self.dialing_addrs.remove(&addr);
                self.peer_book.mark_attempt_failed(addr);
                self.peer_book.save_atomic();
            }
            ActorMsg::PeerConnected {
                remote_addr,
                direction,
                hello,
                remote_static,
                transport,
                reply,
            } => {
                if direction == PeerDirection::Outbound {
                    self.dialing_addrs.remove(&remote_addr);
                }
                let res = self.handle_peer_connected(
                    remote_addr,
                    direction,
                    hello,
                    remote_static,
                    transport,
                );
                if res.is_err() && direction == PeerDirection::Outbound {
                    self.peer_book.mark_attempt_failed(remote_addr);
                    self.peer_book.save_atomic();
                }
                if let Some(r) = reply {
                    let _ = r.send(res);
                }
            }
            ActorMsg::PeerDisconnected { peer_id } => {
                if let Some(entry) = self.peers.remove(&peer_id) {
                    tracing::debug!(peer_id, addr = %entry.remote_addr, "peer disconnected");
                    if entry.direction == PeerDirection::Outbound
                        && self.peer_book.contains(&entry.remote_addr)
                    {
                        self.peer_book.mark_attempt_failed(entry.remote_addr);
                        self.peer_book.save_atomic();
                    }
                }
            }
            ActorMsg::PeerDecodeError { peer_id, reason } => {
                tracing::warn!(peer_id, %reason, "malformed P2P message");
                self.penalize_peer(peer_id, PENALTY_MALFORMED);
            }
            ActorMsg::PeerMessage {
                peer_id,
                msg,
                frame_len,
            } => {
                self.handle_peer_message(peer_id, msg, frame_len);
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
            ActorMsg::GetAccountProof { addr, reply } => {
                let _ = reply.send(self.store.get_account_proof(&addr).map_err(NodeError::from));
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
            ActorMsg::GetRecentBlocks {
                limit,
                before_height,
                reply,
            } => {
                let _ = reply.send(
                    self.store
                        .get_recent_headers(limit, before_height)
                        .map_err(NodeError::from),
                );
            }
            ActorMsg::GetBlockDetails { id, reply } => {
                let _ = reply.send(
                    self.store
                        .get_block_by_hash_or_height(id)
                        .map_err(NodeError::from),
                );
            }
            ActorMsg::GetTxStatus { txid, reply } => {
                let res = (|| -> Result<Option<TxLookupStatus>, NodeError> {
                    if let Some((block_hash, height, tx_index, tx)) =
                        self.store.get_tx_location(&txid)?
                    {
                        let (_, tip_meta) = self.store.tip_meta()?;
                        let confirmations =
                            tip_meta.height.saturating_sub(height).saturating_add(1);
                        return Ok(Some(TxLookupStatus::Confirmed {
                            block_hash,
                            height,
                            confirmations,
                            tx_index,
                            tx,
                        }));
                    }
                    if let Some(tx) = self.mempool.get(&txid) {
                        return Ok(Some(TxLookupStatus::Pending { tx }));
                    }
                    Ok(None)
                })();
                let _ = reply.send(res);
            }
            ActorMsg::GetMempoolSnapshot { top_n, reply } => {
                let _ = reply.send(self.mempool.summary(top_n));
            }
            ActorMsg::SeedAddrsResolved { addrs } => {
                self.dns_lookup_in_flight = false;
                let allow_loopback = self.listen_addr.ip().is_loopback();
                let mut added = false;
                for addr in addrs {
                    if addr != self.listen_addr
                        && addr.port() != 0
                        && !addr.ip().is_unspecified()
                        && (addr.ip().is_loopback() || is_valid_peer_addr(addr, allow_loopback))
                    {
                        self.peer_book.add_seed(addr);
                        added = true;
                    }
                }
                if added {
                    self.peer_book.save_atomic();
                    self.run_outbound_dial_tick();
                }
            }
            ActorMsg::GetTipHeader { reply } => {
                let _ = reply.send(self.store.tip_header().map_err(NodeError::from));
            }
            ActorMsg::GetPeerBookAddrs { reply } => {
                let _ = reply.send(self.peer_book.gossip_addrs(MAX_PEERS_PER_MSG));
            }
            ActorMsg::IsBanned { ip, reply } => {
                let _ = reply.send(self.ban_list.is_banned(ip));
            }
            ActorMsg::Shutdown => {
                self.miner_cancel.store(true, Ordering::Relaxed);
                let _ = self.accept_stop_tx.send(true);
                self.peer_book.save_atomic();
                for entry in self.peers.values() {
                    let _ = entry.disconnect_tx.send(true);
                }
                self.peers.clear();
                return true;
            }
        }
        false
    }

    fn count_direction(&self, dir: PeerDirection) -> usize {
        self.peers.values().filter(|p| p.direction == dir).count()
    }

    fn count_subnet(&self, dir: PeerDirection, subnet: SubnetPrefix) -> usize {
        self.peers
            .values()
            .filter(|p| p.direction == dir && subnet_of(p.remote_addr.ip()) == subnet)
            .count()
    }

    fn check_inbound_rate_limit(&mut self, ip: IpAddr) -> bool {
        if self.inbound_rate_limiters.len() >= self.p2p.max_bans
            && !self.inbound_rate_limiters.contains_key(&ip)
        {
            self.inbound_rate_limiters.clear();
        }
        let burst = self.p2p.inbound_rate_burst;
        let rate = self.p2p.inbound_rate_per_sec;
        self.inbound_rate_limiters
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(burst, rate))
            .try_consume(1)
    }

    fn check_peer_slot_and_subnet(&self, ip: IpAddr, dir: PeerDirection) -> Result<(), String> {
        match dir {
            PeerDirection::Inbound => {
                if self.count_direction(PeerDirection::Inbound) >= self.p2p.max_inbound_peers {
                    return Err("inbound peer capacity reached".into());
                }
                if should_enforce_subnet(ip, &self.p2p) {
                    let sub = subnet_of(ip);
                    if self.count_subnet(PeerDirection::Inbound, sub)
                        >= self.p2p.max_inbound_per_subnet
                    {
                        return Err("inbound subnet peer limit reached".into());
                    }
                }
            }
            PeerDirection::Outbound => {
                if self.count_direction(PeerDirection::Outbound) >= self.p2p.max_outbound_peers {
                    return Err("outbound peer capacity reached".into());
                }
                if should_enforce_subnet(ip, &self.p2p) {
                    let sub = subnet_of(ip);
                    if self.count_subnet(PeerDirection::Outbound, sub)
                        >= self.p2p.max_outbound_per_subnet
                    {
                        return Err("outbound subnet peer limit reached".into());
                    }
                }
            }
        }
        Ok(())
    }

    fn run_peer_discovery_tick(&mut self) {
        if self.count_direction(PeerDirection::Outbound) >= self.p2p.max_outbound_peers {
            return;
        }
        let mut peer_ids: Vec<PeerId> = self.peers.keys().copied().collect();
        if peer_ids.is_empty() {
            return;
        }
        peer_ids.sort_unstable();
        let idx = self.discovery_cursor % peer_ids.len();
        self.discovery_cursor = self.discovery_cursor.wrapping_add(1);
        self.send_to(peer_ids[idx], NetMessage::GetPeers);
    }

    fn run_outbound_dial_tick(&mut self) {
        let outbound_now = self.count_direction(PeerDirection::Outbound);
        if outbound_now + self.dialing_addrs.len() >= self.p2p.max_outbound_peers {
            return;
        }

        let mut connected_addrs: HashSet<SocketAddr> = HashSet::new();
        for entry in self.peers.values() {
            connected_addrs.insert(entry.remote_addr);
            connected_addrs.insert(entry.listen_addr);
        }

        let candidates = self.peer_book.dial_candidates(&connected_addrs);
        for addr in candidates {
            if self.count_direction(PeerDirection::Outbound) + self.dialing_addrs.len()
                >= self.p2p.max_outbound_peers
            {
                break;
            }
            if addr == self.listen_addr || self.dialing_addrs.contains(&addr) {
                continue;
            }
            if self.ban_list.is_banned(addr.ip()) {
                continue;
            }
            if self
                .check_peer_slot_and_subnet(addr.ip(), PeerDirection::Outbound)
                .is_err()
            {
                continue;
            }

            let Ok(local) = self.local_hello() else {
                break;
            };
            self.dialing_addrs.insert(addr);
            let tx = self.self_tx.clone();
            let noise_priv = self.noise_private.clone();
            let timeout = self.p2p.handshake_timeout;
            tokio::spawn(async move {
                let res = tokio::time::timeout(timeout, async {
                    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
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
                                direction: PeerDirection::Outbound,
                                hello,
                                remote_static,
                                transport,
                                reply: None,
                            })
                            .await;
                    }
                    _ => {
                        let _ = tx.send(ActorMsg::AutoDialFailed { addr }).await;
                    }
                }
            });
        }
    }

    fn local_hello(&self) -> Result<LocalHello, StorageError> {
        let genesis_hash = self.store.genesis_hash()?;
        let (_, tip_meta) = self.store.tip_meta()?;
        Ok(LocalHello {
            protocol_version: PROTOCOL_VERSION,
            chain_id: self.network.params().chain_id,
            genesis_hash,
            tip_height: tip_meta.height,
            tip_work: tip_meta.cumulative_work,
            listen_port: self.listen_addr.port(),
            node_nonce: self.node_nonce,
        })
    }

    fn spawn_dns_seed_lookup(&mut self) {
        if self.dns_lookup_in_flight || self.seed_hosts.is_empty() {
            return;
        }
        self.dns_lookup_in_flight = true;
        self.last_dns_lookup = Some(Instant::now());
        let seeds = self.seed_hosts.clone();
        let tx = self.self_tx.clone();
        tokio::spawn(async move {
            let mut resolved = Vec::new();
            for seed in seeds {
                match tokio::net::lookup_host(seed.as_str()).await {
                    Ok(addrs) => {
                        let before = resolved.len();
                        resolved.extend(addrs);
                        if resolved.len() == before {
                            tracing::warn!(%seed, "DNS seed resolved to zero socket addresses");
                        }
                    }
                    Err(err) => {
                        tracing::warn!(%seed, error = %err, "DNS seed resolution failed; continuing startup");
                    }
                }
            }
            let _ = tx
                .send(ActorMsg::SeedAddrsResolved { addrs: resolved })
                .await;
        });
    }

    fn handle_accept_inbound(&mut self, stream: TcpStream, remote_addr: SocketAddr) {
        let ip = remote_addr.ip();
        if self.ban_list.is_banned(ip) {
            tracing::debug!(%remote_addr, "rejected inbound connection from banned IP");
            return;
        }
        if !self.check_inbound_rate_limit(ip) {
            tracing::debug!(%remote_addr, "rate-limited inbound connection");
            return;
        }
        if let Err(reason) = self.check_peer_slot_and_subnet(ip, PeerDirection::Inbound) {
            tracing::debug!(%remote_addr, %reason, "rejected inbound connection");
            return;
        }
        let Ok(local) = self.local_hello() else {
            return;
        };
        let tx = self.self_tx.clone();
        let noise_priv = self.noise_private.clone();
        let timeout = self.p2p.handshake_timeout;
        tokio::spawn(async move {
            let res = tokio::time::timeout(timeout, async {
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
                            direction: PeerDirection::Inbound,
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
                    tracing::debug!(%remote_addr, "inbound handshake timed out (slowloris guard)");
                }
            }
        });
    }

    fn handle_connect_peer(
        &mut self,
        addr: SocketAddr,
        reply: oneshot::Sender<Result<(), NodeError>>,
    ) {
        if self.ban_list.is_banned(addr.ip()) {
            let _ = reply.send(Err(NodeError::Network(format!(
                "IP {} is banned",
                addr.ip()
            ))));
            return;
        }
        if let Err(reason) = self.check_peer_slot_and_subnet(addr.ip(), PeerDirection::Outbound) {
            let _ = reply.send(Err(NodeError::Network(reason)));
            return;
        }
        let Ok(local) = self.local_hello() else {
            let _ = reply.send(Err(NodeError::Storage(StorageError::NotInitialized)));
            return;
        };
        let tx = self.self_tx.clone();
        let noise_priv = self.noise_private.clone();
        let timeout = self.p2p.handshake_timeout;
        tokio::spawn(async move {
            let res = tokio::time::timeout(timeout, async {
                let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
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
                            direction: PeerDirection::Outbound,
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
        direction: PeerDirection,
        hello: PeerHello,
        remote_static: [u8; 32],
        transport: NoiseTransport,
    ) -> Result<(), NodeError> {
        if self.ban_list.is_banned(remote_addr.ip()) {
            return Err(NodeError::Network("peer IP is banned".into()));
        }
        if remote_static == self.local_static_pubkey || hello.node_nonce == self.node_nonce {
            return Err(NodeError::Network("self-connection rejected".into()));
        }
        if self
            .peers
            .values()
            .any(|p| p.remote_static == remote_static)
        {
            return Err(NodeError::Network(
                "duplicate connection from same NodeId rejected".into(),
            ));
        }
        if let Err(reason) = self.check_peer_slot_and_subnet(remote_addr.ip(), direction) {
            return Err(NodeError::Network(reason));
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
            direction,
            remote_static,
            out_tx,
            disconnect_tx,
            score: 0,
            msg_bucket: TokenBucket::new(
                self.p2p.peer_msg_rate_burst,
                self.p2p.peer_msg_rate_per_sec,
            ),
            byte_bucket: TokenBucket::new(self.p2p.peer_bytes_burst, self.p2p.peer_bytes_per_sec),
            tip_height: hello.tip_height,
            tip_work: hello.tip_work,
        };
        self.peers.insert(peer_id, entry);

        if direction == PeerDirection::Outbound {
            self.peer_book.mark_connected(remote_addr);
            self.peer_book.save_atomic();
        } else if is_valid_peer_addr(listen_addr, self.listen_addr.ip().is_loopback())
            && listen_addr != self.listen_addr
        {
            self.peer_book.insert_or_touch(listen_addr);
            self.peer_book.save_atomic();
        }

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
        self.peer_book.remove_addr(addr);
        self.peer_book.save_atomic();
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
            self.ban_list.ban(ip);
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

    fn handle_peer_message(&mut self, peer_id: PeerId, msg: NetMessage, frame_len: usize) {
        let rate_ok = if let Some(entry) = self.peers.get_mut(&peer_id) {
            entry.msg_bucket.try_consume(1) && entry.byte_bucket.try_consume(frame_len as u64)
        } else {
            return;
        };
        if !rate_ok {
            tracing::warn!(peer_id, frame_len, "peer exceeded message/byte rate limit");
            self.penalize_peer(peer_id, PENALTY_RATE_LIMIT);
            return;
        }

        match msg {
            NetMessage::Hello { .. } => {
                self.penalize_peer(peer_id, PENALTY_MALFORMED);
            }
            NetMessage::Ping(nonce) => {
                self.send_to(peer_id, NetMessage::Pong(nonce));
            }
            NetMessage::Pong(_) => {}
            NetMessage::GetPeers => {
                let caller_listen = self.peers.get(&peer_id).map(|e| e.listen_addr);
                let allow_loopback = self.listen_addr.ip().is_loopback();
                let mut seen = HashSet::new();
                let mut addrs = Vec::new();
                for (&id, entry) in &self.peers {
                    if id == peer_id {
                        continue;
                    }
                    if is_valid_peer_addr(entry.listen_addr, allow_loopback)
                        && entry.listen_addr != self.listen_addr
                        && seen.insert(entry.listen_addr)
                    {
                        addrs.push(entry.listen_addr);
                    }
                }
                for addr in self.peer_book.gossip_addrs(MAX_PEERS_PER_MSG) {
                    if Some(addr) == caller_listen || addr == self.listen_addr {
                        continue;
                    }
                    if is_valid_peer_addr(addr, allow_loopback) && seen.insert(addr) {
                        addrs.push(addr);
                        if addrs.len() >= MAX_PEERS_PER_MSG {
                            break;
                        }
                    }
                }
                addrs.truncate(MAX_PEERS_PER_MSG);
                self.send_to(peer_id, NetMessage::Peers(addrs));
            }
            NetMessage::Peers(addrs) => {
                if addrs.len() > MAX_PEERS_PER_MSG {
                    self.penalize_peer(peer_id, PENALTY_MALFORMED);
                    return;
                }
                let allow_loopback = self.listen_addr.ip().is_loopback();
                let mut changed = false;
                for addr in addrs {
                    if addr != self.listen_addr && is_valid_peer_addr(addr, allow_loopback) {
                        self.peer_book.insert_or_touch(addr);
                        changed = true;
                    }
                }
                if changed {
                    self.peer_book.save_atomic();
                }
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

        let mut prev_hash: Option<Hash> = None;
        let mut prev_height: Option<u64> = None;
        let mut needed = Vec::new();

        for hdr in &headers {
            if hdr.version != PROTOCOL_VERSION
                || !meets_target_for_network(&hdr.hash(), &hdr.target, self.network)
            {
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

        if let Err(err) = validate_block_structure_for_network(&block, self.network) {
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

        if let Some((reverted_txs, applied_set)) = resurrected_candidates {
            for tx in reverted_txs {
                let id = tx.tx_id();
                if !applied_set.contains(&id) && self.mempool.contains(&id) {
                    self.seen_txs.insert(id);
                    self.broadcast(NetMessage::NewTx(tx), None);
                }
            }
        }

        self.miner_cancel.store(true, Ordering::Relaxed);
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
        Ok(self
            .store
            .build_block_template(parent_hash, miner_pubkey, timestamp, txs)?)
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
        let network = self.network;
        tokio::task::spawn_blocking(move || {
            let Some(report) = mine_parallel_for_network(template.header, cancel, threads, network)
            else {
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
        let network = self.network;
        tokio::task::spawn_blocking(move || {
            if let Some(report) =
                mine_parallel_for_network(template.header, cancel, threads, network)
            {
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
        let inbound_peers = self.count_direction(PeerDirection::Inbound);
        let outbound_peers = self.count_direction(PeerDirection::Outbound);
        Ok(NodeStatus {
            network: self.network,
            chain_id: self.network.params().chain_id,
            node_id: self.node_id,
            genesis_hash,
            tip_hash,
            height: meta.height,
            state_root: header.state_root,
            tip_work: meta.cumulative_work,
            target: header.target,
            emitted_supply: meta.emitted_supply,
            mempool_len: self.mempool.len(),
            peer_count: self.peers.len(),
            inbound_peers,
            outbound_peers,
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
