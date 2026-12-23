use buscoin_core::crypto::{KeyMaterial, KeySeed};
use buscoin_core::params::{CHAIN_ID, PROTOCOL_VERSION};
use buscoin_core::types::Address;
use buscoin_node::node::{NodeConfig, NodeHandle};
use buscoin_node::p2p::config::P2pConfig;
use buscoin_node::p2p::noise::{connect_noise, generate_static_keypair, reassemble_noise_chunks};
use buscoin_node::p2p::protocol::{decode_msg, encode_msg, recv_msg, send_msg, NetMessage};
use buscoin_node::rpc::spawn_rpc;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static ADV_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(label: &str, ext: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = ADV_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        Self {
            path: std::env::temp_dir()
                .join(format!("buscoin_adv_{label}_{pid}_{nanos}_{seq}.{ext}")),
        }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn std_key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [seed; 32],
        mldsa65: [seed.wrapping_add(21); 32],
    })
}

async fn wait_until<F, Fut>(desc: &str, timeout: Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for: {desc}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn persistent_node_id_permissions_and_self_or_duplicate_rejection() {
    let db = TempPath::new("persist_id", "redb");
    let key_file = TempPath::new("persist_id", "nodekey");
    let miner: Address = std_key(1).address();

    let mut cfg = NodeConfig::for_test(
        db.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner,
    );
    cfg.node_key_path = Some(key_file.path.clone());

    let node1 = NodeHandle::spawn(cfg.clone()).await.unwrap();
    let id1 = node1.node_id;
    let genesis_hash = node1.status().await.unwrap().genesis_hash;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "nodekey must have 0600 permissions");
    }

    // Self-connection rejected cleanly.
    let self_err = node1.connect_peer(node1.listen_addr).await;
    assert!(self_err.is_err(), "self-connection must be rejected");
    assert_eq!(node1.status().await.unwrap().peer_count, 0);

    // Duplicate concurrent connection from same static Noise pubkey rejected.
    let client_kp = generate_static_keypair().unwrap();
    let s1 = TcpStream::connect(node1.listen_addr).await.unwrap();
    let (mut t1, _) = connect_noise(s1, &client_kp.private).await.unwrap();
    send_msg(
        &mut t1,
        &NetMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            genesis_hash,
            tip_height: 0,
            tip_work: [0u8; 32],
            listen_port: 22221,
            node_nonce: 111_111,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        recv_msg(&mut t1).await.unwrap(),
        Some(NetMessage::Hello { .. })
    ));
    wait_until("first peer registered", Duration::from_secs(3), || async {
        node1.status().await.unwrap().peer_count == 1
    })
    .await;

    let s2 = TcpStream::connect(node1.listen_addr).await.unwrap();
    let (mut t2, _) = connect_noise(s2, &client_kp.private).await.unwrap();
    send_msg(
        &mut t2,
        &NetMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            chain_id: CHAIN_ID,
            genesis_hash,
            tip_height: 0,
            tip_work: [0u8; 32],
            listen_port: 22222,
            node_nonce: 222_222,
        },
    )
    .await
    .unwrap();
    let _ = recv_msg(&mut t2).await;
    let dup_closed = tokio::time::timeout(Duration::from_secs(2), recv_msg(&mut t2)).await;
    assert!(
        matches!(dup_closed, Ok(Ok(None)) | Ok(Err(_))),
        "expected duplicate NodeId connection to close, got {dup_closed:?}"
    );
    assert_eq!(node1.status().await.unwrap().peer_count, 1);

    drop(t1);
    node1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Restart node on the same nodekey and verify identical NodeId and RPC /v1/info exposure.
    let node2 = NodeHandle::spawn(cfg).await.unwrap();
    assert_eq!(node2.node_id, id1);
    let rpc_addr = spawn_rpc(
        node2.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .unwrap();
    let info: serde_json::Value = reqwest::get(format!("http://{rpc_addr}/v1/info"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["node_id"].as_str().unwrap(), hex::encode(id1));

    node2.shutdown().await;
}

#[tokio::test]
async fn slowloris_stalled_handshake_is_disconnected() {
    let db = TempPath::new("slowloris", "redb");
    let mut cfg = NodeConfig::for_test(
        db.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        std_key(2).address(),
    );
    cfg.p2p.handshake_timeout = Duration::from_millis(200);

    let node = NodeHandle::spawn(cfg).await.unwrap();
    let mut raw = TcpStream::connect(node.listen_addr).await.unwrap();
    // Send 1 partial byte of a Noise handshake length prefix and stall forever.
    raw.write_all(&[0x00]).await.unwrap();
    raw.flush().await.unwrap();

    let mut buf = [0u8; 16];
    let res = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut buf)).await;
    assert!(
        matches!(res, Ok(Ok(0)) | Ok(Err(_))),
        "slowloris connection should be closed by handshake timeout, got {res:?}"
    );
    assert_eq!(node.status().await.unwrap().peer_count, 0);

    node.shutdown().await;
}

#[tokio::test]
async fn subnet_diversity_cap_rejects_excess_inbound_peers() {
    let db = TempPath::new("subnet", "redb");
    let mut cfg = NodeConfig::for_test(
        db.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        std_key(3).address(),
    );
    cfg.p2p.enforce_subnet_limits = true;
    cfg.p2p.enforce_subnet_limits_on_loopback = true;
    cfg.p2p.max_inbound_per_subnet = 2;
    cfg.p2p.max_inbound_peers = 8;

    let node = NodeHandle::spawn(cfg).await.unwrap();
    let genesis_hash = node.status().await.unwrap().genesis_hash;

    let mut active_transports = Vec::new();
    for idx in 0..2u64 {
        let kp = generate_static_keypair().unwrap();
        let stream = TcpStream::connect(node.listen_addr).await.unwrap();
        let (mut tr, _) = connect_noise(stream, &kp.private).await.unwrap();
        send_msg(
            &mut tr,
            &NetMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                chain_id: CHAIN_ID,
                genesis_hash,
                tip_height: 0,
                tip_work: [0u8; 32],
                listen_port: 30_000 + idx as u16,
                node_nonce: 500 + idx,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            recv_msg(&mut tr).await.unwrap(),
            Some(NetMessage::Hello { .. })
        ));
        active_transports.push(tr);
    }

    wait_until(
        "2 inbound peers accepted",
        Duration::from_secs(3),
        || async { node.status().await.unwrap().inbound_peers == 2 },
    )
    .await;

    // 3rd inbound peer from same loopback /16 subnet must be rejected.
    let kp3 = generate_static_keypair().unwrap();
    let s3 = TcpStream::connect(node.listen_addr).await.unwrap();
    let res3 = connect_noise(s3, &kp3.private).await;
    match res3 {
        Err(_) => {} // Rejected immediately on TCP accept before handshake.
        Ok((mut tr3, _)) => {
            let _ = send_msg(
                &mut tr3,
                &NetMessage::Hello {
                    protocol_version: PROTOCOL_VERSION,
                    chain_id: CHAIN_ID,
                    genesis_hash,
                    tip_height: 0,
                    tip_work: [0u8; 32],
                    listen_port: 30_002,
                    node_nonce: 502,
                },
            )
            .await;
            let closed = tokio::time::timeout(Duration::from_secs(2), recv_msg(&mut tr3)).await;
            assert!(matches!(closed, Ok(Ok(None)) | Ok(Err(_))));
        }
    }
    assert_eq!(node.status().await.unwrap().inbound_peers, 2);

    drop(active_transports);
    node.shutdown().await;
}

#[tokio::test]
async fn peer_discovery_and_automatic_reconnect_after_restart() {
    let db_a = TempPath::new("disc_a", "redb");
    let db_b = TempPath::new("disc_b", "redb");
    let db_c = TempPath::new("disc_c", "redb");
    let key_c = TempPath::new("disc_c", "nodekey");
    let peers_a = TempPath::new("disc_a", "peers.json");

    let miner = std_key(4).address();

    let node_b = NodeHandle::spawn(NodeConfig::for_test(
        db_b.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner,
    ))
    .await
    .unwrap();

    let mut cfg_c = NodeConfig::for_test(
        db_c.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner,
    );
    cfg_c.node_key_path = Some(key_c.path.clone());
    let node_c = NodeHandle::spawn(cfg_c).await.unwrap();
    let addr_c = node_c.listen_addr;
    node_c.connect_peer(node_b.listen_addr).await.unwrap();

    // Wait until B knows C before A runs discovery.
    wait_until("B connected to C", Duration::from_secs(3), || async {
        node_b.status().await.unwrap().peer_count == 1
    })
    .await;

    let mut cfg_a = NodeConfig::for_test(
        db_a.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner,
    );
    cfg_a.peer_book_path = Some(peers_a.path.clone());
    cfg_a.p2p = P2pConfig {
        peer_discovery_interval: Duration::from_millis(50),
        dial_interval: Duration::from_millis(50),
        reconnect_base_delay: Duration::from_millis(50),
        reconnect_max_delay: Duration::from_millis(200),
        ..P2pConfig::default()
    };

    let node_a = NodeHandle::spawn(cfg_a).await.unwrap();
    node_a.connect_peer(node_b.listen_addr).await.unwrap();

    // A must learn C via GetPeers from B and dial C automatically.
    wait_until(
        "A discovered and connected to C",
        Duration::from_secs(5),
        || async {
            let st = node_a.status().await.unwrap();
            let book = node_a.peer_book_addrs().await.unwrap();
            st.peer_count == 2 && book.contains(&addr_c)
        },
    )
    .await;

    // Shut down C cleanly and wait for A to notice the disconnect.
    node_c.shutdown().await;
    wait_until("A noticed C shutdown", Duration::from_secs(5), || async {
        node_a.status().await.unwrap().peer_count == 1
    })
    .await;

    // Restart C on the exact same listen port and nodekey.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut cfg_c_restarted = NodeConfig::for_test(db_c.path.clone(), addr_c, miner);
    cfg_c_restarted.node_key_path = Some(key_c.path.clone());
    let node_c2 = NodeHandle::spawn(cfg_c_restarted).await.unwrap();

    // A's background PeerBook dialer must automatically reconnect to C.
    wait_until(
        "A automatically reconnected to restarted C",
        Duration::from_secs(5),
        || async { node_a.status().await.unwrap().peer_count == 2 },
    )
    .await;

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c2.shutdown().await;
}

#[test]
fn deterministic_mutation_noise_and_net_message_oom_guard() {
    // 1. OOM vector length in NetMessage::GetBlocks fails immediately without allocating.
    let mut oom_msg = Vec::new();
    oom_msg.extend_from_slice(&5u32.to_le_bytes()); // GetBlocks variant index
    oom_msg.extend_from_slice(&u64::MAX.to_le_bytes()); // malicious Vec len
    assert!(decode_msg(&oom_msg).is_err());

    // 2. Oversized Noise frame header rejected cleanly before allocation.
    let mut huge_header = vec![0u8; 8];
    let bad_len = (buscoin_core::params::MAX_P2P_FRAME_BYTES as u32) + 1;
    huge_header[0..4].copy_from_slice(&bad_len.to_be_bytes());
    assert!(reassemble_noise_chunks(&[&huge_header]).is_err());

    // 3. Valid encoded NetMessage round-trip + trailing-byte rejection.
    let hello = NetMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        chain_id: CHAIN_ID,
        genesis_hash: [0x11; 32],
        tip_height: 42,
        tip_work: [0x22; 32],
        listen_port: 9001,
        node_nonce: 777,
    };
    let encoded = encode_msg(&hello).unwrap();
    assert!(decode_msg(&encoded).is_ok());

    let mut with_trailing = encoded.clone();
    with_trailing.push(0x99);
    assert!(decode_msg(&with_trailing).is_err());

    // 4. Deterministic 520-iteration mutation sweep over NetMessage & Noise chunk parser.
    let mut valid_chunk = Vec::with_capacity(4 + encoded.len());
    valid_chunk.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    valid_chunk.extend_from_slice(&encoded);

    let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for iter in 0..520u64 {
        let mut mut_msg = encoded.clone();
        let idx = (next_u64() as usize) % mut_msg.len();
        mut_msg[idx] ^= (next_u64() as u8) | 1;
        if iter % 4 == 0 {
            mut_msg.truncate((next_u64() as usize) % mut_msg.len().max(1));
        }
        let _ = decode_msg(&mut_msg);

        let mut mut_chunk = valid_chunk.clone();
        let cidx = (next_u64() as usize) % mut_chunk.len();
        mut_chunk[cidx] ^= (next_u64() as u8) | 1;
        if iter % 3 == 0 {
            mut_chunk.truncate((next_u64() as usize) % mut_chunk.len().max(1));
        }
        let mid = mut_chunk.len() / 2;
        let _ = reassemble_noise_chunks(&[&mut_chunk]);
        let _ = reassemble_noise_chunks(&[&mut_chunk[..mid], &mut_chunk[mid..]]);
    }
}
