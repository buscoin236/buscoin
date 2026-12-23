use buscoin_core::address::{encode_address_for_network, parse_address_flexible_for_network};
use buscoin_core::crypto::KeyMaterial;
use buscoin_core::params::{Network, MIN_FEE_PER_BYTE, STOPS_PER_BUS};
use buscoin_core::types::{Address, Transaction};
use buscoin_node::node::{NodeConfig, NodeHandle};
use buscoin_node::rpc::spawn_rpc_with_cors;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static EXPLORER_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = EXPLORER_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        Self {
            path: std::env::temp_dir()
                .join(format!("buscoin_exp6c_{label}_{pid}_{nanos}_{seq}.redb")),
        }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn signed_tx(
    network: Network,
    sender: &KeyMaterial,
    to: Address,
    amount: u64,
    nonce: u64,
) -> Transaction {
    let probe = Transaction::new_signed_for_network(network, sender, to, amount, 0, nonce);
    let fee = (probe.encoded_size() as u64).saturating_mul(MIN_FEE_PER_BYTE);
    Transaction::new_signed_for_network(network, sender, to, amount, fee, nonce)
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
async fn cross_network_p2p_connection_is_rejected_and_dns_seed_resilient() {
    let db_dev = TempDb::new("devnet");
    let db_test = TempDb::new("testnet");
    let miner = KeyMaterial::generate_standard();

    let dev_node = NodeHandle::spawn(NodeConfig::for_network_test(
        Network::Devnet,
        db_dev.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner.address(),
    ))
    .await
    .unwrap();

    // Testnet node includes an unreachable .invalid seed to prove DNS failures never crash startup.
    let mut test_cfg = NodeConfig::for_network_test(
        Network::Testnet,
        db_test.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner.address(),
    );
    test_cfg.seed_hosts = vec!["seed1.testnet.buscoin.invalid:19001".to_string()];
    let test_node = NodeHandle::spawn(test_cfg).await.unwrap();

    // Connecting Devnet -> Testnet must fail at Hello (chain_id / genesis mismatch).
    let err = dev_node
        .connect_peer(test_node.listen_addr)
        .await
        .unwrap_err();
    assert!(
        matches!(err, buscoin_node::node::NodeError::Network(_)),
        "expected network handshake rejection, got: {err}"
    );
    assert_eq!(dev_node.status().await.unwrap().peer_count, 0);
    assert_eq!(test_node.status().await.unwrap().peer_count, 0);

    // Proves async localhost DNS seed resolution connects matching-network nodes automatically.
    let db_dev2 = TempDb::new("devnet_dns");
    let mut dev2_cfg = NodeConfig::for_network_test(
        Network::Devnet,
        db_dev2.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner.address(),
    );
    dev2_cfg.seed_hosts = vec![format!("localhost:{}", dev_node.listen_addr.port())];
    let dev2_node = NodeHandle::spawn(dev2_cfg).await.unwrap();

    wait_until(
        "DNS localhost seed connects peers",
        Duration::from_secs(5),
        || async {
            dev2_node.status().await.unwrap().peer_count >= 1
                && dev_node.status().await.unwrap().peer_count >= 1
        },
    )
    .await;

    dev2_node.shutdown().await;
    test_node.shutdown().await;
    dev_node.shutdown().await;
}

#[tokio::test]
async fn explorer_rpc_blocks_tx_mempool_and_cors() {
    let db_a = TempDb::new("exp_a");
    let db_b = TempDb::new("exp_b");

    let alice = KeyMaterial::generate_standard();
    let bob = KeyMaterial::generate_vault();

    let node_a = NodeHandle::spawn(NodeConfig::for_test(
        db_a.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        alice.address(),
    ))
    .await
    .unwrap();
    let node_b = NodeHandle::spawn(NodeConfig::for_test(
        db_b.path.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        bob.address(),
    ))
    .await
    .unwrap();

    // Node A enables CORS "*"; Node B leaves CORS disabled (omitted).
    let rpc_a = spawn_rpc_with_cors(
        node_a.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Some("*".to_string()),
    )
    .await
    .unwrap();
    let rpc_b = spawn_rpc_with_cors(
        node_b.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        None,
    )
    .await
    .unwrap();

    let http = reqwest::Client::new();

    // Verify CORS header presence vs absence, plus network info fields.
    let resp_a = http
        .get(format!("http://{rpc_a}/v1/info"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp_a
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let info_a: Value = resp_a.json().await.unwrap();
    assert_eq!(info_a["network"].as_str(), Some("devnet"));
    assert_eq!(
        info_a["chain_id"].as_u64(),
        Some(Network::Devnet.params().chain_id as u64)
    );

    let resp_b = http
        .get(format!("http://{rpc_b}/v1/info"))
        .send()
        .await
        .unwrap();
    assert!(resp_b
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // Mine 2 blocks to fund Alice and Bob.
    node_a.mine_one_block(alice.address()).await.unwrap();
    node_a.mine_one_block(bob.address()).await.unwrap();

    // Submit a pending VaultDualPq tx from Bob -> Alice and a StandardHybrid tx from Alice -> Bob.
    let tx_vault = signed_tx(Network::Devnet, &bob, alice.address(), 2 * STOPS_PER_BUS, 0);
    let tx_vault_id = hex::encode(tx_vault.tx_id());
    let tx_std = signed_tx(Network::Devnet, &alice, bob.address(), STOPS_PER_BUS, 0);
    let tx_std_id = hex::encode(tx_std.tx_id());

    assert!(http
        .post(format!("http://{rpc_a}/v1/tx"))
        .json(&tx_vault)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    assert!(http
        .post(format!("http://{rpc_a}/v1/tx"))
        .json(&tx_std)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // Query /v1/tx/:txid while pending.
    let pending_tx: Value = http
        .get(format!("http://{rpc_a}/v1/tx/{tx_vault_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending_tx["status"].as_str(), Some("pending"));
    assert_eq!(pending_tx["tier"].as_str(), Some("vault"));
    assert_eq!(pending_tx["confirmations"].as_u64(), Some(0));

    // Query /v1/mempool.
    let mp: Value = http
        .get(format!("http://{rpc_a}/v1/mempool"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp["count"].as_u64(), Some(2));
    assert!(mp["total_bytes"].as_u64().unwrap() > 10_000);
    assert!(mp["min_fee_per_byte"].as_u64().unwrap() >= MIN_FEE_PER_BYTE);
    assert_eq!(mp["transactions"].as_array().unwrap().len(), 2);

    // Unknown txid returns 404.
    let missing = http
        .get(format!(
            "http://{rpc_a}/v1/tx/{}",
            hex::encode([0xEEu8; 32])
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

    // Mine both into block #3 and mine #4 so confirmations == 2.
    let h3 = node_a.mine_one_block(alice.address()).await.unwrap();
    let h3_hex = hex::encode(h3);
    node_a.mine_one_block(alice.address()).await.unwrap();

    // Query /v1/tx/:txid after confirmation.
    let confirmed_tx: Value = http
        .get(format!("http://{rpc_a}/v1/tx/{tx_vault_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(confirmed_tx["status"].as_str(), Some("confirmed"));
    assert_eq!(confirmed_tx["block_hash"].as_str(), Some(h3_hex.as_str()));
    assert_eq!(confirmed_tx["height"].as_u64(), Some(3));
    assert_eq!(confirmed_tx["confirmations"].as_u64(), Some(2));
    assert_eq!(confirmed_tx["tier"].as_str(), Some("vault"));

    // /v1/mempool is now empty.
    let mp_after: Value = http
        .get(format!("http://{rpc_a}/v1/mempool"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp_after["count"].as_u64(), Some(0));

    // Query /v1/blocks?limit=2 and paginate with before_height.
    let blocks_page1: Value = http
        .get(format!("http://{rpc_a}/v1/blocks?limit=2"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let b1 = blocks_page1["blocks"].as_array().unwrap();
    assert_eq!(b1.len(), 2);
    assert_eq!(b1[0]["height"].as_u64(), Some(4));
    assert_eq!(b1[1]["height"].as_u64(), Some(3));
    assert_eq!(b1[1]["tx_count"].as_u64(), Some(2));

    let blocks_page2: Value = http
        .get(format!("http://{rpc_a}/v1/blocks?limit=10&before_height=3"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let b2 = blocks_page2["blocks"].as_array().unwrap();
    assert_eq!(b2.len(), 3); // heights 2, 1, 0
    assert_eq!(b2[0]["height"].as_u64(), Some(2));
    assert_eq!(b2[2]["height"].as_u64(), Some(0));

    // Query /v1/block/3 and /v1/block/<hash>.
    let blk_by_height: Value = http
        .get(format!("http://{rpc_a}/v1/block/3"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let blk_by_hash: Value = http
        .get(format!("http://{rpc_a}/v1/block/{h3_hex}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk_by_height, blk_by_hash);
    assert_eq!(blk_by_height["tx_count"].as_u64(), Some(2));
    let txs = blk_by_height["transactions"].as_array().unwrap();
    let tx_ids: Vec<&str> = txs.iter().map(|t| t["tx_id"].as_str().unwrap()).collect();
    assert!(tx_ids.contains(&tx_vault_id.as_str()));
    assert!(tx_ids.contains(&tx_std_id.as_str()));
    let miner_str = blk_by_height["header"]["miner"].as_str().unwrap();
    assert_eq!(
        parse_address_flexible_for_network(miner_str, Network::Devnet).unwrap(),
        alice.address()
    );
    assert_eq!(
        encode_address_for_network(&alice.address(), Network::Devnet),
        miner_str
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
}
