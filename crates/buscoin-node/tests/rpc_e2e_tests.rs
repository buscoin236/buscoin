use buscoin_cli::keystore::{Keystore, KeystoreTier};
use buscoin_core::address::decode_address;
use buscoin_core::params::{
    block_reward, CHAIN_ID, MAX_P2P_FRAME_BYTES, MAX_RPC_BODY_BYTES, MAX_SUPPLY_STOPS,
    MIN_FEE_PER_BYTE, STOPS_PER_BUS,
};
use buscoin_core::types::{Address, Transaction};
use buscoin_node::node::{NodeConfig, NodeHandle};
use buscoin_node::p2p::noise::{accept_noise, connect_noise, generate_static_keypair};
use buscoin_node::rpc::spawn_rpc;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

static E2E_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(label: &str, ext: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        Self {
            path: std::env::temp_dir()
                .join(format!("buscoin_e2e5_{label}_{pid}_{nanos}_{seq}.{ext}")),
        }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn spawn_node(db_path: PathBuf, miner_pubkey: Address) -> NodeHandle {
    NodeHandle::spawn(NodeConfig::for_test(
        db_path,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        miner_pubkey,
    ))
    .await
    .expect("node spawn should succeed")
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

#[derive(Deserialize)]
struct InfoResp {
    node_id: String,
    chain_id: u32,
    height: u64,
    tip_hash: String,
    emitted_supply: u64,
    max_supply: u64,
    current_block_reward: u64,
    peer_count: usize,
    mempool_size: usize,
}

#[derive(Deserialize)]
struct AccountResp {
    address: String,
    confirmed_balance: u64,
    confirmed_nonce: u64,
    next_pending_nonce: u64,
    pending_outgoing_total: u64,
}

#[tokio::test]
async fn noise_transport_multi_chunk_payload_over_65kb_and_oversized_guard() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let kp_server = generate_static_keypair().unwrap();
    let kp_client = generate_static_keypair().unwrap();

    // 150 KiB payload requires 3 Noise chunks (> 65,519 bytes each).
    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut transport, remote_pk) = accept_noise(stream, &kp_server.private).await.unwrap();
        assert_eq!(remote_pk.as_slice(), kp_client.public.as_slice());
        let received = transport.read_frame().await.unwrap().unwrap();
        assert_eq!(received, expected);
    });

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut client_t, remote_pk) = connect_noise(stream, &kp_client.private).await.unwrap();
    assert_eq!(remote_pk.as_slice(), kp_server.public.as_slice());
    client_t.write_frame(&payload).await.unwrap();
    // Oversized payload > MAX_P2P_FRAME_BYTES must be rejected cleanly.
    let too_big = vec![0u8; MAX_P2P_FRAME_BYTES + 1];
    assert!(client_t.write_frame(&too_big).await.is_err());

    server_task.await.unwrap();
}

#[tokio::test]
async fn e2e_three_node_noise_rpc_and_dual_tier_pq_offline_signing() {
    let db_a = TempPath::new("a", "redb");
    let db_b = TempPath::new("b", "redb");
    let db_c = TempPath::new("c", "redb");
    let ks_alice_path = TempPath::new("alice", "json");
    let ks_bob_path = TempPath::new("bob", "json");
    let ks_carol_path = TempPath::new("carol", "json");

    // Generate StandardHybrid keystore for Alice & Carol, and VaultDualPq keystore for Bob.
    let pw_alice = Zeroizing::new("alice-pq-passphrase".to_string());
    let pw_bob = Zeroizing::new("bob-vault-passphrase".to_string());
    let pw_carol = Zeroizing::new("carol-std-passphrase".to_string());

    let ks_alice = Keystore::generate(KeystoreTier::Standard, &pw_alice).unwrap();
    let ks_bob = Keystore::generate(KeystoreTier::Vault, &pw_bob).unwrap();
    let ks_carol = Keystore::generate(KeystoreTier::Standard, &pw_carol).unwrap();

    ks_alice.save_atomic(&ks_alice_path.path).unwrap();
    ks_bob.save_atomic(&ks_bob_path.path).unwrap();
    ks_carol.save_atomic(&ks_carol_path.path).unwrap();

    let alice_addr = decode_address(&ks_alice.address).unwrap();
    let bob_addr = decode_address(&ks_bob.address).unwrap();
    let carol_addr = decode_address(&ks_carol.address).unwrap();

    let miner_km = buscoin_core::crypto::KeyMaterial::generate_standard();
    let miner_a = miner_km.address();

    let node_a = spawn_node(db_a.path.clone(), miner_a).await;
    let node_b = spawn_node(db_b.path.clone(), miner_a).await;
    let node_c = spawn_node(db_c.path.clone(), miner_a).await;

    let rpc_b = spawn_rpc(
        node_b.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .unwrap();
    let rpc_c = spawn_rpc(
        node_c.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .unwrap();

    node_a.connect_peer(node_b.listen_addr).await.unwrap();
    node_c.connect_peer(node_b.listen_addr).await.unwrap();
    wait_until("topology ready", Duration::from_secs(5), || async {
        node_a.status().await.unwrap().peer_count == 1
            && node_b.status().await.unwrap().peer_count == 2
            && node_c.status().await.unwrap().peer_count == 1
    })
    .await;

    let client = reqwest::Client::new();

    // Mine 1 block to Alice and 1 block to Bob so both have ~6.87 BUS.
    node_a.mine_one_block(alice_addr).await.unwrap();
    let tip2 = node_a.mine_one_block(bob_addr).await.unwrap();

    wait_until(
        "B and C synced to height 2",
        Duration::from_secs(5),
        || async {
            node_b.tip_hash().await.unwrap() == tip2 && node_c.tip_hash().await.unwrap() == tip2
        },
    )
    .await;

    // Query Node B /v1/info for U-236 emission metadata.
    let info_b: InfoResp = client
        .get(format!("http://{rpc_b}/v1/info"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_b.node_id, hex::encode(node_b.node_id));
    assert_eq!(info_b.chain_id, CHAIN_ID);
    assert_eq!(info_b.height, 2);
    assert_eq!(info_b.tip_hash, hex::encode(tip2));
    assert_eq!(info_b.max_supply, MAX_SUPPLY_STOPS);
    assert_eq!(
        info_b.current_block_reward,
        block_reward(info_b.emitted_supply)
    );
    assert_eq!(info_b.peer_count, 2);
    assert_eq!(info_b.mempool_size, 0);

    // Decrypt Alice (StandardHybrid) and Bob (VaultDualPq) keystores locally.
    let km_alice = Keystore::load(&ks_alice_path.path)
        .unwrap()
        .decrypt_key_material(&pw_alice)
        .unwrap();
    let km_bob = Keystore::load(&ks_bob_path.path)
        .unwrap()
        .decrypt_key_material(&pw_bob)
        .unwrap();

    let alice_acct: AccountResp = client
        .get(format!("http://{rpc_b}/v1/account/{}", ks_alice.address))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_acct: AccountResp = client
        .get(format!("http://{rpc_b}/v1/account/{}", ks_bob.address))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_acct.confirmed_nonce, 0);
    assert_eq!(alice_acct.next_pending_nonce, 0);
    assert_eq!(bob_acct.confirmed_nonce, 0);
    assert_eq!(bob_acct.next_pending_nonce, 0);

    // Alice sends 1 StandardHybrid tx (~5.4 KB) to Carol.
    let alice_probe = Transaction::new_signed(&km_alice, carol_addr, STOPS_PER_BUS, 0, 0);
    let alice_fee = (alice_probe.encoded_size() as u64).saturating_mul(MIN_FEE_PER_BYTE);
    let alice_tx = Transaction::new_signed(&km_alice, carol_addr, STOPS_PER_BUS, alice_fee, 0);

    // Bob sends 5 chained VaultDualPq txs (~13.2 KB each -> ~66 KB total > 65,519 bytes!)
    // so mining them into Block 3 forces multi-chunk Noise_XX framing across B and C!
    let bob_probe = Transaction::new_signed(&km_bob, carol_addr, STOPS_PER_BUS, 0, 0);
    let bob_sz = bob_probe.encoded_size();
    assert!(
        bob_sz > 10_000,
        "expected ~13 KB VaultDualPq tx, got {bob_sz}"
    );
    let bob_fee = (bob_sz as u64).saturating_mul(MIN_FEE_PER_BYTE);
    let mut bob_txs = Vec::new();
    for nonce in 0..5u64 {
        bob_txs.push(Transaction::new_signed(
            &km_bob,
            carol_addr,
            STOPS_PER_BUS,
            bob_fee,
            nonce,
        ));
    }

    // Submit all 6 transactions via Node B's POST /v1/tx.
    for tx in std::iter::once(&alice_tx).chain(bob_txs.iter()) {
        let resp = client
            .post(format!("http://{rpc_b}/v1/tx"))
            .json(tx)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // Verify Bob's pending summary reflects all 5 queued VaultDualPq txs.
    let bob_pending: AccountResp = client
        .get(format!("http://{rpc_b}/v1/account/{}", ks_bob.address))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_pending.next_pending_nonce, 5);
    assert!(bob_pending.pending_outgoing_total > 5 * STOPS_PER_BUS);

    // Oversized RPC body (> 128 KiB) rejected cleanly.
    let oversized_resp = client
        .post(format!("http://{rpc_b}/v1/tx"))
        .body(vec![b'x'; MAX_RPC_BODY_BYTES + 128])
        .send()
        .await
        .unwrap();
    assert_eq!(
        oversized_resp.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE
    );

    // Wait for all 6 txs to gossip B -> A, then mine Block 3 (> 70 KB block) on A.
    wait_until(
        "all 6 txs in A mempool",
        Duration::from_secs(10),
        || async { node_a.mempool_len().await.unwrap() == 6 },
    )
    .await;

    let tip3 = node_a.mine_one_block(miner_a).await.unwrap();
    let mined_blk = node_a.get_block(tip3).await.unwrap().unwrap();
    assert!(
        mined_blk.encoded_size() > 65_535,
        "block size {} must exceed single Noise chunk to verify multi-chunk gossip",
        mined_blk.encoded_size()
    );

    wait_until(
        "C synced multi-chunk Block 3",
        Duration::from_secs(10),
        || async { node_c.tip_hash().await.unwrap() == tip3 },
    )
    .await;

    // Verify Carol's confirmed balance on Node C = 6 BUS.
    let carol_acct: AccountResp = client
        .get(format!("http://{rpc_c}/v1/account/{}", ks_carol.address))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(carol_acct.address, ks_carol.address);
    assert_eq!(carol_acct.confirmed_balance, 6 * STOPS_PER_BUS);

    // Verify Block 3 RPC response lists both scheme=1 (StandardHybrid) and scheme=2 (VaultDualPq).
    let blk3: serde_json::Value = client
        .get(format!("http://{rpc_c}/v1/block/3"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let schemes: Vec<u64> = blk3["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["scheme"].as_u64().unwrap())
        .collect();
    assert!(schemes.contains(&1));
    assert!(schemes.contains(&2));

    // Verify sum(balances) == tip_meta.emitted_supply across all 3 nodes.
    for node in [&node_a, &node_b, &node_c] {
        let st = node.status().await.unwrap();
        assert_eq!(st.tip_hash, tip3);
        assert_eq!(st.total_supply, st.emitted_supply);
    }

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn e2e_light_client_smt_proof_rpc_verification() {
    use buscoin_core::address::{encode_address, parse_address_flexible};
    use buscoin_core::crypto::{KeyMaterial, KeySeed};
    use buscoin_core::pow::meets_target;
    use buscoin_core::smt::{verify_smt_proof, SmtProof};
    use buscoin_core::types::{AccountState, BlockHeader, Hash};

    let db = TempPath::new("proof_rpc", "redb");
    let alice = KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [0x41; 32],
        mldsa65: [0x42; 32],
    });
    let unfunded = KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [0x43; 32],
        mldsa65: [0x44; 32],
    });

    let node = spawn_node(db.path.clone(), alice.address()).await;
    let rpc = spawn_rpc(
        node.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .unwrap();

    node.mine_one_block(alice.address()).await.unwrap();
    let tip2 = node.mine_one_block(alice.address()).await.unwrap();

    let client = reqwest::Client::new();
    let alice_b32 = encode_address(&alice.address());
    let unfunded_b32 = encode_address(&unfunded.address());

    let decode_hex32 = |s: &str| -> Hash { hex::decode(s).unwrap().try_into().unwrap() };

    // 1. Inclusion proof for funded Alice.
    let p_alice: serde_json::Value = client
        .get(format!("http://{rpc}/v1/proof/{alice_b32}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(p_alice["height"].as_u64().unwrap(), 2);
    assert_eq!(p_alice["block_hash"].as_str().unwrap(), hex::encode(tip2));

    let hdr_json = &p_alice["header"];
    let header = BlockHeader {
        version: hdr_json["version"].as_u64().unwrap() as u32,
        height: hdr_json["height"].as_u64().unwrap(),
        timestamp: hdr_json["timestamp"].as_u64().unwrap(),
        prev_hash: decode_hex32(hdr_json["prev_hash"].as_str().unwrap()),
        tx_root: decode_hex32(hdr_json["tx_root"].as_str().unwrap()),
        state_root: decode_hex32(hdr_json["state_root"].as_str().unwrap()),
        miner: parse_address_flexible(hdr_json["miner"].as_str().unwrap()).unwrap(),
        target: decode_hex32(hdr_json["target"].as_str().unwrap()),
        nonce: hdr_json["nonce"].as_u64().unwrap(),
    };
    assert_eq!(header.hash(), tip2);
    assert!(meets_target(&header.hash(), &header.target));

    let alice_acct = AccountState {
        balance: p_alice["account"]["balance"].as_u64().unwrap(),
        nonce: p_alice["account"]["nonce"].as_u64().unwrap(),
    };
    assert_eq!(
        alice_acct.balance,
        block_reward(block_reward(0))
            + block_reward(block_reward(0) + block_reward(block_reward(0)))
    );

    let parse_proof = |v: &serde_json::Value| -> SmtProof {
        let siblings: Vec<Hash> = v["proof"]["siblings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| decode_hex32(s.as_str().unwrap()))
            .collect();
        let leaf = v["proof"]["leaf"].as_object().map(|obj| {
            (
                parse_address_flexible(obj["address"].as_str().unwrap()).unwrap(),
                AccountState {
                    balance: obj["balance"].as_u64().unwrap(),
                    nonce: obj["nonce"].as_u64().unwrap(),
                },
            )
        });
        SmtProof { siblings, leaf }
    };

    let smt_proof_alice = parse_proof(&p_alice);
    assert!(verify_smt_proof(
        &header.state_root,
        &alice.address(),
        Some(&alice_acct),
        &smt_proof_alice
    ));

    // Tampered balance must fail light-client verification.
    let tampered_acct = AccountState {
        balance: alice_acct.balance + 1,
        nonce: alice_acct.nonce,
    };
    assert!(!verify_smt_proof(
        &header.state_root,
        &alice.address(),
        Some(&tampered_acct),
        &smt_proof_alice
    ));

    // 2. Non-inclusion proof for unfunded address.
    let p_unfunded: serde_json::Value = client
        .get(format!("http://{rpc}/v1/proof/{unfunded_b32}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(p_unfunded["account"].is_null());
    let smt_proof_unfunded = parse_proof(&p_unfunded);
    assert!(verify_smt_proof(
        &header.state_root,
        &unfunded.address(),
        None,
        &smt_proof_unfunded
    ));

    node.shutdown().await;
}
