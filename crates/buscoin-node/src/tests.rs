use crate::mempool::{Mempool, MempoolError};
use crate::miner::mine_parallel;
use buscoin_core::consensus::execute_block_txs;
use buscoin_core::crypto::{KeyMaterial, KeySeed};
use buscoin_core::params::{
    min_target, GENESIS_TIMESTAMP, MAX_MEMPOOL_BYTES, MAX_TXS_PER_BLOCK, MIN_FEE_PER_BYTE,
    STOPS_PER_BUS, TARGET_BLOCK_TIME_SECS,
};
use buscoin_core::pow::mine_header;
use buscoin_core::types::{AccountState, Address, Block, BlockHeader, Transaction};
use buscoin_storage::{ChainStore, SubmitOutcome};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEST_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("buscoin_m5_{label}_{pid}_{nanos}_{seq}.redb"));
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn std_key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [seed; 32],
        mldsa65: [seed.wrapping_add(55); 32],
    })
}

fn vault_key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::VaultDualPq {
        mldsa65: [seed; 32],
        slhdsa_shake128s: [seed.wrapping_add(33); 48],
    })
}

fn min_fee(sender: &KeyMaterial, to: Address, amount: u64, nonce: u64) -> Transaction {
    let probe = Transaction::new_signed(sender, to, amount, 0, nonce);
    let fee = (probe.encoded_size() as u64).saturating_mul(MIN_FEE_PER_BYTE);
    Transaction::new_signed(sender, to, amount, fee, nonce)
}

fn build_and_mine(
    store: &ChainStore,
    parent_hash: [u8; 32],
    miner: Address,
    timestamp: u64,
    txs: Vec<Transaction>,
    base_state: &BTreeMap<Address, AccountState>,
) -> Block {
    let mut blk = store
        .build_block_template(parent_hash, miner, timestamp, txs, base_state)
        .expect("template should build");
    blk.header = mine_header(blk.header);
    blk
}

#[test]
fn nonce_safe_byte_weighted_fee_scheduling() {
    let tmp = TempDb::new("sched");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner = std_key(1);
    let alice = std_key(2);
    let bob = std_key(3);
    let vault = vault_key(4);
    let carol = std_key(5);

    let genesis = store.ensure_genesis(miner.address()).unwrap();
    let mut prev = genesis;
    let mut ts = GENESIS_TIMESTAMP;

    // Mine 3 blocks to give miner enough stops (~20.6 BUS) to fund Alice, Bob, and Vault.
    for _ in 0..3 {
        ts += TARGET_BLOCK_TIME_SECS;
        let s = store.snapshot_accounts().unwrap();
        let blk = build_and_mine(&store, prev, miner.address(), ts, vec![], &s);
        prev = blk.hash();
        store.submit_block(blk, ts).unwrap();
    }

    ts += TARGET_BLOCK_TIME_SECS;
    let s3 = store.snapshot_accounts().unwrap();
    let fund_alice = min_fee(&miner, alice.address(), 5 * STOPS_PER_BUS, 0);
    let fund_bob = min_fee(&miner, bob.address(), 5 * STOPS_PER_BUS, 1);
    let fund_vault = min_fee(&miner, vault.address(), 5 * STOPS_PER_BUS, 2);
    let b4 = build_and_mine(
        &store,
        prev,
        miner.address(),
        ts,
        vec![fund_alice, fund_bob, fund_vault],
        &s3,
    );
    store.submit_block(b4, ts).unwrap();

    let mut mempool = Mempool::new();

    // 1. Byte-weighted comparison:
    //    - StandardHybrid (bob, ~5.4 KB) pays 20 stops/byte -> ~108k stops total fee
    //    - VaultDualPq (vault, ~13.2 KB) pays higher absolute fee (150k stops) but lower ~11.3 stops/byte!
    //    Bob's tx MUST be selected BEFORE Vault's tx.
    let bob_0 = Transaction::new_signed(&bob, carol.address(), STOPS_PER_BUS, 0, 0);
    let bob_fee = (bob_0.encoded_size() as u64) * 20;
    let bob_0 = Transaction::new_signed(&bob, carol.address(), STOPS_PER_BUS, bob_fee, 0);

    let vault_0 = Transaction::new_signed(&vault, carol.address(), STOPS_PER_BUS, 150_000, 0);
    assert!(vault_0.fee > bob_0.fee);
    assert!(vault_0.encoded_size() > bob_0.encoded_size() * 2);

    // 2. Nonce safety: Alice submits nonce=0 (1 stop/byte) and nonce=1 (50 stops/byte).
    let alice_0 = min_fee(&alice, carol.address(), STOPS_PER_BUS, 0);
    let alice_1_fee = (alice_0.encoded_size() as u64) * 50;
    let alice_1 = Transaction::new_signed(&alice, carol.address(), STOPS_PER_BUS, alice_1_fee, 1);

    mempool.insert(alice_0.clone(), &store).unwrap();
    mempool.insert(alice_1.clone(), &store).unwrap();
    mempool.insert(bob_0.clone(), &store).unwrap();
    mempool.insert(vault_0.clone(), &store).unwrap();

    let selected = mempool.select_for_block(MAX_TXS_PER_BLOCK, &store);
    assert_eq!(selected.len(), 4);
    // Expected order: Bob:0 (20/B) -> Vault:0 (~11.3/B) -> Alice:0 (1/B) -> Alice:1 (50/B unlocked).
    assert_eq!(selected[0].tx_id(), bob_0.tx_id());
    assert_eq!(selected[1].tx_id(), vault_0.tx_id());
    assert_eq!(selected[2].tx_id(), alice_0.tx_id());
    assert_eq!(selected[3].tx_id(), alice_1.tx_id());

    let (_, tip_meta) = store.tip_meta().unwrap();
    let s4 = store.snapshot_accounts().unwrap();
    assert!(execute_block_txs(&s4, tip_meta.emitted_supply, miner.address(), &selected).is_ok());
}

#[test]
fn rbf_cumulative_balance_and_eviction() {
    let tmp = TempDb::new("rbf");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner = std_key(10);
    let alice = std_key(11);
    let bob = std_key(12);
    let carol = std_key(13);

    let genesis = store.ensure_genesis(miner.address()).unwrap();
    let mut prev = genesis;
    let mut ts = GENESIS_TIMESTAMP;

    for _ in 0..3 {
        ts += TARGET_BLOCK_TIME_SECS;
        let s = store.snapshot_accounts().unwrap();
        let blk = build_and_mine(&store, prev, miner.address(), ts, vec![], &s);
        prev = blk.hash();
        store.submit_block(blk, ts).unwrap();
    }

    ts += TARGET_BLOCK_TIME_SECS;
    let s3 = store.snapshot_accounts().unwrap();
    let f1 = min_fee(&miner, alice.address(), 5 * STOPS_PER_BUS, 0);
    let f2 = min_fee(&miner, bob.address(), 5 * STOPS_PER_BUS, 1);
    let f3 = min_fee(&miner, carol.address(), 5 * STOPS_PER_BUS, 2);
    let b4 = build_and_mine(&store, prev, miner.address(), ts, vec![f1, f2, f3], &s3);
    store.submit_block(b4, ts).unwrap();

    let mut mempool = Mempool::with_limits(2, MAX_MEMPOOL_BYTES, 64);

    // Reject below MIN_FEE_PER_BYTE and nonce gap.
    let low_fee = Transaction::new_signed(&alice, bob.address(), STOPS_PER_BUS, 100, 0);
    assert!(matches!(
        mempool.insert(low_fee, &store),
        Err(MempoolError::FeeTooLow { .. })
    ));
    let gap_tx = min_fee(&alice, bob.address(), STOPS_PER_BUS, 1);
    assert!(matches!(
        mempool.insert(gap_tx, &store),
        Err(MempoolError::NonceGap {
            expected: 0,
            got: 1
        })
    ));

    // Insert Alice nonce=0 (fee 20_000 > min_fee ~5_400).
    let a0 = Transaction::new_signed(&alice, bob.address(), 3 * STOPS_PER_BUS, 20_000, 0);
    let a0_id = mempool.insert(a0, &store).unwrap();

    // RBF with < 10% bump fails.
    let a0_low_rbf = Transaction::new_signed(&alice, bob.address(), 3 * STOPS_PER_BUS, 21_999, 0);
    assert!(matches!(
        mempool.insert(a0_low_rbf, &store),
        Err(MempoolError::RbfFeeTooLow {
            required: 22_000,
            got: 21_999
        })
    ));

    // RBF with >= 10% bump succeeds.
    let a0_good_rbf = Transaction::new_signed(&alice, bob.address(), 3 * STOPS_PER_BUS, 22_000, 0);
    let a0_new_id = mempool.insert(a0_good_rbf, &store).unwrap();
    assert!(!mempool.contains(&a0_id));
    assert!(mempool.contains(&a0_new_id));

    // Chained tx overspending cumulative balance fails.
    let a1_overspend = Transaction::new_signed(&alice, bob.address(), 3 * STOPS_PER_BUS, 10_000, 1);
    assert!(matches!(
        mempool.insert(a1_overspend, &store),
        Err(MempoolError::InsufficientBalance { .. })
    ));

    // Fill mempool (limit=2) with Bob's lower fee-rate tx (10_000).
    let b0 = Transaction::new_signed(&bob, alice.address(), STOPS_PER_BUS, 10_000, 0);
    let b0_id = mempool.insert(b0, &store).unwrap();
    assert_eq!(mempool.len(), 2);

    // Carol paying equal fee-rate (10_000) cannot evict Bob.
    let c0_tie = Transaction::new_signed(&carol, alice.address(), STOPS_PER_BUS, 10_000, 0);
    assert!(matches!(
        mempool.insert(c0_tie, &store),
        Err(MempoolError::MempoolFull)
    ));

    // Carol paying strictly higher fee-rate (12_000) evicts Bob's tail tx.
    let c0_higher = Transaction::new_signed(&carol, alice.address(), STOPS_PER_BUS, 12_000, 0);
    let c0_id = mempool.insert(c0_higher, &store).unwrap();
    assert_eq!(mempool.len(), 2);
    assert!(!mempool.contains(&b0_id));
    assert!(mempool.contains(&c0_id));
    assert!(mempool.contains(&a0_new_id));
}

#[test]
fn reorg_resurrection_requeues_and_mines_orphaned_tx() {
    let tmp = TempDb::new("resurrect");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner_a = std_key(20);
    let miner_b = std_key(21);
    let alice = std_key(22);
    let bob = std_key(23);

    let genesis = store.ensure_genesis(miner_a.address()).unwrap();
    let s0 = store.snapshot_accounts().unwrap();

    // Block 1 (common ancestor): fund Alice with 5 BUS.
    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let fund = min_fee(&miner_a, alice.address(), 5 * STOPS_PER_BUS, 0);
    let blk1 = build_and_mine(&store, genesis, miner_a.address(), t1, vec![fund], &s0);
    let h1 = blk1.hash();
    store.submit_block(blk1, t1).unwrap();
    let s1 = store.snapshot_accounts().unwrap();
    let (_, meta1) = store.tip_meta().unwrap();

    let mut mempool = Mempool::new();
    let alice_tx = min_fee(&alice, bob.address(), 2 * STOPS_PER_BUS, 0);
    let alice_tx_id = mempool.insert(alice_tx.clone(), &store).unwrap();
    assert!(mempool.contains(&alice_tx_id));

    // Branch A #2 mines Alice's tx.
    let t2a = t1 + TARGET_BLOCK_TIME_SECS;
    let selected = mempool.select_for_block(MAX_TXS_PER_BLOCK, &store);
    assert_eq!(selected.len(), 1);
    let blk_a2 = build_and_mine(&store, h1, miner_a.address(), t2a, selected, &s1);
    let out_a2 = store.submit_block(blk_a2, t2a).unwrap();
    mempool.on_chain_update(&out_a2, &store);
    assert!(!mempool.contains(&alice_tx_id));
    assert_eq!(
        store.get_account(&bob.address()).unwrap().balance,
        2 * STOPS_PER_BUS
    );

    // Branch B #2 & #3 reorg Branch A #2 out without Alice's tx.
    let t2b = t1 + TARGET_BLOCK_TIME_SECS + 1;
    let (s_b2, _, _, r2b) =
        execute_block_txs(&s1, meta1.emitted_supply, miner_b.address(), &[]).unwrap();
    let blk_b2 = build_and_mine(&store, h1, miner_b.address(), t2b, vec![], &s1);
    let h_b2 = blk_b2.hash();
    let out_b2 = store.submit_block(blk_b2, t2b).unwrap();
    assert!(matches!(out_b2, SubmitOutcome::StoredSideChain { .. }));

    let t3b = t2b + TARGET_BLOCK_TIME_SECS;
    let _ = r2b;
    let blk_b3 = build_and_mine(&store, h_b2, miner_b.address(), t3b, vec![], &s_b2);
    let h_b3 = blk_b3.hash();
    let out_b3 = store.submit_block(blk_b3, t3b).unwrap();
    assert!(matches!(out_b3, SubmitOutcome::Reorged { .. }));

    assert_eq!(store.get_account(&bob.address()).unwrap().balance, 0);
    mempool.on_chain_update(&out_b3, &store);
    assert!(mempool.contains(&alice_tx_id));

    // Branch B #4 mines the resurrected tx.
    let s_b3 = store.snapshot_accounts().unwrap();
    let t4b = t3b + TARGET_BLOCK_TIME_SECS;
    let txs_b4 = mempool.select_for_block(MAX_TXS_PER_BLOCK, &store);
    assert_eq!(txs_b4.len(), 1);
    let blk_b4 = build_and_mine(&store, h_b3, miner_b.address(), t4b, txs_b4, &s_b3);
    let out_b4 = store.submit_block(blk_b4, t4b).unwrap();
    mempool.on_chain_update(&out_b4, &store);

    assert!(!mempool.contains(&alice_tx_id));
    assert_eq!(
        store.get_account(&bob.address()).unwrap().balance,
        2 * STOPS_PER_BUS
    );
    let (_, meta4) = store.tip_meta().unwrap();
    let actual_supply: u64 = store
        .snapshot_accounts()
        .unwrap()
        .values()
        .map(|a| a.balance)
        .sum();
    assert_eq!(actual_supply, meta4.emitted_supply);
}

#[test]
fn miner_fast_cancellation() {
    let template = BlockHeader::new_template(
        1,
        GENESIS_TIMESTAMP + 60,
        [0u8; 32],
        [0u8; 32],
        [0u8; 32],
        [1u8; 32],
        min_target().to_be_bytes::<32>(),
    );

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);
    let flip_time = Arc::new(std::sync::Mutex::new(None));
    let flip_time_worker = Arc::clone(&flip_time);

    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        *flip_time_worker.lock().unwrap() = Some(Instant::now());
        cancel_worker.store(true, Ordering::Relaxed);
    });

    let result = mine_parallel(template, cancel, 4);
    let finished = Instant::now();
    handle.join().unwrap();

    assert!(result.is_none());
    let flipped = flip_time.lock().unwrap().unwrap();
    let stop_latency = finished.duration_since(flipped);
    assert!(
        stop_latency < Duration::from_millis(100),
        "miner took {stop_latency:?} to stop after cancel"
    );
}
