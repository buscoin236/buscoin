use buscoin_core::consensus::{execute_block_txs, ConsensusError};
use buscoin_core::crypto::{KeyMaterial, KeySeed};
use buscoin_core::params::{
    GENESIS_TIMESTAMP, MAX_FUTURE_DRIFT_SECS, MAX_SUPPLY_STOPS, MIN_FEE_PER_BYTE, STOPS_PER_BUS,
    TARGET_BLOCK_TIME_SECS,
};
use buscoin_core::pow::mine_header;
use buscoin_core::types::{compute_tx_root, AccountState, Address, Block, Transaction};
use buscoin_storage::{ChainStore, StorageError, SubmitOutcome};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("buscoin_{label}_{pid}_{nanos}_{seq}.redb"));
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [seed; 32],
        mldsa65: [seed.wrapping_add(77); 32],
    })
}

fn signed_min_fee(sender: &KeyMaterial, to: Address, amount: u64, nonce: u64) -> Transaction {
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

fn total_supply(store: &ChainStore) -> u64 {
    store
        .snapshot_accounts()
        .unwrap()
        .values()
        .map(|a| a.balance)
        .sum()
}

#[test]
fn mtp_and_future_drift_timestamps_rejected() {
    let tmp = TempDb::new("mtp");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner = key(1);
    let genesis = store.ensure_genesis(miner.address()).unwrap();
    let state0 = store.snapshot_accounts().unwrap();

    let bad_old = build_and_mine(
        &store,
        genesis,
        miner.address(),
        GENESIS_TIMESTAMP,
        vec![],
        &state0,
    );
    let err = store
        .submit_block(bad_old, GENESIS_TIMESTAMP + 60)
        .unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::TimestampTooOld)
    ));

    let now = GENESIS_TIMESTAMP + 100;
    let bad_future = build_and_mine(
        &store,
        genesis,
        miner.address(),
        now + MAX_FUTURE_DRIFT_SECS + 1,
        vec![],
        &state0,
    );
    let err = store.submit_block(bad_future, now).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::TimestampTooFuture)
    ));

    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let blk1 = build_and_mine(&store, genesis, miner.address(), t1, vec![], &state0);
    let h1 = blk1.hash();
    assert!(matches!(
        store.submit_block(blk1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, .. }
    ));

    let state1 = store.snapshot_accounts().unwrap();
    let bad_b2 = build_and_mine(&store, h1, miner.address(), t1, vec![], &state1);
    let err = store.submit_block(bad_b2, t1 + 60).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::TimestampTooOld)
    ));
    assert_eq!(store.chain_tip().unwrap(), Some(h1));
}

#[test]
fn valid_heavier_fork_reorg_preserves_emitted_supply_invariant() {
    let tmp = TempDb::new("reorg");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner_a = key(10);
    let miner_b = key(11);
    let alice = key(12);
    let bob = key(13);

    let genesis = store.ensure_genesis(miner_a.address()).unwrap();
    let (_, meta0) = store.tip_meta().unwrap();
    let state0 = store.snapshot_accounts().unwrap();

    // Branch A: G -> A1 -> A2 (rewards go to miner_a, pays alice 2 BUS).
    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let tx_a1 = signed_min_fee(&miner_a, alice.address(), 2 * STOPS_PER_BUS, 0);
    let blk_a1 = build_and_mine(&store, genesis, miner_a.address(), t1, vec![tx_a1], &state0);
    let h_a1 = blk_a1.hash();
    assert!(matches!(
        store.submit_block(blk_a1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, hash, .. } if hash == h_a1
    ));

    let state_a1 = store.snapshot_accounts().unwrap();
    let t2 = t1 + TARGET_BLOCK_TIME_SECS;
    let blk_a2 = build_and_mine(&store, h_a1, miner_a.address(), t2, vec![], &state_a1);
    assert!(matches!(
        store.submit_block(blk_a2, t2).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 2, .. }
    ));

    // Branch B (heavier fork): G -> B1 -> B2 -> B3.
    let tb1 = t1 + 1;
    let tx_b1 = signed_min_fee(&miner_a, bob.address(), 3 * STOPS_PER_BUS, 0);
    let (state_b1, _, _, r1) = execute_block_txs(
        &state0,
        meta0.emitted_supply,
        miner_b.address(),
        std::slice::from_ref(&tx_b1),
    )
    .unwrap();
    let blk_b1 = build_and_mine(
        &store,
        genesis,
        miner_b.address(),
        tb1,
        vec![tx_b1],
        &state0,
    );
    let h_b1 = blk_b1.hash();
    assert!(matches!(
        store.submit_block(blk_b1, tb1).unwrap(),
        SubmitOutcome::StoredSideChain { height: 1, hash } if hash == h_b1
    ));

    let tb2 = tb1 + TARGET_BLOCK_TIME_SECS;
    let tx_b2 = signed_min_fee(&bob, bob.address(), STOPS_PER_BUS, 0);
    let emitted_b1 = meta0.emitted_supply + r1;
    let (state_b2, _, _, r2) = execute_block_txs(
        &state_b1,
        emitted_b1,
        miner_b.address(),
        std::slice::from_ref(&tx_b2),
    )
    .unwrap();
    let blk_b2 = build_and_mine(&store, h_b1, miner_b.address(), tb2, vec![tx_b2], &state_b1);
    let h_b2 = blk_b2.hash();
    let _ = store.submit_block(blk_b2, tb2).unwrap();

    let tb3 = tb2 + TARGET_BLOCK_TIME_SECS;
    let emitted_b2 = emitted_b1 + r2;
    let (expected_final_state, _, _, _) =
        execute_block_txs(&state_b2, emitted_b2, miner_b.address(), &[]).unwrap();
    let blk_b3 = build_and_mine(&store, h_b2, miner_b.address(), tb3, vec![], &state_b2);
    let h_b3 = blk_b3.hash();
    let out_b3 = store.submit_block(blk_b3, tb3).unwrap();
    assert!(matches!(
        out_b3,
        SubmitOutcome::Reorged { new_height: 3, new_tip, .. }
            | SubmitOutcome::ExtendedCanonical { height: 3, hash: new_tip, .. }
            if new_tip == h_b3
    ));

    let (tip, tip_meta) = store.tip_meta().unwrap();
    assert_eq!(tip, h_b3);
    assert_eq!(store.snapshot_accounts().unwrap(), expected_final_state);
    assert_eq!(
        store.get_account(&alice.address()).unwrap(),
        AccountState::default()
    );
    assert_eq!(store.get_account(&bob.address()).unwrap().nonce, 1);

    assert_eq!(total_supply(&store), tip_meta.emitted_supply);
    assert!(tip_meta.emitted_supply <= MAX_SUPPLY_STOPS);

    let blk_b3_copy = store.get_block(&h_b3).unwrap().unwrap();
    assert_eq!(
        store.submit_block(blk_b3_copy, tb3).unwrap(),
        SubmitOutcome::AlreadyKnown
    );
}

#[test]
fn malicious_heavier_fork_forged_state_root_and_invalid_tx_leave_canonical_intact() {
    let tmp = TempDb::new("malicious_fork");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner_a = key(20);
    let attacker = key(21);
    let victim = key(22);

    let genesis = store.ensure_genesis(miner_a.address()).unwrap();
    let (_, meta0) = store.tip_meta().unwrap();
    let state0 = store.snapshot_accounts().unwrap();

    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let blk_a1 = build_and_mine(&store, genesis, miner_a.address(), t1, vec![], &state0);
    let h_a1 = blk_a1.hash();
    assert!(matches!(
        store.submit_block(blk_a1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, hash, .. } if hash == h_a1
    ));

    let canonical_tip_before = store.chain_tip().unwrap();
    let canonical_state_before = store.snapshot_accounts().unwrap();

    let tb1 = t1 + 1;
    let (state_b1, _, _, _) =
        execute_block_txs(&state0, meta0.emitted_supply, attacker.address(), &[]).unwrap();
    let blk_b1 = build_and_mine(&store, genesis, attacker.address(), tb1, vec![], &state0);
    let h_b1 = blk_b1.hash();
    assert!(matches!(
        store.submit_block(blk_b1, tb1).unwrap(),
        SubmitOutcome::StoredSideChain { height: 1, hash } if hash == h_b1
    ));

    let tb2 = tb1 + TARGET_BLOCK_TIME_SECS;
    let mut forged = build_and_mine(&store, h_b1, attacker.address(), tb2, vec![], &state_b1);
    forged.header.state_root = [0xAA; 32];
    forged.header = mine_header(forged.header);
    let forged_hash = forged.hash();
    let err = store.submit_block(forged, tb2).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::BadStateRoot)
    ));
    assert_eq!(store.chain_tip().unwrap(), canonical_tip_before);
    assert_eq!(store.snapshot_accounts().unwrap(), canonical_state_before);
    assert!(store.get_block(&forged_hash).unwrap().is_none());

    let broke_tx = signed_min_fee(&victim, attacker.address(), 10 * STOPS_PER_BUS, 0);
    let mut broke_blk = build_and_mine(&store, h_b1, attacker.address(), tb2, vec![], &state_b1);
    broke_blk.header.tx_root = compute_tx_root(std::slice::from_ref(&broke_tx));
    broke_blk.transactions = vec![broke_tx];
    broke_blk.header = mine_header(broke_blk.header);
    let err = store.submit_block(broke_blk, tb2).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::InsufficientBalance)
    ));
    assert_eq!(store.chain_tip().unwrap(), canonical_tip_before);
    assert_eq!(store.snapshot_accounts().unwrap(), canonical_state_before);
}

#[test]
fn crash_persistence_reopen_preserves_tip_balances_and_nonces() {
    let tmp = TempDb::new("persistence");
    let miner = key(30);
    let alice = key(31);
    let bob = key(32);

    let (tip_before, state_before, emitted_before, h2) = {
        let store = ChainStore::open(&tmp.path).unwrap();
        let genesis = store.ensure_genesis(miner.address()).unwrap();
        let s0 = store.snapshot_accounts().unwrap();

        let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
        let tx1 = signed_min_fee(&miner, alice.address(), 3 * STOPS_PER_BUS, 0);
        let b1 = build_and_mine(&store, genesis, miner.address(), t1, vec![tx1], &s0);
        let h1 = b1.hash();
        store.submit_block(b1, t1).unwrap();

        let s1 = store.snapshot_accounts().unwrap();
        let t2 = t1 + TARGET_BLOCK_TIME_SECS;
        let tx2 = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);
        let b2 = build_and_mine(&store, h1, miner.address(), t2, vec![tx2], &s1);
        let h2 = b2.hash();
        store.submit_block(b2, t2).unwrap();

        let (tip, meta) = store.tip_meta().unwrap();
        let state = store.snapshot_accounts().unwrap();
        (tip, state, meta.emitted_supply, h2)
    };

    let reopened = ChainStore::open(&tmp.path).unwrap();
    let (tip_after, meta_after) = reopened.tip_meta().unwrap();
    assert_eq!(tip_after, tip_before);
    assert_eq!(tip_after, h2);
    assert_eq!(meta_after.emitted_supply, emitted_before);
    assert_eq!(reopened.snapshot_accounts().unwrap(), state_before);
    assert_eq!(reopened.get_account(&miner.address()).unwrap().nonce, 1);
    assert_eq!(reopened.get_account(&alice.address()).unwrap().nonce, 1);
    assert_eq!(reopened.get_account(&bob.address()).unwrap().nonce, 0);
    assert_eq!(total_supply(&reopened), meta_after.emitted_supply);
}
