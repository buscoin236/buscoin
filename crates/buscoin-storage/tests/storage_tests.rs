use buscoin_core::consensus::ConsensusError;
use buscoin_core::crypto::{KeyMaterial, KeySeed};
use buscoin_core::params::{
    GENESIS_TIMESTAMP, MAX_FUTURE_DRIFT_SECS, MAX_SUPPLY_STOPS, MIN_FEE_PER_BYTE, STOPS_PER_BUS,
    TARGET_BLOCK_TIME_SECS,
};
use buscoin_core::pow::mine_header;
use buscoin_core::smt::verify_smt_proof;
use buscoin_core::types::{compute_tx_root, AccountState, Address, Block, Transaction};
use buscoin_storage::{ChainStore, StorageError, SubmitOutcome};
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
) -> Block {
    let mut blk = store
        .build_block_template(parent_hash, miner, timestamp, txs)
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

    let bad_old = build_and_mine(&store, genesis, miner.address(), GENESIS_TIMESTAMP, vec![]);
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
    );
    let err = store.submit_block(bad_future, now).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::TimestampTooFuture)
    ));

    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let blk1 = build_and_mine(&store, genesis, miner.address(), t1, vec![]);
    let h1 = blk1.hash();
    assert!(matches!(
        store.submit_block(blk1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, .. }
    ));

    let bad_b2 = build_and_mine(&store, h1, miner.address(), t1, vec![]);
    let err = store.submit_block(bad_b2, t1 + 60).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Consensus(ConsensusError::TimestampTooOld)
    ));
    assert_eq!(store.chain_tip().unwrap(), Some(h1));
    store.verify_smt_integrity().unwrap();
}

#[test]
fn valid_heavier_fork_reorg_preserves_emitted_supply_and_smt_integrity() {
    let tmp = TempDb::new("reorg");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner_a = key(10);
    let miner_b = key(11);
    let alice = key(12);
    let bob = key(13);

    let genesis = store.ensure_genesis(miner_a.address()).unwrap();
    store.verify_smt_integrity().unwrap();

    // Branch A: G -> A1 -> A2 (rewards go to miner_a, pays alice 2 BUS).
    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let tx_a1 = signed_min_fee(&miner_a, alice.address(), 2 * STOPS_PER_BUS, 0);
    let blk_a1 = build_and_mine(&store, genesis, miner_a.address(), t1, vec![tx_a1]);
    let h_a1 = blk_a1.hash();
    assert!(matches!(
        store.submit_block(blk_a1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, hash, .. } if hash == h_a1
    ));

    let t2 = t1 + TARGET_BLOCK_TIME_SECS;
    let blk_a2 = build_and_mine(&store, h_a1, miner_a.address(), t2, vec![]);
    assert!(matches!(
        store.submit_block(blk_a2, t2).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 2, .. }
    ));
    store.verify_smt_integrity().unwrap();

    // Branch B (heavier fork): G -> B1 -> B2 -> B3.
    let tb1 = t1 + 1;
    let tx_b1 = signed_min_fee(&miner_a, bob.address(), 3 * STOPS_PER_BUS, 0);
    let blk_b1 = build_and_mine(&store, genesis, miner_b.address(), tb1, vec![tx_b1]);
    let h_b1 = blk_b1.hash();
    assert!(matches!(
        store.submit_block(blk_b1, tb1).unwrap(),
        SubmitOutcome::StoredSideChain { height: 1, hash } if hash == h_b1
    ));

    let tb2 = tb1 + TARGET_BLOCK_TIME_SECS;
    let tx_b2 = signed_min_fee(&bob, bob.address(), STOPS_PER_BUS, 0);
    let blk_b2 = build_and_mine(&store, h_b1, miner_b.address(), tb2, vec![tx_b2]);
    let h_b2 = blk_b2.hash();
    let _ = store.submit_block(blk_b2, tb2).unwrap();

    let tb3 = tb2 + TARGET_BLOCK_TIME_SECS;
    let blk_b3 = build_and_mine(&store, h_b2, miner_b.address(), tb3, vec![]);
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
    assert_eq!(
        store.get_account(&alice.address()).unwrap(),
        AccountState::default()
    );
    assert_eq!(store.get_account(&bob.address()).unwrap().nonce, 1);

    assert_eq!(total_supply(&store), tip_meta.emitted_supply);
    assert!(tip_meta.emitted_supply <= MAX_SUPPLY_STOPS);
    store.verify_smt_integrity().unwrap();

    // Verify SMT inclusion proof for Bob (funded) and non-inclusion proof for Alice (reverted).
    let bob_proof = store.get_account_proof(&bob.address()).unwrap();
    assert!(bob_proof.account.is_some());
    assert!(verify_smt_proof(
        &bob_proof.header.state_root,
        &bob.address(),
        bob_proof.account.as_ref(),
        &bob_proof.proof
    ));

    let alice_proof = store.get_account_proof(&alice.address()).unwrap();
    assert!(alice_proof.account.is_none());
    assert!(verify_smt_proof(
        &alice_proof.header.state_root,
        &alice.address(),
        None,
        &alice_proof.proof
    ));

    let blk_b3_copy = store.get_block(&h_b3).unwrap().unwrap();
    assert_eq!(
        store.submit_block(blk_b3_copy, tb3).unwrap(),
        SubmitOutcome::AlreadyKnown
    );
}

#[test]
fn malicious_heavier_fork_forged_state_root_and_invalid_tx_leave_smt_intact() {
    let tmp = TempDb::new("malicious_fork");
    let store = ChainStore::open(&tmp.path).unwrap();
    let miner_a = key(20);
    let attacker = key(21);
    let victim = key(22);

    let genesis = store.ensure_genesis(miner_a.address()).unwrap();
    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let blk_a1 = build_and_mine(&store, genesis, miner_a.address(), t1, vec![]);
    let h_a1 = blk_a1.hash();
    assert!(matches!(
        store.submit_block(blk_a1, t1).unwrap(),
        SubmitOutcome::ExtendedCanonical { height: 1, hash, .. } if hash == h_a1
    ));

    let canonical_tip_before = store.chain_tip().unwrap();
    let canonical_state_before = store.snapshot_accounts().unwrap();

    let tb1 = t1 + 1;
    let blk_b1 = build_and_mine(&store, genesis, attacker.address(), tb1, vec![]);
    let h_b1 = blk_b1.hash();
    assert!(matches!(
        store.submit_block(blk_b1, tb1).unwrap(),
        SubmitOutcome::StoredSideChain { height: 1, hash } if hash == h_b1
    ));

    let tb2 = tb1 + TARGET_BLOCK_TIME_SECS;
    let mut forged = build_and_mine(&store, h_b1, attacker.address(), tb2, vec![]);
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
    store.verify_smt_integrity().unwrap();

    let broke_tx = signed_min_fee(&victim, attacker.address(), 10 * STOPS_PER_BUS, 0);
    let mut broke_blk = build_and_mine(&store, h_b1, attacker.address(), tb2, vec![]);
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
    store.verify_smt_integrity().unwrap();
}

#[test]
fn crash_persistence_reopen_preserves_tip_balances_nonces_and_smt() {
    let tmp = TempDb::new("persistence");
    let miner = key(30);
    let alice = key(31);
    let bob = key(32);

    let (tip_before, state_before, emitted_before, h2) = {
        let store = ChainStore::open(&tmp.path).unwrap();
        let genesis = store.ensure_genesis(miner.address()).unwrap();

        let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
        let tx1 = signed_min_fee(&miner, alice.address(), 3 * STOPS_PER_BUS, 0);
        let b1 = build_and_mine(&store, genesis, miner.address(), t1, vec![tx1]);
        let h1 = b1.hash();
        store.submit_block(b1, t1).unwrap();

        let t2 = t1 + TARGET_BLOCK_TIME_SECS;
        let tx2 = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);
        let b2 = build_and_mine(&store, h1, miner.address(), t2, vec![tx2]);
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
    reopened.verify_smt_integrity().unwrap();

    let proof = reopened.get_account_proof(&bob.address()).unwrap();
    assert!(verify_smt_proof(
        &proof.header.state_root,
        &bob.address(),
        proof.account.as_ref(),
        &proof.proof
    ));
}

#[test]
fn atomic_tx_index_across_reorgs_and_explorer_queries() {
    use buscoin_storage::BlockId;

    let tmp = TempDb::new("tx_index_reorg");
    let store = ChainStore::open(&tmp.path).unwrap();

    let alice = key(40);
    let bob = key(41);
    let carol = key(42);
    let genesis = store.ensure_genesis(alice.address()).unwrap();

    // Common base block #1 so Alice and Bob both have funds before branching.
    let t1 = GENESIS_TIMESTAMP + TARGET_BLOCK_TIME_SECS;
    let tx_fund_bob = signed_min_fee(&alice, bob.address(), 2 * STOPS_PER_BUS, 0);
    let b1 = build_and_mine(
        &store,
        genesis,
        bob.address(),
        t1,
        vec![tx_fund_bob.clone()],
    );
    let h1 = b1.hash();
    store.submit_block(b1, t1).unwrap();

    // Fork A #2 confirms tx_a (Alice -> Carol).
    let ta2 = t1 + TARGET_BLOCK_TIME_SECS;
    let tx_a = signed_min_fee(&alice, carol.address(), STOPS_PER_BUS, 1);
    let tx_a_id = tx_a.tx_id();
    let a2 = build_and_mine(&store, h1, alice.address(), ta2, vec![tx_a]);
    let h_a2 = a2.hash();
    store.submit_block(a2, ta2).unwrap();

    let loc_a = store
        .get_tx_location(&tx_a_id)
        .unwrap()
        .expect("tx_a must be indexed");
    assert_eq!(loc_a.0, h_a2);
    assert_eq!(loc_a.1, 2);
    assert_eq!(loc_a.2, 0);

    // Fork B #2 (side chain) and #3 (heavier!) confirms tx_b (Bob -> Carol) without tx_a.
    let tb2 = t1 + TARGET_BLOCK_TIME_SECS + 1;
    let tx_b = signed_min_fee(&bob, carol.address(), STOPS_PER_BUS, 0);
    let tx_b_id = tx_b.tx_id();
    let b2 = build_and_mine(&store, h1, bob.address(), tb2, vec![tx_b]);
    let h_b2 = b2.hash();
    store.submit_block(b2, tb2).unwrap();
    // Before reorg completes, tx_a is still canonical and tx_b is NOT in canonical TX_INDEX.
    assert!(store.get_tx_location(&tx_a_id).unwrap().is_some());
    assert!(store.get_tx_location(&tx_b_id).unwrap().is_none());

    let tb3 = tb2 + TARGET_BLOCK_TIME_SECS;
    let b3 = build_and_mine(&store, h_b2, bob.address(), tb3, vec![]);
    let h_b3 = b3.hash();
    let outcome = store.submit_block(b3, tb3).unwrap();
    assert!(matches!(
        outcome,
        SubmitOutcome::Reorged { new_height: 3, .. }
    ));

    // After reorg: tx_a MUST be removed from TX_INDEX; tx_b MUST be indexed on Fork B #2.
    assert!(store.get_tx_location(&tx_a_id).unwrap().is_none());
    let loc_b = store
        .get_tx_location(&tx_b_id)
        .unwrap()
        .expect("tx_b must be indexed after reorg");
    assert_eq!(loc_b.0, h_b2);
    assert_eq!(loc_b.1, 2);
    assert_eq!(loc_b.2, 0);
    assert_eq!(loc_b.3.tx_id(), tx_b_id);

    // Explorer read helpers: recent blocks (with pagination) & details by height/hash.
    let recent = store.get_recent_headers(2, None).unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].height, 3);
    assert_eq!(recent[0].hash, h_b3);
    assert_eq!(recent[1].height, 2);
    assert_eq!(recent[1].hash, h_b2);

    let older = store.get_recent_headers(10, Some(2)).unwrap();
    assert_eq!(older.len(), 2);
    assert_eq!(older[0].height, 1);
    assert_eq!(older[1].height, 0);
    assert!(store.get_recent_headers(10, Some(0)).unwrap().is_empty());

    let by_h = store
        .get_block_by_hash_or_height(BlockId::Height(2))
        .unwrap()
        .unwrap();
    assert_eq!(by_h.hash, h_b2);
    assert_eq!(by_h.tx_count, 1);
    let by_hash = store
        .get_block_by_hash_or_height(BlockId::Hash(h_b3))
        .unwrap()
        .unwrap();
    assert_eq!(by_hash.header.height, 3);
    store.verify_smt_integrity().unwrap();
}
