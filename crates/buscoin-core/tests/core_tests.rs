use buscoin_core::consensus::{execute_block_txs, validate_block_structure, ConsensusError};
use buscoin_core::crypto::{
    derive_address, KeyMaterial, KeySeed, PublicKeyBundle, SignatureBundle,
};
use buscoin_core::params::{
    block_reward, max_target, min_target, CHAIN_ID, LWMA_WINDOW, MAX_SUPPLY_STOPS,
    MAX_TARGET_BYTES, MIN_FEE_PER_BYTE, PROTOCOL_VERSION, STOPS_PER_BUS, TARGET_BLOCK_TIME_SECS,
    U236_HALF_LIFE_BLOCKS,
};
use buscoin_core::pow::{
    block_work, lwma_next_target, median_time_past, meets_target, mine_header,
};
use buscoin_core::smt::{compute_smt_root, InMemorySmtStore, EMPTY_HASH};
use buscoin_core::types::{
    compute_tx_root, decode_block_bounded, decode_tx_bounded, AccountState, Address, Block,
    BlockHeader, Transaction,
};
use ruint::aliases::U256;
use std::collections::BTreeMap;

fn standard_key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::StandardHybrid {
        ed25519: [seed; 32],
        mldsa65: [seed.wrapping_add(100); 32],
    })
}

fn vault_key(seed: u8) -> KeyMaterial {
    KeyMaterial::from_seed(KeySeed::VaultDualPq {
        mldsa65: [seed; 32],
        slhdsa_shake128s: [seed.wrapping_add(50); 48],
    })
}

fn min_valid_fee(tx: &Transaction) -> u64 {
    (tx.encoded_size() as u64).saturating_mul(MIN_FEE_PER_BYTE)
}

fn signed_min_fee(sender: &KeyMaterial, to: Address, amount: u64, nonce: u64) -> Transaction {
    let probe = Transaction::new_signed(sender, to, amount, 0, nonce);
    let fee = min_valid_fee(&probe);
    Transaction::new_signed(sender, to, amount, fee, nonce)
}

fn state_with(
    entries: &[(Address, u64, u64)],
) -> (BTreeMap<Address, AccountState>, InMemorySmtStore) {
    let mut map = BTreeMap::new();
    let mut smt_store = InMemorySmtStore::new();
    {
        let mut smt = buscoin_core::smt::SparseMerkleTree::new(&mut smt_store);
        for (a, balance, nonce) in entries {
            let st = AccountState {
                balance: *balance,
                nonce: *nonce,
            };
            if !st.is_empty() {
                smt.update(*a, Some(st.clone())).unwrap();
                map.insert(*a, st);
            }
        }
    }
    (map, smt_store)
}

fn apply_modified(
    map: &mut BTreeMap<Address, AccountState>,
    modified: &BTreeMap<Address, AccountState>,
) {
    for (addr, acct) in modified {
        if acct.is_empty() {
            map.remove(addr);
        } else {
            map.insert(*addr, acct.clone());
        }
    }
}

#[test]
fn u236_supply_decay_math_and_cap() {
    assert_eq!(block_reward(0), 6_878_605);
    assert_eq!(block_reward(MAX_SUPPLY_STOPS), 0);
    assert_eq!(block_reward(MAX_SUPPLY_STOPS + 123_456), 0);

    let mut emitted: u64 = 0;
    for _ in 0..U236_HALF_LIFE_BLOCKS {
        let r = block_reward(emitted);
        emitted = emitted.checked_add(r).unwrap();
        assert!(emitted <= MAX_SUPPLY_STOPS);
    }

    let half_supply = MAX_SUPPLY_STOPS / 2;
    let diff = emitted.abs_diff(half_supply);
    assert!(
        diff * 10_000 < half_supply,
        "emitted {emitted} deviated from 50% ({half_supply}) by {diff} (>0.01%)"
    );
}

#[test]
fn dual_tier_pq_signatures_and_tamper_resistance() {
    let std_sender = standard_key(1);
    let vault_sender = vault_key(2);
    let recipient = standard_key(3).address();

    let std_tx = signed_min_fee(&std_sender, recipient, 5 * STOPS_PER_BUS, 0);
    assert!(std_tx.verify_signature());

    let mut bad_ed = std_tx.clone();
    if let SignatureBundle::StandardHybrid {
        ref mut ed25519, ..
    } = bad_ed.signature
    {
        ed25519[0] ^= 0x01;
    }
    assert!(!bad_ed.verify_signature());

    let mut bad_ml = std_tx.clone();
    if let SignatureBundle::StandardHybrid {
        ref mut mldsa65, ..
    } = bad_ml.signature
    {
        mldsa65[10] ^= 0x01;
    }
    assert!(!bad_ml.verify_signature());

    let vault_tx = signed_min_fee(&vault_sender, recipient, 5 * STOPS_PER_BUS, 0);
    assert!(vault_tx.verify_signature());

    let mut bad_v_ml = vault_tx.clone();
    if let SignatureBundle::VaultDualPq {
        ref mut mldsa65, ..
    } = bad_v_ml.signature
    {
        mldsa65[5] ^= 0x01;
    }
    assert!(!bad_v_ml.verify_signature());

    let mut bad_v_slh = vault_tx.clone();
    if let SignatureBundle::VaultDualPq {
        ref mut slhdsa_shake128s,
        ..
    } = bad_v_slh.signature
    {
        slhdsa_shake128s[42] ^= 0x01;
    }
    assert!(!bad_v_slh.verify_signature());

    let attacker = standard_key(9);
    let mut subst = signed_min_fee(&attacker, recipient, 5 * STOPS_PER_BUS, 0);
    subst.from = std_sender.address();
    assert_ne!(derive_address(&subst.public_key), subst.from);
    assert!(!subst.verify_signature());

    let mut bad_len = std_tx.clone();
    if let PublicKeyBundle::StandardHybrid {
        ref mut mldsa65, ..
    } = bad_len.public_key
    {
        mldsa65.pop();
    }
    assert!(!bad_len.verify_signature());
}

#[test]
fn wrong_chain_id_and_below_min_fee_rate_rejected() {
    let alice = standard_key(4);
    let bob = standard_key(5);
    let miner = standard_key(6);

    let mut mutated = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);
    mutated.chain_id = CHAIN_ID ^ 0xFF;
    assert!(!mutated.verify_signature());

    let (state, mut smt_store) = state_with(&[(alice.address(), 10 * STOPS_PER_BUS, 0)]);
    let err =
        execute_block_txs(&state, &mut smt_store, 0, miner.address(), &[mutated]).unwrap_err();
    assert!(matches!(err, ConsensusError::InvalidSignature));

    let low_fee_tx = Transaction::new_signed(&alice, bob.address(), STOPS_PER_BUS, 100, 0);
    let tx_root = compute_tx_root(std::slice::from_ref(&low_fee_tx));
    let header = mine_header(BlockHeader::new_template(
        1,
        1_766_400_060,
        [0u8; 32],
        tx_root,
        [0u8; 32],
        miner.address(),
        MAX_TARGET_BYTES,
    ));
    let blk = Block {
        header,
        transactions: vec![low_fee_tx],
    };
    let err = validate_block_structure(&blk).unwrap_err();
    assert!(matches!(err, ConsensusError::FeeBelowMinRate { .. }));
}

#[test]
fn nonce_replay_rejected_within_and_across_blocks() {
    let alice = standard_key(7);
    let bob = standard_key(8);
    let miner = standard_key(9);
    let (mut state, mut smt_store) = state_with(&[(alice.address(), 10 * STOPS_PER_BUS, 0)]);

    let tx0 = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);
    let err = execute_block_txs(
        &state,
        &mut smt_store.clone(),
        0,
        miner.address(),
        &[tx0.clone(), tx0.clone()],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ConsensusError::BadNonce {
            expected: 1,
            got: 0
        }
    ));

    let tr0 = execute_block_txs(
        &state,
        &mut smt_store,
        0,
        miner.address(),
        std::slice::from_ref(&tx0),
    )
    .unwrap();
    apply_modified(&mut state, &tr0.modified_accounts);

    let err2 =
        execute_block_txs(&state, &mut smt_store, tr0.reward, miner.address(), &[tx0]).unwrap_err();
    assert!(matches!(
        err2,
        ConsensusError::BadNonce {
            expected: 1,
            got: 0
        }
    ));
}

#[test]
fn self_transfer_preserves_supply_and_updates_nonce() {
    let alice = standard_key(10);
    let miner = standard_key(11);
    let initial = 5 * STOPS_PER_BUS;
    let (mut state, mut smt_store) = state_with(&[(alice.address(), initial, 0)]);

    let tx = signed_min_fee(&alice, alice.address(), 2 * STOPS_PER_BUS, 0);
    let fee = tx.fee;
    let tr = execute_block_txs(
        &state,
        &mut smt_store,
        0,
        miner.address(),
        std::slice::from_ref(&tx),
    )
    .unwrap();
    apply_modified(&mut state, &tr.modified_accounts);

    assert_eq!(state[&alice.address()].balance, initial - fee);
    assert_eq!(state[&alice.address()].nonce, 1);
    assert_eq!(state[&miner.address()].balance, tr.reward + fee);
    assert_eq!(
        state.values().map(|a| a.balance).sum::<u64>(),
        initial + tr.reward
    );
    assert_eq!(tr.state_root, compute_smt_root(&state).unwrap());

    let alice_undos: Vec<_> = tr
        .undo_log
        .entries
        .iter()
        .filter(|(a, _)| *a == alice.address())
        .collect();
    assert_eq!(alice_undos.len(), 1);
}

#[test]
fn lwma_scales_faster_vs_slower_blocks_and_handles_edge_cases() {
    assert_eq!(lwma_next_target(&[]), MAX_TARGET_BYTES);

    let base_target = max_target() / U256::from(16u64);
    let base_target_bytes = base_target.to_be_bytes::<32>();

    let make_chain = |interval: u64| -> Vec<BlockHeader> {
        let mut ts = 1_766_400_000u64;
        (0..=LWMA_WINDOW)
            .map(|h| {
                let hdr = BlockHeader {
                    version: PROTOCOL_VERSION,
                    height: h as u64,
                    timestamp: ts,
                    prev_hash: [0u8; 32],
                    tx_root: [0u8; 32],
                    state_root: [0u8; 32],
                    miner: [0u8; 32],
                    target: base_target_bytes,
                    nonce: 0,
                };
                ts += interval;
                hdr
            })
            .collect()
    };

    let steady = U256::from_be_bytes(lwma_next_target(&make_chain(TARGET_BLOCK_TIME_SECS)));
    let faster = U256::from_be_bytes(lwma_next_target(&make_chain(TARGET_BLOCK_TIME_SECS / 2)));
    let slower = U256::from_be_bytes(lwma_next_target(&make_chain(TARGET_BLOCK_TIME_SECS * 2)));

    assert_eq!(steady, base_target);
    assert!(faster < steady);
    assert!(slower > steady);
    assert!(slower <= max_target());
    assert!(faster >= min_target());
    assert!(block_work(&faster.to_be_bytes::<32>()) > block_work(&steady.to_be_bytes::<32>()));
    assert!(!meets_target(&[0u8; 32], &[0u8; 32]));
}

#[test]
fn median_time_past_behavior() {
    assert_eq!(median_time_past(&[]), 0);
    assert_eq!(median_time_past(&[42]), 42);
    assert_eq!(median_time_past(&[30, 10, 20]), 20);
}

#[test]
fn domain_separated_merkle_and_state_roots_differ() {
    let alice = standard_key(12);
    let bob = standard_key(13);
    let tx = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);

    assert_ne!(tx.tx_id(), tx.signing_digest());
    assert_ne!(compute_tx_root(std::slice::from_ref(&tx)), tx.tx_id());

    let empty_state = BTreeMap::new();
    assert_eq!(compute_smt_root(&empty_state).unwrap(), EMPTY_HASH);
}

#[test]
fn bounded_bincode_rejects_oom_trailing_bytes_and_mutated_inputs() {
    let alice = standard_key(14);
    let bob = standard_key(15);
    let tx = signed_min_fee(&alice, bob.address(), STOPS_PER_BUS, 0);

    let encoded = bincode::serialize(&tx).unwrap();
    let decoded = decode_tx_bounded(&encoded).unwrap();
    assert_eq!(decoded, tx);
    assert!(decoded.verify_signature());

    let mut with_trailing = encoded.clone();
    with_trailing.push(0x42);
    assert!(decode_tx_bounded(&with_trailing).is_err());

    let mut oom_payload = Vec::new();
    oom_payload.extend_from_slice(&CHAIN_ID.to_le_bytes());
    oom_payload.extend_from_slice(&[0u8; 32]);
    oom_payload.extend_from_slice(&[0u8; 32]);
    oom_payload.extend_from_slice(&1u64.to_le_bytes());
    oom_payload.extend_from_slice(&1u64.to_le_bytes());
    oom_payload.extend_from_slice(&0u64.to_le_bytes());
    oom_payload.extend_from_slice(&0u32.to_le_bytes());
    oom_payload.extend_from_slice(&[0u8; 32]);
    oom_payload.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(decode_tx_bounded(&oom_payload).is_err());

    let header = BlockHeader::new_template(
        1,
        1_766_400_060,
        [0u8; 32],
        [0u8; 32],
        [0u8; 32],
        bob.address(),
        MAX_TARGET_BYTES,
    );
    let mut oom_block = bincode::serialize(&header).unwrap();
    oom_block.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(decode_block_bounded(&oom_block).is_err());

    let valid_block = Block {
        header: mine_header(BlockHeader::new_template(
            1,
            1_766_400_060,
            [0u8; 32],
            compute_tx_root(std::slice::from_ref(&tx)),
            [0u8; 32],
            bob.address(),
            MAX_TARGET_BYTES,
        )),
        transactions: vec![tx],
    };
    let valid_blk_bytes = bincode::serialize(&valid_block).unwrap();
    assert!(decode_block_bounded(&valid_blk_bytes).is_ok());

    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for iter in 0..520u64 {
        let mut mutated_tx = encoded.clone();
        let idx = (next_u64() as usize) % mutated_tx.len();
        mutated_tx[idx] ^= (next_u64() as u8) | 1;
        if iter % 5 == 0 {
            mutated_tx.truncate((next_u64() as usize) % mutated_tx.len().max(1));
        }
        if let Ok(t) = decode_tx_bounded(&mutated_tx) {
            let _ = t.verify_signature();
        }

        let mut mutated_blk = valid_blk_bytes.clone();
        let bidx = (next_u64() as usize) % mutated_blk.len();
        mutated_blk[bidx] ^= (next_u64() as u8) | 1;
        if iter % 7 == 0 {
            mutated_blk.truncate((next_u64() as usize) % mutated_blk.len().max(1));
        }
        if let Ok(b) = decode_block_bounded(&mutated_blk) {
            let _ = validate_block_structure(&b);
        }
    }
}
