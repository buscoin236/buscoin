use buscoin_core::consensus::genesis_block;
use buscoin_core::params::{block_reward, U236_HALF_LIFE_BLOCKS};
use buscoin_core::smt::{
    compute_smt_root, decode_smt_proof_bounded, smt_branch_hash, smt_leaf_hash, verify_smt_proof,
    InMemorySmtStore, OverlaySmtStore, SmtProof, SparseMerkleTree, EMPTY_HASH,
};
use buscoin_core::types::{AccountState, Address};

fn det_addr(i: u64) -> Address {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn smt_order_independence_deletion_collapse_and_shared_prefixes() {
    let mut entries: Vec<(Address, AccountState)> = (1..=120u64)
        .map(|i| {
            (
                det_addr(i),
                AccountState {
                    balance: i * 1_000,
                    nonce: i % 7,
                },
            )
        })
        .collect();

    // Insert in forward order.
    let mut fwd_store = InMemorySmtStore::new();
    let mut fwd_smt = SparseMerkleTree::new(&mut fwd_store);
    for (addr, st) in &entries {
        fwd_smt.update(*addr, Some(st.clone())).unwrap();
    }
    let root_fwd = fwd_smt.root().unwrap();

    // Insert in reverse order.
    let mut rev_store = InMemorySmtStore::new();
    let mut rev_smt = SparseMerkleTree::new(&mut rev_store);
    for (addr, st) in entries.iter().rev() {
        rev_smt.update(*addr, Some(st.clone())).unwrap();
    }
    let root_rev = rev_smt.root().unwrap();
    assert_eq!(root_fwd, root_rev);

    // Deterministic Fisher-Yates shuffle order.
    let mut rng: u64 = 0x517C_C1B7_2722_0A95;
    for i in (1..entries.len()).rev() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let j = (rng as usize) % (i + 1);
        entries.swap(i, j);
    }
    let mut shuf_store = InMemorySmtStore::new();
    let mut shuf_smt = SparseMerkleTree::new(&mut shuf_store);
    for (addr, st) in &entries {
        shuf_smt.update(*addr, Some(st.clone())).unwrap();
    }
    assert_eq!(shuf_smt.root().unwrap(), root_fwd);

    // Delete half (using None and Some(0, 0) interchangeably) and assert exact root
    // matches building a fresh SMT with only the surviving accounts.
    let (deleted, survivors) = entries.split_at(60);
    for (idx, (addr, _)) in deleted.iter().enumerate() {
        if idx % 2 == 0 {
            shuf_smt.update(*addr, None).unwrap();
        } else {
            shuf_smt
                .update(
                    *addr,
                    Some(AccountState {
                        balance: 0,
                        nonce: 0,
                    }),
                )
                .unwrap();
        }
    }
    let root_after_delete = shuf_smt.root().unwrap();
    let root_survivors_only = compute_smt_root(survivors.iter().map(|(a, s)| (a, s))).unwrap();
    assert_eq!(root_after_delete, root_survivors_only);

    // Delete all remaining accounts -> tree collapses completely back to EMPTY_HASH and 0 nodes.
    for (addr, _) in survivors {
        shuf_smt.update(*addr, None).unwrap();
    }
    assert_eq!(shuf_smt.root().unwrap(), EMPTY_HASH);
    assert!(shuf_store.is_empty());

    // Account with balance == 0 and nonce > 0 MUST remain in SMT (not collapsed).
    let zero_bal_nonce = AccountState {
        balance: 0,
        nonce: 1,
    };
    let k_nonce = det_addr(999);
    let mut shuf_smt2 = SparseMerkleTree::new(&mut shuf_store);
    shuf_smt2
        .update(k_nonce, Some(zero_bal_nonce.clone()))
        .unwrap();
    assert_eq!(
        shuf_smt2.root().unwrap(),
        smt_leaf_hash(&k_nonce, &zero_bal_nonce)
    );

    // Forced multi-bit shared-prefix collisions (8, 64, 128, and 254 shared leading bits).
    let mut k_base = [0xAAu8; 32];
    k_base[31] &= !0x02; // ensure bit 254 is 0 on base
    let mut k_8 = k_base;
    k_8[1] ^= 0x80; // differs at bit 8
    let mut k_64 = k_base;
    k_64[8] ^= 0x80; // differs at bit 64
    let mut k_128 = k_base;
    k_128[16] ^= 0x80; // differs at bit 128
    let mut k_254 = k_base;
    k_254[31] |= 0x02; // differs at bit 254 (shares 254 leading bits)

    let st1 = AccountState {
        balance: 10,
        nonce: 1,
    };
    let st2 = AccountState {
        balance: 20,
        nonce: 2,
    };
    let mut col_store = InMemorySmtStore::new();
    let mut col_smt = SparseMerkleTree::new(&mut col_store);
    col_smt.update(k_base, Some(st1.clone())).unwrap();
    col_smt.update(k_8, Some(st2.clone())).unwrap();
    col_smt.update(k_64, Some(st1.clone())).unwrap();
    col_smt.update(k_128, Some(st2.clone())).unwrap();
    col_smt.update(k_254, Some(st1.clone())).unwrap();

    let p_254 = col_smt.prove(&k_254).unwrap();
    assert_eq!(p_254.siblings.len(), 255);
    assert!(verify_smt_proof(
        &col_smt.root().unwrap(),
        &k_254,
        Some(&st1),
        &p_254
    ));

    // Delete k_254 -> collapses deep 254-bit branch back cleanly!
    col_smt.update(k_254, None).unwrap();
    let expected_remaining =
        compute_smt_root([(&k_base, &st1), (&k_8, &st2), (&k_64, &st1), (&k_128, &st2)]).unwrap();
    assert_eq!(col_smt.root().unwrap(), expected_remaining);
}

#[test]
fn smt_inclusion_non_inclusion_overlay_and_tamper_rejection() {
    // 1. Empty tree non-inclusion (Case A: leaf == None).
    let mut mem = InMemorySmtStore::new();
    let smt = SparseMerkleTree::new(&mut mem);
    let missing_addr = det_addr(1);
    let empty_proof = smt.prove(&missing_addr).unwrap();
    assert_eq!(empty_proof.leaf, None);
    assert!(verify_smt_proof(
        &EMPTY_HASH,
        &missing_addr,
        None,
        &empty_proof
    ));
    assert!(!verify_smt_proof(
        &EMPTY_HASH,
        &missing_addr,
        Some(&AccountState {
            balance: 1,
            nonce: 0
        }),
        &empty_proof
    ));

    // 2. Single-leaf tree: inclusion for owner & Case B non-inclusion for other key.
    let k1 = [0x00u8; 32]; // bit 0 = 0
    let mut k2 = [0x00u8; 32];
    k2[0] = 0x80; // bit 0 = 1
    let mut k_same_prefix = [0x00u8; 32];
    k_same_prefix[0] = 0x40; // bit 0 = 0, bit 1 = 1

    let s1 = AccountState {
        balance: 500,
        nonce: 2,
    };
    let s2 = AccountState {
        balance: 900,
        nonce: 5,
    };

    let mut smt = SparseMerkleTree::new(&mut mem);
    smt.update(k1, Some(s1.clone())).unwrap();
    let single_root = smt.root().unwrap();
    let p_noninc_single = smt.prove(&k_same_prefix).unwrap();
    assert_eq!(p_noninc_single.leaf, Some((k1, s1.clone())));
    assert!(verify_smt_proof(
        &single_root,
        &k_same_prefix,
        None,
        &p_noninc_single
    ));

    // 3. Multi-leaf tree covering both Case A (empty branch) and Case B (different leaf).
    let mut k3 = [0x00u8; 32];
    k3[0] = 0x20; // bit 0=0, bit 1=0, bit 2=1
    smt.update(k2, Some(s2.clone())).unwrap();
    let root = smt.root().unwrap();

    // Case A non-inclusion on k_same_prefix? Actually k1 has bit0=0, k2 has bit0=1, so k_same_prefix
    // hits Leaf(k1) at depth 1 (Case B).
    let proof_k1 = smt.prove(&k1).unwrap();
    let proof_case_b = smt.prove(&k_same_prefix).unwrap();
    assert!(verify_smt_proof(&root, &k1, Some(&s1), &proof_k1));
    assert!(verify_smt_proof(&root, &k_same_prefix, None, &proof_case_b));

    // Insert k3 (shares bit 0 = 0 with k1), leaving k_same_prefix (bit0=0, bit1=1) pointing to an EMPTY branch (Case A)!
    smt.update(k3, Some(s1.clone())).unwrap();
    let root3 = smt.root().unwrap();
    let proof_case_a = smt.prove(&k_same_prefix).unwrap();
    assert_eq!(proof_case_a.leaf, None);
    assert!(verify_smt_proof(
        &root3,
        &k_same_prefix,
        None,
        &proof_case_a
    ));

    // Tamper tests: flipping 1 bit in sibling, balance, nonce, address, root, or wrong prefix MUST fail.
    let p_k1 = smt.prove(&k1).unwrap();
    assert!(verify_smt_proof(&root3, &k1, Some(&s1), &p_k1));

    // Tamper sibling.
    let mut bad_sib = p_k1.clone();
    bad_sib.siblings[0][0] ^= 0x01;
    assert!(!verify_smt_proof(&root3, &k1, Some(&s1), &bad_sib));

    // Tamper expected balance.
    assert!(!verify_smt_proof(
        &root3,
        &k1,
        Some(&AccountState {
            balance: s1.balance + 1,
            nonce: s1.nonce
        }),
        &p_k1
    ));

    // Tamper expected nonce.
    assert!(!verify_smt_proof(
        &root3,
        &k1,
        Some(&AccountState {
            balance: s1.balance,
            nonce: s1.nonce + 1
        }),
        &p_k1
    ));

    // Tamper target address.
    assert!(!verify_smt_proof(&root3, &k3, Some(&s1), &p_k1));

    // Tamper root.
    let mut bad_root = root3;
    bad_root[31] ^= 0x01;
    assert!(!verify_smt_proof(&bad_root, &k1, Some(&s1), &p_k1));

    // Wrong-prefix leaf in Case B non-inclusion must fail.
    let mut wrong_pfx = proof_case_b.clone();
    wrong_pfx.leaf = Some((k2, s2.clone())); // k2 has bit0=1, k_same_prefix has bit0=0!
    assert!(!verify_smt_proof(&root, &k_same_prefix, None, &wrong_pfx));

    // Siblings len > 256 rejected.
    let oversized_proof = SmtProof {
        siblings: vec![[0u8; 32]; 257],
        leaf: None,
    };
    assert!(!verify_smt_proof(&EMPTY_HASH, &k1, None, &oversized_proof));

    // OverlaySmtStore discards changes if not flushed, leaving backing untouched.
    let before = SparseMerkleTree::new(&mut mem).root().unwrap();
    {
        let mut overlay = OverlaySmtStore::new(&mem);
        let mut o_smt = SparseMerkleTree::new(&mut overlay);
        o_smt.update(det_addr(777), Some(s2)).unwrap();
        assert_ne!(o_smt.root().unwrap(), before);
    }
    assert_eq!(SparseMerkleTree::new(&mut mem).root().unwrap(), before);

    // Bounded proof decode smoke test.
    let encoded_proof = bincode::serialize(&p_k1).unwrap();
    assert_eq!(decode_smt_proof_bounded(&encoded_proof).unwrap(), p_k1);
}

#[test]
fn consensus_freeze_golden_vectors() {
    // 1. Deterministic Genesis Block state_root and hash.
    let genesis = genesis_block();
    let expected_genesis_state_root =
        "892a7e3899689dbed9a1adf367d0674b37174f577e5ca767d0643cfc3d58b3b2";
    let expected_genesis_hash = "0000ee4e5b584fa354d0cd586ad6b35e34e76b500790f95e5b4d77f436149f08";
    assert_eq!(
        to_hex(&genesis.header.state_root),
        expected_genesis_state_root
    );
    assert_eq!(to_hex(&genesis.hash()), expected_genesis_hash);

    // 2. U-236 Supply Math Golden Vectors.
    let r0 = block_reward(0);
    let r1 = block_reward(r0);
    assert_eq!(r0, 6_878_605);
    assert_eq!(r1, 6_878_603);
    let mut emitted = 0u64;
    for _ in 0..U236_HALF_LIFE_BLOCKS {
        emitted += block_reward(emitted);
    }
    assert_eq!(emitted, 11_710_001_047_733);

    // 3. Exact SMT root for 3 fixed deterministic (Address, AccountState) entries.
    let fixed_entries = [
        (
            [0x11u8; 32],
            AccountState {
                balance: 1_000_000,
                nonce: 1,
            },
        ),
        (
            [0x22u8; 32],
            AccountState {
                balance: 2_500_000,
                nonce: 7,
            },
        ),
        (
            [0x99u8; 32],
            AccountState {
                balance: 0,
                nonce: 3,
            },
        ),
    ];
    let fixed_root = compute_smt_root(fixed_entries.iter().map(|(a, s)| (a, s))).unwrap();
    // Independently verify exact leaf/branch algebra matches our SMT root!
    // [0x11;32] (bit0=0, bit1=0, bit2=0, bit3=1) vs [0x22;32] (bit0=0, bit1=0, bit2=1) split at depth 2;
    // [0x99;32] (bit0=1) sits directly at depth 1 right child!
    let h1 = smt_leaf_hash(&fixed_entries[0].0, &fixed_entries[0].1);
    let h2 = smt_leaf_hash(&fixed_entries[1].0, &fixed_entries[1].1);
    let h3 = smt_leaf_hash(&fixed_entries[2].0, &fixed_entries[2].1);
    let b_d2 = smt_branch_hash(&h1, &h2);
    let b_d1 = smt_branch_hash(&b_d2, &EMPTY_HASH);
    let manual_root = smt_branch_hash(&b_d1, &h3);
    assert_eq!(fixed_root, manual_root);
    let expected_fixed_smt_root =
        "5e053effb8246eba4c8954b8e3223c98a28d91cd232e0582161a8596478c1678";
    assert_eq!(to_hex(&fixed_root), expected_fixed_smt_root);
}
