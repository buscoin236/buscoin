use crate::types::{bounded_bincode_deserialize, AccountState, Address};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

pub const EMPTY_HASH: [u8; 32] = [0u8; 32];
pub const MAX_SMT_PROOF_BYTES: u64 = 16 * 1024;
const CTX_SMT_LEAF: &str = "buscoin.v1.smt.leaf";
const CTX_SMT_NODE: &str = "buscoin.v1.smt.node";

#[derive(Debug, Error)]
pub enum SmtError {
    #[error("SMT depth overflow (keys share 255 leading bits)")]
    DepthOverflow,
    #[error("invalid SMT node key length: expected 33 bytes, got {0}")]
    InvalidKeyLength(usize),
    #[error("corrupted SMT node state: {0}")]
    Corrupted(String),
    #[error("SMT backing store error: {0}")]
    Store(String),
}

/// MSB-first bit at `depth` (`0..256`): `0` = left, `1` = right.
#[inline]
pub fn bit_at(addr: &Address, depth: usize) -> u8 {
    debug_assert!(depth < 256);
    (addr[depth / 8] >> (7 - (depth % 8))) & 1
}

/// Returns a canonical prefix with all bits at index `>= depth` zeroed.
pub fn mask_prefix(depth: u8, addr: &Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    let d = depth as usize;
    if d == 0 {
        return out;
    }
    let full_bytes = d / 8;
    out[..full_bytes].copy_from_slice(&addr[..full_bytes]);
    let rem_bits = d % 8;
    if rem_bits > 0 && full_bytes < 32 {
        let mask = 0xFFu8 << (8 - rem_bits);
        out[full_bytes] = addr[full_bytes] & mask;
    }
    out
}

fn child_prefix(parent_prefix: &[u8; 32], parent_depth: u8, bit: u8) -> [u8; 32] {
    let mut out = *parent_prefix;
    let d = parent_depth as usize;
    if bit & 1 == 1 {
        out[d / 8] |= 1u8 << (7 - (d % 8));
    } else {
        out[d / 8] &= !(1u8 << (7 - (d % 8)));
    }
    out
}

/// Domain-separated BLAKE3 leaf hash for a non-empty account (`balance > 0 || nonce > 0`).
pub fn smt_leaf_hash(address: &Address, state: &AccountState) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(CTX_SMT_LEAF);
    h.update(address);
    h.update(&state.balance.to_le_bytes());
    h.update(&state.nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Domain-separated BLAKE3 internal branch hash.
pub fn smt_branch_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(CTX_SMT_NODE);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SmtNodeKey {
    pub depth: u8,
    pub prefix: [u8; 32],
}

impl SmtNodeKey {
    pub fn root() -> Self {
        Self {
            depth: 0,
            prefix: [0u8; 32],
        }
    }

    pub fn new(depth: u8, addr: &Address) -> Self {
        Self {
            depth,
            prefix: mask_prefix(depth, addr),
        }
    }

    pub fn to_bytes(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = self.depth;
        out[1..33].copy_from_slice(&self.prefix);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SmtError> {
        if bytes.len() != 33 {
            return Err(SmtError::InvalidKeyLength(bytes.len()));
        }
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&bytes[1..33]);
        Ok(Self {
            depth: bytes[0],
            prefix: mask_prefix(bytes[0], &prefix),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmtNode {
    Leaf {
        key: Address,
        state: AccountState,
        hash: [u8; 32],
    },
    Branch {
        left_hash: [u8; 32],
        right_hash: [u8; 32],
        hash: [u8; 32],
    },
}

impl SmtNode {
    pub fn hash(&self) -> [u8; 32] {
        match self {
            Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
        }
    }
}

pub trait SmtReadStore {
    fn get_node(&self, key: &SmtNodeKey) -> Result<Option<SmtNode>, SmtError>;
}

pub trait SmtWriteStore: SmtReadStore {
    fn put_node(&mut self, key: SmtNodeKey, node: SmtNode) -> Result<(), SmtError>;
    fn delete_node(&mut self, key: &SmtNodeKey) -> Result<(), SmtError>;
}

#[derive(Clone, Debug, Default)]
pub struct InMemorySmtStore {
    nodes: HashMap<SmtNodeKey, SmtNode>,
}

impl InMemorySmtStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl SmtReadStore for InMemorySmtStore {
    fn get_node(&self, key: &SmtNodeKey) -> Result<Option<SmtNode>, SmtError> {
        Ok(self.nodes.get(key).cloned())
    }
}

impl SmtWriteStore for InMemorySmtStore {
    fn put_node(&mut self, key: SmtNodeKey, node: SmtNode) -> Result<(), SmtError> {
        self.nodes.insert(key, node);
        Ok(())
    }

    fn delete_node(&mut self, key: &SmtNodeKey) -> Result<(), SmtError> {
        self.nodes.remove(key);
        Ok(())
    }
}

/// Buffers SMT mutations in memory over a read-only backing store so changes can
/// be committed atomically or discarded on validation failure.
pub struct OverlaySmtStore<'a, S: SmtReadStore> {
    backing: &'a S,
    changes: HashMap<SmtNodeKey, Option<SmtNode>>,
}

impl<'a, S: SmtReadStore> OverlaySmtStore<'a, S> {
    pub fn new(backing: &'a S) -> Self {
        Self {
            backing,
            changes: HashMap::new(),
        }
    }

    pub fn into_changes(self) -> HashMap<SmtNodeKey, Option<SmtNode>> {
        self.changes
    }
}

impl<S: SmtReadStore> SmtReadStore for OverlaySmtStore<'_, S> {
    fn get_node(&self, key: &SmtNodeKey) -> Result<Option<SmtNode>, SmtError> {
        if let Some(entry) = self.changes.get(key) {
            return Ok(entry.clone());
        }
        self.backing.get_node(key)
    }
}

impl<S: SmtReadStore> SmtWriteStore for OverlaySmtStore<'_, S> {
    fn put_node(&mut self, key: SmtNodeKey, node: SmtNode) -> Result<(), SmtError> {
        self.changes.insert(key, Some(node));
        Ok(())
    }

    fn delete_node(&mut self, key: &SmtNodeKey) -> Result<(), SmtError> {
        self.changes.insert(*key, None);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtProof {
    pub siblings: Vec<[u8; 32]>,
    pub leaf: Option<(Address, AccountState)>,
}

pub fn decode_smt_proof_bounded(bytes: &[u8]) -> Result<SmtProof, bincode::Error> {
    bounded_bincode_deserialize(bytes, MAX_SMT_PROOF_BYTES)
}

pub struct SparseMerkleTree<'a, S> {
    store: &'a mut S,
}

impl<'a, S: SmtReadStore> SparseMerkleTree<'a, S> {
    pub fn from_reader(store: &'a mut S) -> Self {
        Self { store }
    }

    pub fn root(&self) -> Result<[u8; 32], SmtError> {
        Ok(self
            .store
            .get_node(&SmtNodeKey::root())?
            .map_or(EMPTY_HASH, |n| n.hash()))
    }

    pub fn prove(&self, target: &Address) -> Result<SmtProof, SmtError> {
        let mut siblings = Vec::new();
        let mut depth: u8 = 0;
        let mut prefix = [0u8; 32];

        loop {
            let key = SmtNodeKey::new(depth, &prefix);
            match self.store.get_node(&key)? {
                None => {
                    return Ok(SmtProof {
                        siblings,
                        leaf: None,
                    })
                }
                Some(SmtNode::Leaf { key, state, .. }) => {
                    return Ok(SmtProof {
                        siblings,
                        leaf: Some((key, state)),
                    });
                }
                Some(SmtNode::Branch {
                    left_hash,
                    right_hash,
                    ..
                }) => {
                    if depth == 255 {
                        return Err(SmtError::DepthOverflow);
                    }
                    let bit = bit_at(target, depth as usize);
                    let sib = if bit == 0 { right_hash } else { left_hash };
                    siblings.push(sib);
                    prefix = child_prefix(&prefix, depth, bit);
                    depth += 1;
                }
            }
        }
    }
}

impl<'a, S: SmtWriteStore> SparseMerkleTree<'a, S> {
    pub fn new(store: &'a mut S) -> Self {
        Self { store }
    }

    pub fn update(
        &mut self,
        addr: Address,
        state: Option<AccountState>,
    ) -> Result<[u8; 32], SmtError> {
        let normalized = state.filter(|s| !s.is_empty());
        let node = self.update_at(0, [0u8; 32], addr, normalized)?;
        Ok(node.map_or(EMPTY_HASH, |n| n.hash()))
    }

    fn update_at(
        &mut self,
        depth: u8,
        prefix: [u8; 32],
        addr: Address,
        new_state: Option<AccountState>,
    ) -> Result<Option<SmtNode>, SmtError> {
        let node_key = SmtNodeKey::new(depth, &prefix);
        let existing = self.store.get_node(&node_key)?;

        match existing {
            None => match new_state {
                None => Ok(None),
                Some(s) => {
                    let hash = smt_leaf_hash(&addr, &s);
                    let leaf = SmtNode::Leaf {
                        key: addr,
                        state: s,
                        hash,
                    };
                    self.store.put_node(node_key, leaf.clone())?;
                    Ok(Some(leaf))
                }
            },
            Some(SmtNode::Leaf {
                key: cur_key,
                state: cur_state,
                hash: cur_hash,
            }) => {
                if cur_key == addr {
                    match new_state {
                        None => {
                            self.store.delete_node(&node_key)?;
                            Ok(None)
                        }
                        Some(s) => {
                            let hash = smt_leaf_hash(&addr, &s);
                            let leaf = SmtNode::Leaf {
                                key: addr,
                                state: s,
                                hash,
                            };
                            self.store.put_node(node_key, leaf.clone())?;
                            Ok(Some(leaf))
                        }
                    }
                } else {
                    match new_state {
                        None => Ok(Some(SmtNode::Leaf {
                            key: cur_key,
                            state: cur_state,
                            hash: cur_hash,
                        })),
                        Some(s) => {
                            self.store.delete_node(&node_key)?;
                            let new_leaf = SmtNode::Leaf {
                                key: addr,
                                state: s.clone(),
                                hash: smt_leaf_hash(&addr, &s),
                            };
                            let cur_leaf = SmtNode::Leaf {
                                key: cur_key,
                                state: cur_state,
                                hash: cur_hash,
                            };
                            let branch = self.split_leaves(depth, prefix, cur_leaf, new_leaf)?;
                            Ok(Some(branch))
                        }
                    }
                }
            }
            Some(SmtNode::Branch {
                left_hash,
                right_hash,
                ..
            }) => {
                if depth == 255 {
                    return Err(SmtError::DepthOverflow);
                }
                let bit = bit_at(&addr, depth as usize);
                let child_d = depth + 1;
                let child_pfx = child_prefix(&prefix, depth, bit);
                let updated_child = self.update_at(child_d, child_pfx, addr, new_state)?;
                let updated_hash = updated_child.as_ref().map_or(EMPTY_HASH, SmtNode::hash);

                let (new_left, new_right) = if bit == 0 {
                    (updated_hash, right_hash)
                } else {
                    (left_hash, updated_hash)
                };

                if new_left == EMPTY_HASH && new_right == EMPTY_HASH {
                    self.store.delete_node(&node_key)?;
                    return Ok(None);
                }

                if new_left == EMPTY_HASH || new_right == EMPTY_HASH {
                    let surviving_bit = if new_left != EMPTY_HASH { 0 } else { 1 };
                    let surviving_key =
                        SmtNodeKey::new(child_d, &child_prefix(&prefix, depth, surviving_bit));
                    if let Some(SmtNode::Leaf { key, state, hash }) =
                        self.store.get_node(&surviving_key)?
                    {
                        self.store.delete_node(&surviving_key)?;
                        let collapsed = SmtNode::Leaf { key, state, hash };
                        self.store.put_node(node_key, collapsed.clone())?;
                        return Ok(Some(collapsed));
                    }
                }

                let branch_hash = smt_branch_hash(&new_left, &new_right);
                let branch = SmtNode::Branch {
                    left_hash: new_left,
                    right_hash: new_right,
                    hash: branch_hash,
                };
                self.store.put_node(node_key, branch.clone())?;
                Ok(Some(branch))
            }
        }
    }

    fn split_leaves(
        &mut self,
        depth: u8,
        prefix: [u8; 32],
        leaf_a: SmtNode,
        leaf_b: SmtNode,
    ) -> Result<SmtNode, SmtError> {
        if depth == 255 {
            return Err(SmtError::DepthOverflow);
        }
        let (key_a, key_b) = match (&leaf_a, &leaf_b) {
            (SmtNode::Leaf { key: a, .. }, SmtNode::Leaf { key: b, .. }) => (*a, *b),
            _ => {
                return Err(SmtError::Corrupted(
                    "split_leaves expected Leaf nodes".into(),
                ))
            }
        };

        let bit_a = bit_at(&key_a, depth as usize);
        let bit_b = bit_at(&key_b, depth as usize);
        let node_key = SmtNodeKey::new(depth, &prefix);
        let child_d = depth + 1;

        if bit_a == bit_b {
            let child_pfx = child_prefix(&prefix, depth, bit_a);
            let child = self.split_leaves(child_d, child_pfx, leaf_a, leaf_b)?;
            let child_hash = child.hash();
            let (left_hash, right_hash) = if bit_a == 0 {
                (child_hash, EMPTY_HASH)
            } else {
                (EMPTY_HASH, child_hash)
            };
            let branch = SmtNode::Branch {
                left_hash,
                right_hash,
                hash: smt_branch_hash(&left_hash, &right_hash),
            };
            self.store.put_node(node_key, branch.clone())?;
            Ok(branch)
        } else {
            let pfx_a = child_prefix(&prefix, depth, bit_a);
            let pfx_b = child_prefix(&prefix, depth, bit_b);
            let hash_a = leaf_a.hash();
            let hash_b = leaf_b.hash();
            self.store
                .put_node(SmtNodeKey::new(child_d, &pfx_a), leaf_a)?;
            self.store
                .put_node(SmtNodeKey::new(child_d, &pfx_b), leaf_b)?;

            let (left_hash, right_hash) = if bit_a == 0 {
                (hash_a, hash_b)
            } else {
                (hash_b, hash_a)
            };
            let branch = SmtNode::Branch {
                left_hash,
                right_hash,
                hash: smt_branch_hash(&left_hash, &right_hash),
            };
            self.store.put_node(node_key, branch.clone())?;
            Ok(branch)
        }
    }
}

/// Self-contained light-client verifier for both inclusion and non-inclusion proofs.
pub fn verify_smt_proof(
    root: &[u8; 32],
    target: &Address,
    expected_state: Option<&AccountState>,
    proof: &SmtProof,
) -> bool {
    if proof.siblings.len() > 256 {
        return false;
    }
    let normalized = expected_state.filter(|s| !s.is_empty());

    match normalized {
        Some(expected) => {
            if proof.leaf.as_ref() != Some(&(*target, expected.clone())) {
                return false;
            }
            let mut curr = smt_leaf_hash(target, expected);
            for (depth, sib) in proof.siblings.iter().enumerate().rev() {
                curr = if bit_at(target, depth) == 0 {
                    smt_branch_hash(&curr, sib)
                } else {
                    smt_branch_hash(sib, &curr)
                };
            }
            curr == *root
        }
        None => match &proof.leaf {
            None => {
                let mut curr = EMPTY_HASH;
                for (depth, sib) in proof.siblings.iter().enumerate().rev() {
                    curr = if bit_at(target, depth) == 0 {
                        smt_branch_hash(&curr, sib)
                    } else {
                        smt_branch_hash(sib, &curr)
                    };
                }
                curr == *root
            }
            Some((other_addr, other_state)) => {
                if *other_addr == *target || other_state.is_empty() {
                    return false;
                }
                for depth in 0..proof.siblings.len() {
                    if bit_at(other_addr, depth) != bit_at(target, depth) {
                        return false;
                    }
                }
                let mut curr = smt_leaf_hash(other_addr, other_state);
                for (depth, sib) in proof.siblings.iter().enumerate().rev() {
                    curr = if bit_at(target, depth) == 0 {
                        smt_branch_hash(&curr, sib)
                    } else {
                        smt_branch_hash(sib, &curr)
                    };
                }
                curr == *root
            }
        },
    }
}

/// Computes the canonical SMT root from an iterator of `(Address, AccountState)` entries.
pub fn compute_smt_root<'a, I>(accounts: I) -> Result<[u8; 32], SmtError>
where
    I: IntoIterator<Item = (&'a Address, &'a AccountState)>,
{
    let mut mem = InMemorySmtStore::new();
    let mut smt = SparseMerkleTree::new(&mut mem);
    for (addr, acct) in accounts {
        if acct.is_empty() {
            continue;
        }
        smt.update(*addr, Some(acct.clone()))?;
    }
    smt.root()
}
