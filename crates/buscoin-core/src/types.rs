use crate::crypto::{derive_address, verify_bundle, KeyMaterial, PublicKeyBundle, SignatureBundle};
use crate::params::{CHAIN_ID, MAX_BLOCK_BYTES, MAX_TX_BYTES, PROTOCOL_VERSION};
use bincode::Options;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub type Address = [u8; 32];
pub type Hash = [u8; 32];

const CTX_TX_SIGN: &str = "buscoin.v1.tx.sign";
const CTX_TX_ID: &str = "buscoin.v1.tx.id";
const CTX_MERKLE_LEAF: &str = "buscoin.v1.merkle.leaf";
const CTX_MERKLE_NODE: &str = "buscoin.v1.merkle.node";
const CTX_BLOCK_HEADER: &str = "buscoin.v1.block.header";
const CTX_STATE_ROOT: &str = "buscoin.v1.state.root";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
}

impl AccountState {
    pub fn is_empty(&self) -> bool {
        self.balance == 0 && self.nonce == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub chain_id: u32,
    pub from: Address,
    pub to: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub public_key: PublicKeyBundle,
    pub signature: SignatureBundle,
}

impl Transaction {
    /// Canonical signing digest (never relies on serde format stability).
    pub fn signing_digest(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_TX_SIGN);
        h.update(&self.chain_id.to_le_bytes());
        h.update(&self.from);
        h.update(&self.to);
        h.update(&self.amount.to_le_bytes());
        h.update(&self.fee.to_le_bytes());
        h.update(&self.nonce.to_le_bytes());
        h.update(&[self.public_key.scheme_id()]);
        *h.finalize().as_bytes()
    }

    pub fn new_signed(
        sender: &KeyMaterial,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
    ) -> Self {
        let mut tx = Self {
            chain_id: CHAIN_ID,
            from: sender.address(),
            to,
            amount,
            fee,
            nonce,
            public_key: sender.public_key().clone(),
            signature: SignatureBundle::StandardHybrid {
                ed25519: [0u8; 64],
                mldsa65: Vec::new(),
            },
        };
        let digest = tx.signing_digest();
        tx.signature = sender
            .sign_digest(&digest)
            .expect("valid key material must sign digest");
        tx
    }

    /// Strict dual-tier verification:
    /// 1. `chain_id == CHAIN_ID`
    /// 2. `derive_address(&self.public_key) == self.from`
    /// 3. Matching `SigScheme` and exact FIPS byte lengths
    /// 4. Both underlying signatures verify strictly under `TX_SIGN_CONTEXT`.
    pub fn verify_signature(&self) -> bool {
        if self.chain_id != CHAIN_ID {
            return false;
        }
        if !self.public_key.validate_lengths() || !self.signature.validate_lengths() {
            return false;
        }
        if derive_address(&self.public_key) != self.from {
            return false;
        }
        verify_bundle(&self.signing_digest(), &self.public_key, &self.signature)
    }

    pub fn tx_id(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_TX_ID);
        h.update(&self.signing_digest());
        self.public_key.write_canonical(&mut h);
        self.signature.write_canonical(&mut h);
        *h.finalize().as_bytes()
    }

    /// Exact canonical bincode serialized size in bytes.
    pub fn encoded_size(&self) -> usize {
        bincode::serialized_size(self).unwrap_or(u64::MAX) as usize
    }

    /// Pure-integer fee-rate comparison (`self.fee / self.size` vs `other.fee / other.size`).
    pub fn cmp_fee_rate(&self, other: &Self) -> Ordering {
        let lhs = (self.fee as u128) * (other.encoded_size().max(1) as u128);
        let rhs = (other.fee as u128) * (self.encoded_size().max(1) as u128);
        lhs.cmp(&rhs)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub timestamp: u64,
    pub prev_hash: Hash,
    pub tx_root: Hash,
    pub state_root: Hash,
    pub miner: Address,
    pub target: [u8; 32], // Big-endian U256 target
    pub nonce: u64,
}

impl BlockHeader {
    /// Hashes all header fields except `nonce` so mining and verification share one source of truth.
    pub fn prefix_hasher(&self) -> blake3::Hasher {
        let mut h = blake3::Hasher::new_derive_key(CTX_BLOCK_HEADER);
        h.update(&self.version.to_le_bytes());
        h.update(&self.height.to_le_bytes());
        h.update(&self.timestamp.to_le_bytes());
        h.update(&self.prev_hash);
        h.update(&self.tx_root);
        h.update(&self.state_root);
        h.update(&self.miner);
        h.update(&self.target);
        h
    }

    pub fn hash(&self) -> Hash {
        let mut h = self.prefix_hasher();
        h.update(&self.nonce.to_le_bytes());
        *h.finalize().as_bytes()
    }

    pub fn new_template(
        height: u64,
        timestamp: u64,
        prev_hash: Hash,
        tx_root: Hash,
        state_root: Hash,
        miner: Address,
        target: [u8; 32],
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            height,
            timestamp,
            prev_hash,
            tx_root,
            state_root,
            miner,
            target,
            nonce: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    pub fn encoded_size(&self) -> usize {
        bincode::serialized_size(self).unwrap_or(u64::MAX) as usize
    }
}

pub fn compute_tx_root(txs: &[Transaction]) -> Hash {
    if txs.is_empty() {
        return [0u8; 32];
    }
    let mut layer: Vec<Hash> = txs
        .iter()
        .map(|tx| {
            let mut h = blake3::Hasher::new_derive_key(CTX_MERKLE_LEAF);
            h.update(&tx.tx_id());
            *h.finalize().as_bytes()
        })
        .collect();

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let mut h = blake3::Hasher::new_derive_key(CTX_MERKLE_NODE);
            h.update(&pair[0]);
            h.update(pair.get(1).unwrap_or(&pair[0]));
            next.push(*h.finalize().as_bytes());
        }
        layer = next;
    }
    layer[0]
}

/// Strictly bounded bincode deserialization matching `bincode::serialize` wire layout
/// (fixed-width integers, little-endian, exact size cap, and no trailing bytes).
pub fn bounded_bincode_deserialize<T: DeserializeOwned>(
    bytes: &[u8],
    limit: u64,
) -> Result<T, bincode::Error> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .reject_trailing_bytes()
        .deserialize(bytes)
}

pub fn decode_tx_bounded(bytes: &[u8]) -> Result<Transaction, bincode::Error> {
    bounded_bincode_deserialize(bytes, MAX_TX_BYTES as u64)
}

pub fn decode_block_bounded(bytes: &[u8]) -> Result<Block, bincode::Error> {
    bounded_bincode_deserialize(bytes, MAX_BLOCK_BYTES as u64)
}

/// Deterministic commitment over canonically ordered non-empty accounts.
pub fn compute_state_root<'a, I>(sorted_accounts: I) -> Hash
where
    I: IntoIterator<Item = (&'a Address, &'a AccountState)>,
{
    let mut h = blake3::Hasher::new_derive_key(CTX_STATE_ROOT);
    for (addr, acct) in sorted_accounts {
        if acct.is_empty() {
            continue;
        }
        h.update(addr);
        h.update(&acct.balance.to_le_bytes());
        h.update(&acct.nonce.to_le_bytes());
    }
    *h.finalize().as_bytes()
}
