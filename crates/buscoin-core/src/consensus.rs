use crate::params::{
    block_reward, Network, GENESIS_MINER, MAX_BLOCK_BYTES, MAX_TXS_PER_BLOCK, MAX_TX_BYTES,
    MIN_FEE_PER_BYTE, PROTOCOL_VERSION,
};
use crate::pow::{meets_target_for_network, mine_header_for_network};
use crate::smt::{InMemorySmtStore, SmtError, SmtWriteStore, SparseMerkleTree};
use crate::types::{compute_tx_root, AccountState, Address, Block, BlockHeader, Hash, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("unsupported protocol version")]
    BadVersion,
    #[error("too many transactions in block")]
    TooManyTransactions,
    #[error("block exceeds max size ({got} > {max} bytes)")]
    BlockTooLarge { max: usize, got: usize },
    #[error("transaction exceeds max size ({got} > {max} bytes)")]
    TxTooLarge { max: usize, got: usize },
    #[error("transaction fee {got} below minimum fee-rate requirement {min_fee}")]
    FeeBelowMinRate { min_fee: u64, got: u64 },
    #[error("tx_root mismatch")]
    BadTxRoot,
    #[error("proof of work does not meet target")]
    InvalidPoW,
    #[error("invalid block height: expected {expected}, got {got}")]
    BadHeight { expected: u64, got: u64 },
    #[error("timestamp must exceed median time past")]
    TimestampTooOld,
    #[error("timestamp too far in future")]
    TimestampTooFuture,
    #[error("difficulty target mismatch")]
    BadTarget,
    #[error("zero-amount transaction")]
    ZeroAmount,
    #[error("invalid transaction signature, public key commitment, or chain_id")]
    InvalidSignature,
    #[error("nonce mismatch: expected {expected}, got {got}")]
    BadNonce { expected: u64, got: u64 },
    #[error("insufficient balance")]
    InsufficientBalance,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("state_root mismatch")]
    BadStateRoot,
    #[error("SMT error: {0}")]
    Smt(#[from] SmtError),
    #[error("account lookup error: {0}")]
    AccountLookup(String),
}

/// Captures exact pre-block state for every modified account so rollbacks are O(block_txs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UndoLog {
    pub entries: Vec<(Address, Option<AccountState>)>,
}

pub trait AccountLookup {
    fn get_account(&self, addr: &Address) -> Result<Option<AccountState>, ConsensusError>;
}

impl AccountLookup for BTreeMap<Address, AccountState> {
    fn get_account(&self, addr: &Address) -> Result<Option<AccountState>, ConsensusError> {
        Ok(self.get(addr).cloned())
    }
}

#[derive(Clone, Debug)]
pub struct BlockTransition {
    pub modified_accounts: BTreeMap<Address, AccountState>,
    pub undo_log: UndoLog,
    pub state_root: Hash,
    pub reward: u64,
}

/// Context-free checks runnable on any incoming block for `network` before touching account state.
pub fn validate_block_structure_for_network(
    block: &Block,
    network: Network,
) -> Result<(), ConsensusError> {
    if block.header.version != PROTOCOL_VERSION {
        return Err(ConsensusError::BadVersion);
    }
    if block.transactions.len() > MAX_TXS_PER_BLOCK {
        return Err(ConsensusError::TooManyTransactions);
    }
    let block_size = block.encoded_size();
    if block_size > MAX_BLOCK_BYTES {
        return Err(ConsensusError::BlockTooLarge {
            max: MAX_BLOCK_BYTES,
            got: block_size,
        });
    }
    if block.header.tx_root != compute_tx_root(&block.transactions) {
        return Err(ConsensusError::BadTxRoot);
    }
    if !meets_target_for_network(&block.hash(), &block.header.target, network) {
        return Err(ConsensusError::InvalidPoW);
    }
    for tx in &block.transactions {
        if tx.amount == 0 {
            return Err(ConsensusError::ZeroAmount);
        }
        let tx_size = tx.encoded_size();
        if tx_size > MAX_TX_BYTES {
            return Err(ConsensusError::TxTooLarge {
                max: MAX_TX_BYTES,
                got: tx_size,
            });
        }
        let min_fee = (tx_size as u64).saturating_mul(MIN_FEE_PER_BYTE);
        if tx.fee < min_fee {
            return Err(ConsensusError::FeeBelowMinRate {
                min_fee,
                got: tx.fee,
            });
        }
        if !tx.verify_signature_for_network(network) {
            return Err(ConsensusError::InvalidSignature);
        }
    }
    Ok(())
}

/// Context-free checks for Devnet blocks.
pub fn validate_block_structure(block: &Block) -> Result<(), ConsensusError> {
    validate_block_structure_for_network(block, Network::Devnet)
}

/// Pure deterministic $O(k \log N)$ state transition using lazy account lookup and an SMT store.
pub fn execute_block_txs_for_network<A: AccountLookup, S: SmtWriteStore>(
    accounts: &A,
    smt_store: &mut S,
    emitted_before: u64,
    miner: Address,
    txs: &[Transaction],
    network: Network,
) -> Result<BlockTransition, ConsensusError> {
    let mut working: BTreeMap<Address, AccountState> = BTreeMap::new();
    let mut touched_before: BTreeMap<Address, Option<AccountState>> = BTreeMap::new();
    let mut total_fees: u64 = 0;

    let ensure_loaded = |addr: Address,
                         working: &mut BTreeMap<Address, AccountState>,
                         touched_before: &mut BTreeMap<Address, Option<AccountState>>|
     -> Result<(), ConsensusError> {
        if let std::collections::btree_map::Entry::Vacant(entry) = working.entry(addr) {
            let orig = accounts.get_account(&addr)?;
            touched_before.entry(addr).or_insert_with(|| orig.clone());
            entry.insert(orig.unwrap_or_default());
        }
        Ok(())
    };

    for tx in txs {
        if tx.amount == 0 {
            return Err(ConsensusError::ZeroAmount);
        }
        if !tx.verify_signature_for_network(network) {
            return Err(ConsensusError::InvalidSignature);
        }

        let total_cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or(ConsensusError::Overflow)?;

        ensure_loaded(tx.from, &mut working, &mut touched_before)?;
        ensure_loaded(tx.to, &mut working, &mut touched_before)?;

        {
            let sender = working
                .get_mut(&tx.from)
                .expect("sender was just inserted into working map");
            if tx.nonce != sender.nonce {
                return Err(ConsensusError::BadNonce {
                    expected: sender.nonce,
                    got: tx.nonce,
                });
            }
            if sender.balance < total_cost {
                return Err(ConsensusError::InsufficientBalance);
            }
            sender.balance -= total_cost;
            sender.nonce = sender
                .nonce
                .checked_add(1)
                .ok_or(ConsensusError::Overflow)?;
        }

        {
            let recipient = working
                .get_mut(&tx.to)
                .expect("recipient was just inserted into working map");
            recipient.balance = recipient
                .balance
                .checked_add(tx.amount)
                .ok_or(ConsensusError::Overflow)?;
        }

        total_fees = total_fees
            .checked_add(tx.fee)
            .ok_or(ConsensusError::Overflow)?;
    }

    ensure_loaded(miner, &mut working, &mut touched_before)?;
    let reward = block_reward(emitted_before);
    {
        let miner_acct = working
            .get_mut(&miner)
            .expect("miner was just inserted into working map");
        miner_acct.balance = miner_acct
            .balance
            .checked_add(reward)
            .and_then(|b| b.checked_add(total_fees))
            .ok_or(ConsensusError::Overflow)?;
    }

    let mut smt = SparseMerkleTree::new(smt_store);
    for (&addr, acct) in &working {
        let normalized = if acct.is_empty() {
            None
        } else {
            Some(acct.clone())
        };
        smt.update(addr, normalized)?;
    }
    let state_root = smt.root()?;

    Ok(BlockTransition {
        modified_accounts: working,
        undo_log: UndoLog {
            entries: touched_before.into_iter().collect(),
        },
        state_root,
        reward,
    })
}

/// Devnet wrapper for `execute_block_txs_for_network`.
pub fn execute_block_txs<A: AccountLookup, S: SmtWriteStore>(
    accounts: &A,
    smt_store: &mut S,
    emitted_before: u64,
    miner: Address,
    txs: &[Transaction],
) -> Result<BlockTransition, ConsensusError> {
    execute_block_txs_for_network(
        accounts,
        smt_store,
        emitted_before,
        miner,
        txs,
        Network::Devnet,
    )
}

/// Builds the deterministic v1.0 Genesis block for `network` and `genesis_miner`.
/// Uses the pre-mined hardcoded `genesis_nonce` when `genesis_miner == network.params().genesis_miner`
/// and it satisfies PoW, returning in <1ms.
pub fn genesis_block_with_miner_for_network(
    network: Network,
    genesis_miner: Address,
) -> (Block, BlockTransition) {
    let params = network.params();
    let empty: BTreeMap<Address, AccountState> = BTreeMap::new();
    let mut mem_smt = InMemorySmtStore::new();
    let transition =
        execute_block_txs_for_network(&empty, &mut mem_smt, 0, genesis_miner, &[], network)
            .expect("genesis state transition must succeed");
    let mut template = BlockHeader::new_template(
        0,
        params.genesis_timestamp,
        [0u8; 32],
        compute_tx_root(&[]),
        transition.state_root,
        genesis_miner,
        params.initial_target_bytes,
    );
    let header = match params.genesis_nonce {
        Some(nonce) if genesis_miner == params.genesis_miner => {
            template.nonce = nonce;
            if meets_target_for_network(&template.hash(), &template.target, network) {
                template
            } else {
                mine_header_for_network(template, network)
            }
        }
        _ => mine_header_for_network(template, network),
    };
    let block = Block {
        header,
        transactions: vec![],
    };
    (block, transition)
}

/// Builds the canonical v1.0 Genesis block for `network`.
pub fn genesis_block_for_network(network: Network) -> Block {
    genesis_block_with_miner_for_network(network, network.params().genesis_miner).0
}

/// Builds the deterministic v1.0 Devnet Genesis block for `genesis_miner`.
pub fn genesis_block_with_miner(genesis_miner: Address) -> (Block, BlockTransition) {
    genesis_block_with_miner_for_network(Network::Devnet, genesis_miner)
}

/// Builds the canonical v1.0 Devnet Genesis block with `GENESIS_MINER`.
pub fn genesis_block() -> Block {
    genesis_block_with_miner_for_network(Network::Devnet, GENESIS_MINER).0
}
