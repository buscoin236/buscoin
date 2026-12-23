use crate::params::{
    block_reward, MAX_BLOCK_BYTES, MAX_TXS_PER_BLOCK, MAX_TX_BYTES, MIN_FEE_PER_BYTE,
    PROTOCOL_VERSION,
};
use crate::pow::meets_target;
use crate::types::{
    compute_state_root, compute_tx_root, AccountState, Address, Block, Hash, Transaction,
};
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
}

/// Captures exact pre-block state for every modified account so rollbacks are O(block_txs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UndoLog {
    pub entries: Vec<(Address, Option<AccountState>)>,
}

/// Context-free checks runnable on any incoming block before touching account state.
pub fn validate_block_structure(block: &Block) -> Result<(), ConsensusError> {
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
    if !meets_target(&block.hash(), &block.header.target) {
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
        if !tx.verify_signature() {
            return Err(ConsensusError::InvalidSignature);
        }
    }
    Ok(())
}

/// Pure deterministic state transition on an in-memory snapshot.
/// Returns `(next_state, undo_log, new_state_root, block_reward)` without mutating `state` if any check fails.
pub fn execute_block_txs(
    state: &BTreeMap<Address, AccountState>,
    emitted_before: u64,
    miner: Address,
    txs: &[Transaction],
) -> Result<(BTreeMap<Address, AccountState>, UndoLog, Hash, u64), ConsensusError> {
    let mut next = state.clone();
    let mut touched_before: BTreeMap<Address, Option<AccountState>> = BTreeMap::new();
    let mut total_fees: u64 = 0;

    let mut record_original = |addr: Address, current: &BTreeMap<Address, AccountState>| {
        touched_before
            .entry(addr)
            .or_insert_with(|| current.get(&addr).cloned());
    };

    for tx in txs {
        if tx.amount == 0 {
            return Err(ConsensusError::ZeroAmount);
        }
        if !tx.verify_signature() {
            return Err(ConsensusError::InvalidSignature);
        }

        let total_cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or(ConsensusError::Overflow)?;

        record_original(tx.from, &next);
        record_original(tx.to, &next);

        let sender = next.entry(tx.from).or_default();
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

        let recipient = next.entry(tx.to).or_default();
        recipient.balance = recipient
            .balance
            .checked_add(tx.amount)
            .ok_or(ConsensusError::Overflow)?;

        total_fees = total_fees
            .checked_add(tx.fee)
            .ok_or(ConsensusError::Overflow)?;
    }

    record_original(miner, &next);
    let reward = block_reward(emitted_before);
    let miner_acct = next.entry(miner).or_default();
    miner_acct.balance = miner_acct
        .balance
        .checked_add(reward)
        .and_then(|b| b.checked_add(total_fees))
        .ok_or(ConsensusError::Overflow)?;

    next.retain(|_, acct| !acct.is_empty());

    let root = compute_state_root(&next);
    let undo = UndoLog {
        entries: touched_before.into_iter().collect(),
    };
    Ok((next, undo, root, reward))
}
