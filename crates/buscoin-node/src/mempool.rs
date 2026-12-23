use buscoin_core::params::{
    MAX_BLOCK_BYTES, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_TXS, MAX_PENDING_PER_SENDER, MAX_TX_BYTES,
    MIN_FEE_PER_BYTE,
};
use buscoin_core::types::{Address, Hash, Transaction};
use buscoin_storage::{ChainStore, StorageError, SubmitOutcome};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashSet};
use std::fmt;

const BLOCK_HEADER_OVERHEAD_MARGIN: usize = 512;

#[derive(Debug)]
pub enum MempoolError {
    ZeroAmount,
    TxTooLarge { max: usize, got: usize },
    FeeTooLow { min: u64, got: u64 },
    InvalidSignature,
    DuplicateTx,
    NonceTooLow { expected: u64, got: u64 },
    NonceGap { expected: u64, got: u64 },
    RbfFeeTooLow { required: u64, got: u64 },
    InsufficientBalance { needed: u64, available: u64 },
    SenderLimitReached,
    MempoolFull,
    Overflow,
    Storage(StorageError),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroAmount => write!(f, "zero-amount transaction"),
            Self::TxTooLarge { max, got } => {
                write!(f, "transaction too large: max {max} bytes, got {got}")
            }
            Self::FeeTooLow { min, got } => {
                write!(f, "fee too low for tx size: min {min}, got {got}")
            }
            Self::InvalidSignature => {
                write!(f, "invalid signature, pubkey commitment, or chain_id")
            }
            Self::DuplicateTx => write!(f, "duplicate transaction"),
            Self::NonceTooLow { expected, got } => {
                write!(f, "nonce too low: confirmed {expected}, got {got}")
            }
            Self::NonceGap { expected, got } => {
                write!(f, "nonce gap: expected {expected}, got {got}")
            }
            Self::RbfFeeTooLow { required, got } => {
                write!(f, "RBF fee bump too low: required {required}, got {got}")
            }
            Self::InsufficientBalance { needed, available } => {
                write!(f, "insufficient balance: need {needed}, have {available}")
            }
            Self::SenderLimitReached => write!(f, "sender pending transaction limit reached"),
            Self::MempoolFull => write!(f, "mempool capacity reached"),
            Self::Overflow => write!(f, "arithmetic overflow"),
            Self::Storage(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for MempoolError {}

impl From<StorageError> for MempoolError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

#[derive(Clone, Debug)]
pub struct MempoolTxSummary {
    pub tx: Transaction,
    pub tx_id: Hash,
    pub size_bytes: usize,
    pub fee_per_byte: u64,
}

#[derive(Clone, Debug)]
pub struct MempoolSnapshot {
    pub count: usize,
    pub total_bytes: usize,
    pub min_fee_per_byte: u64,
    pub max_fee_per_byte: u64,
    pub top_txs: Vec<MempoolTxSummary>,
}

#[derive(Clone)]
struct PendingEntry {
    tx: Transaction,
    size: usize,
    tx_id: Hash,
}

#[derive(Eq, PartialEq)]
struct HeapEntry {
    fee: u64,
    size: usize,
    tx_id: Hash,
    sender: Address,
    nonce: u64,
}

fn cmp_rate(fee_a: u64, size_a: usize, fee_b: u64, size_b: usize) -> Ordering {
    let lhs = (fee_a as u128) * (size_b.max(1) as u128);
    let rhs = (fee_b as u128) * (size_a.max(1) as u128);
    lhs.cmp(&rhs)
}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_rate(self.fee, self.size, other.fee, other.size)
            .then_with(|| self.tx_id.cmp(&other.tx_id))
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub struct Mempool {
    by_sender: BTreeMap<Address, BTreeMap<u64, PendingEntry>>,
    tx_ids: HashSet<Hash>,
    total_bytes: usize,
    max_txs: usize,
    max_bytes: usize,
    max_per_sender: usize,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

impl Mempool {
    pub fn new() -> Self {
        Self::with_limits(MAX_MEMPOOL_TXS, MAX_MEMPOOL_BYTES, MAX_PENDING_PER_SENDER)
    }

    pub fn with_limits(max_txs: usize, max_bytes: usize, max_per_sender: usize) -> Self {
        Self {
            by_sender: BTreeMap::new(),
            tx_ids: HashSet::new(),
            total_bytes: 0,
            max_txs,
            max_bytes,
            max_per_sender,
        }
    }

    pub fn len(&self) -> usize {
        self.tx_ids.len()
    }

    #[allow(dead_code)]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.tx_ids.is_empty()
    }

    pub fn contains(&self, tx_id: &Hash) -> bool {
        self.tx_ids.contains(tx_id)
    }

    pub fn get(&self, tx_id: &Hash) -> Option<Transaction> {
        if !self.tx_ids.contains(tx_id) {
            return None;
        }
        for queue in self.by_sender.values() {
            for entry in queue.values() {
                if &entry.tx_id == tx_id {
                    return Some(entry.tx.clone());
                }
            }
        }
        None
    }

    pub fn summary(&self, top_n: usize) -> MempoolSnapshot {
        if self.tx_ids.is_empty() {
            return MempoolSnapshot {
                count: 0,
                total_bytes: 0,
                min_fee_per_byte: 0,
                max_fee_per_byte: 0,
                top_txs: Vec::new(),
            };
        }

        let mut all: Vec<MempoolTxSummary> = Vec::with_capacity(self.tx_ids.len());
        let mut min_rate = u64::MAX;
        let mut max_rate = 0u64;

        for queue in self.by_sender.values() {
            for entry in queue.values() {
                let size_u64 = entry.size.max(1) as u64;
                let rate = entry.tx.fee / size_u64;
                min_rate = min_rate.min(rate);
                max_rate = max_rate.max(rate);
                all.push(MempoolTxSummary {
                    tx: entry.tx.clone(),
                    tx_id: entry.tx_id,
                    size_bytes: entry.size,
                    fee_per_byte: rate,
                });
            }
        }

        all.sort_by(|a, b| {
            cmp_rate(b.tx.fee, b.size_bytes, a.tx.fee, a.size_bytes)
                .then_with(|| a.tx_id.cmp(&b.tx_id))
        });
        all.truncate(top_n);

        MempoolSnapshot {
            count: self.tx_ids.len(),
            total_bytes: self.total_bytes,
            min_fee_per_byte: if min_rate == u64::MAX { 0 } else { min_rate },
            max_fee_per_byte: max_rate,
            top_txs: all,
        }
    }

    /// Returns `(next_pending_nonce, pending_outgoing_total)` for `addr`.
    pub fn pending_summary(&self, addr: &Address, confirmed_nonce: u64) -> (u64, u64) {
        let Some(queue) = self.by_sender.get(addr) else {
            return (confirmed_nonce, 0);
        };
        let mut next = confirmed_nonce;
        let mut total: u64 = 0;
        for (&nonce, entry) in queue {
            if nonce < confirmed_nonce {
                continue;
            }
            if nonce == next {
                next = next.saturating_add(1);
            }
            let cost = entry.tx.amount.saturating_add(entry.tx.fee);
            total = total.saturating_add(cost);
        }
        (next, total)
    }

    pub fn insert(&mut self, tx: Transaction, store: &ChainStore) -> Result<Hash, MempoolError> {
        if tx.amount == 0 {
            return Err(MempoolError::ZeroAmount);
        }
        let tx_size = tx.encoded_size();
        if tx_size > MAX_TX_BYTES {
            return Err(MempoolError::TxTooLarge {
                max: MAX_TX_BYTES,
                got: tx_size,
            });
        }
        let min_fee = (tx_size as u64).saturating_mul(MIN_FEE_PER_BYTE);
        if tx.fee < min_fee {
            return Err(MempoolError::FeeTooLow {
                min: min_fee,
                got: tx.fee,
            });
        }
        if !tx.verify_signature_for_network(store.network()) {
            return Err(MempoolError::InvalidSignature);
        }

        let tx_id = tx.tx_id();
        if self.tx_ids.contains(&tx_id) {
            return Err(MempoolError::DuplicateTx);
        }

        let confirmed = store.get_account(&tx.from)?;
        if tx.nonce < confirmed.nonce {
            return Err(MempoolError::NonceTooLow {
                expected: confirmed.nonce,
                got: tx.nonce,
            });
        }

        let tx_cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or(MempoolError::Overflow)?;

        let is_rbf = self
            .by_sender
            .get(&tx.from)
            .is_some_and(|q| q.contains_key(&tx.nonce));

        if is_rbf {
            let queue = self
                .by_sender
                .get(&tx.from)
                .expect("sender queue checked above");
            let old_entry = &queue[&tx.nonce];
            let bump = (old_entry.tx.fee / 10).max(1);
            let required = old_entry
                .tx
                .fee
                .checked_add(bump)
                .ok_or(MempoolError::Overflow)?;
            if tx.fee < required {
                return Err(MempoolError::RbfFeeTooLow {
                    required,
                    got: tx.fee,
                });
            }

            let mut needed: u64 = 0;
            for (&n, pending) in queue {
                let cost = if n == tx.nonce {
                    tx_cost
                } else {
                    pending
                        .tx
                        .amount
                        .checked_add(pending.tx.fee)
                        .ok_or(MempoolError::Overflow)?
                };
                needed = needed.checked_add(cost).ok_or(MempoolError::Overflow)?;
            }
            if needed > confirmed.balance {
                return Err(MempoolError::InsufficientBalance {
                    needed,
                    available: confirmed.balance,
                });
            }

            let old_id = old_entry.tx_id;
            let old_size = old_entry.size;
            if tx_size > old_size {
                let extra = tx_size - old_size;
                self.ensure_capacity(0, extra, tx.from, tx.fee, tx_size)?;
            }

            self.tx_ids.remove(&old_id);
            self.tx_ids.insert(tx_id);
            self.total_bytes = self.total_bytes - old_size + tx_size;
            self.by_sender.entry(tx.from).or_default().insert(
                tx.nonce,
                PendingEntry {
                    tx,
                    size: tx_size,
                    tx_id,
                },
            );
            return Ok(tx_id);
        }

        // New pending transaction: disallow nonce gaps.
        let existing = self.by_sender.get(&tx.from);
        let expected_nonce = match existing.and_then(|q| q.keys().next_back().copied()) {
            Some(last) => last.checked_add(1).ok_or(MempoolError::Overflow)?,
            None => confirmed.nonce,
        };
        if tx.nonce != expected_nonce {
            return Err(MempoolError::NonceGap {
                expected: expected_nonce,
                got: tx.nonce,
            });
        }

        let sender_len = existing.map_or(0, BTreeMap::len);
        if sender_len >= self.max_per_sender {
            return Err(MempoolError::SenderLimitReached);
        }

        let mut needed: u64 = tx_cost;
        if let Some(queue) = existing {
            for pending in queue.values() {
                let cost = pending
                    .tx
                    .amount
                    .checked_add(pending.tx.fee)
                    .ok_or(MempoolError::Overflow)?;
                needed = needed.checked_add(cost).ok_or(MempoolError::Overflow)?;
            }
        }
        if needed > confirmed.balance {
            return Err(MempoolError::InsufficientBalance {
                needed,
                available: confirmed.balance,
            });
        }

        if tx_size > self.max_bytes || self.max_txs == 0 {
            return Err(MempoolError::MempoolFull);
        }
        self.ensure_capacity(1, tx_size, tx.from, tx.fee, tx_size)?;

        self.by_sender.entry(tx.from).or_default().insert(
            tx.nonce,
            PendingEntry {
                tx,
                size: tx_size,
                tx_id,
            },
        );
        self.tx_ids.insert(tx_id);
        self.total_bytes += tx_size;
        Ok(tx_id)
    }

    /// Plans and executes tail-evictions of other senders' lowest fee-per-byte transactions
    /// only if doing so frees enough count and byte budget for the incoming transaction.
    fn ensure_capacity(
        &mut self,
        add_count: usize,
        add_bytes: usize,
        incoming_sender: Address,
        incoming_fee: u64,
        incoming_size: usize,
    ) -> Result<(), MempoolError> {
        if self.tx_ids.len() + add_count <= self.max_txs
            && self.total_bytes + add_bytes <= self.max_bytes
        {
            return Ok(());
        }

        // Simulate peeling tail txs from other senders so we never evict unless sufficient space is freed.
        let mut simulated_tails: BTreeMap<Address, Vec<(u64, PendingEntry)>> = self
            .by_sender
            .iter()
            .filter(|(&addr, q)| addr != incoming_sender && !q.is_empty())
            .map(|(&addr, q)| {
                let items = q.iter().map(|(&n, e)| (n, e.clone())).collect();
                (addr, items)
            })
            .collect();

        let mut planned_evictions: Vec<(Address, u64, Hash, usize)> = Vec::new();
        let mut proj_count = self.tx_ids.len() + add_count;
        let mut proj_bytes = self.total_bytes + add_bytes;

        while proj_count > self.max_txs || proj_bytes > self.max_bytes {
            let best_victim = simulated_tails
                .iter()
                .filter_map(|(&addr, vec)| {
                    vec.last()
                        .map(|(nonce, entry)| (addr, *nonce, entry.tx.fee, entry.size, entry.tx_id))
                })
                .min_by(|a, b| cmp_rate(a.2, a.3, b.2, b.3).then_with(|| a.0.cmp(&b.0)));

            let Some((v_addr, v_nonce, v_fee, v_size, v_id)) = best_victim else {
                return Err(MempoolError::MempoolFull);
            };

            if cmp_rate(incoming_fee, incoming_size, v_fee, v_size) != Ordering::Greater {
                return Err(MempoolError::MempoolFull);
            }

            if let Some(vec) = simulated_tails.get_mut(&v_addr) {
                vec.pop();
                if vec.is_empty() {
                    simulated_tails.remove(&v_addr);
                }
            }
            proj_count -= 1;
            proj_bytes -= v_size;
            planned_evictions.push((v_addr, v_nonce, v_id, v_size));
        }

        for (addr, nonce, id, size) in planned_evictions {
            if let Some(queue) = self.by_sender.get_mut(&addr) {
                queue.remove(&nonce);
                if queue.is_empty() {
                    self.by_sender.remove(&addr);
                }
            }
            self.tx_ids.remove(&id);
            self.total_bytes -= size;
        }
        Ok(())
    }

    /// Selects up to `max_txs` valid transactions ordered by fee-per-byte (`u128` cross-multiplication,
    /// tie-break by `tx_id`) while preserving per-sender nonce order, balance validity, and `MAX_BLOCK_BYTES`.
    pub fn select_for_block(&self, max_txs: usize, store: &ChainStore) -> Vec<Transaction> {
        let mut selected = Vec::with_capacity(max_txs.min(self.tx_ids.len()));
        if max_txs == 0 {
            return selected;
        }

        let max_tx_payload_bytes = MAX_BLOCK_BYTES.saturating_sub(BLOCK_HEADER_OVERHEAD_MARGIN);
        let mut used_bytes: usize = 0;

        let mut heap = BinaryHeap::new();
        let mut balances: BTreeMap<Address, u64> = BTreeMap::new();
        let mut next_nonce: BTreeMap<Address, u64> = BTreeMap::new();

        for (&sender, queue) in &self.by_sender {
            let Ok(confirmed) = store.get_account(&sender) else {
                continue;
            };
            if let Some(first_entry) = queue.get(&confirmed.nonce) {
                balances.insert(sender, confirmed.balance);
                next_nonce.insert(sender, confirmed.nonce);
                heap.push(HeapEntry {
                    fee: first_entry.tx.fee,
                    size: first_entry.size,
                    tx_id: first_entry.tx_id,
                    sender,
                    nonce: first_entry.tx.nonce,
                });
            }
        }

        while selected.len() < max_txs {
            let Some(entry) = heap.pop() else {
                break;
            };
            let Some(queue) = self.by_sender.get(&entry.sender) else {
                continue;
            };
            let Some(pending) = queue.get(&entry.nonce) else {
                continue;
            };
            let expected = next_nonce.get(&entry.sender).copied().unwrap_or(u64::MAX);
            if pending.tx.nonce != expected {
                continue;
            }
            if used_bytes + pending.size > max_tx_payload_bytes {
                continue;
            }

            let Some(cost) = pending.tx.amount.checked_add(pending.tx.fee) else {
                continue;
            };
            let avail = balances.get(&entry.sender).copied().unwrap_or(0);
            if avail < cost {
                continue;
            }

            let mut updated_bal = avail - cost;
            if pending.tx.to == pending.tx.from {
                updated_bal = updated_bal.saturating_add(pending.tx.amount);
            }
            balances.insert(entry.sender, updated_bal);
            used_bytes += pending.size;
            selected.push(pending.tx.clone());

            if let Some(next_n) = pending.tx.nonce.checked_add(1) {
                next_nonce.insert(entry.sender, next_n);
                if let Some(next_entry) = queue.get(&next_n) {
                    heap.push(HeapEntry {
                        fee: next_entry.tx.fee,
                        size: next_entry.size,
                        tx_id: next_entry.tx_id,
                        sender: entry.sender,
                        nonce: next_n,
                    });
                }
            }
        }

        selected
    }

    /// Reconciles mempool state with a canonical chain update (block extension or reorg).
    pub fn on_chain_update(&mut self, outcome: &SubmitOutcome, store: &ChainStore) {
        match outcome {
            SubmitOutcome::ExtendedCanonical { applied_tx_ids, .. } => {
                self.remove_tx_ids(applied_tx_ids);
                self.prune_invalidated(store);
            }
            SubmitOutcome::Reorged {
                reverted_txs,
                applied_tx_ids,
                ..
            } => {
                self.remove_tx_ids(applied_tx_ids);
                self.prune_invalidated(store);

                let applied_set: HashSet<Hash> = applied_tx_ids.iter().copied().collect();
                for tx in reverted_txs {
                    if applied_set.contains(&tx.tx_id()) {
                        continue;
                    }
                    let _ = self.insert(tx.clone(), store);
                }
                self.prune_invalidated(store);
            }
            SubmitOutcome::StoredSideChain { .. } | SubmitOutcome::AlreadyKnown => {}
        }
    }

    fn remove_tx_ids(&mut self, ids: &[Hash]) {
        if ids.is_empty() {
            return;
        }
        let id_set: HashSet<Hash> = ids.iter().copied().collect();
        self.tx_ids.retain(|id| !id_set.contains(id));
        let mut removed_bytes = 0usize;
        self.by_sender.retain(|_, queue| {
            queue.retain(|_, entry| {
                if id_set.contains(&entry.tx_id) {
                    removed_bytes += entry.size;
                    false
                } else {
                    true
                }
            });
            !queue.is_empty()
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }

    fn prune_invalidated(&mut self, store: &ChainStore) {
        let senders: Vec<Address> = self.by_sender.keys().copied().collect();
        for sender in senders {
            let Ok(confirmed) = store.get_account(&sender) else {
                continue;
            };
            let Some(queue) = self.by_sender.get_mut(&sender) else {
                continue;
            };

            let mut expected = confirmed.nonce;
            let mut remaining_bal = confirmed.balance;
            let mut to_remove = Vec::new();
            let mut keep_going = true;

            for (&nonce, entry) in queue.iter() {
                if !keep_going || nonce != expected {
                    to_remove.push(nonce);
                    keep_going = false;
                    continue;
                }
                match entry.tx.amount.checked_add(entry.tx.fee) {
                    Some(cost) if cost <= remaining_bal => {
                        remaining_bal -= cost;
                        expected = match expected.checked_add(1) {
                            Some(n) => n,
                            None => {
                                keep_going = false;
                                expected
                            }
                        };
                    }
                    _ => {
                        to_remove.push(nonce);
                        keep_going = false;
                    }
                }
            }

            for nonce in to_remove {
                if let Some(removed) = queue.remove(&nonce) {
                    self.tx_ids.remove(&removed.tx_id);
                    self.total_bytes = self.total_bytes.saturating_sub(removed.size);
                }
            }
            if queue.is_empty() {
                self.by_sender.remove(&sender);
            }
        }
    }
}
