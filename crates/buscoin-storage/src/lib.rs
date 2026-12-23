use buscoin_core::consensus::{
    execute_block_txs, validate_block_structure, ConsensusError, UndoLog,
};
use buscoin_core::params::{
    block_reward, GENESIS_MINER, GENESIS_TIMESTAMP, LWMA_WINDOW, MAX_FUTURE_DRIFT_SECS,
    MAX_TARGET_BYTES, MTP_WINDOW,
};
use buscoin_core::pow::{block_work, lwma_next_target, median_time_past, mine_header};
use buscoin_core::types::{
    compute_tx_root, AccountState, Address, Block, BlockHeader, Hash, Transaction,
};
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const BLOCK_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_meta");
const CANONICAL: TableDefinition<u64, &[u8]> = TableDefinition::new("canonical");
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
const UNDO_LOGS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo_logs");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const KEY_CHAIN_TIP: &str = "chain_tip";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockMeta {
    pub height: u64,
    pub prev_hash: Hash,
    pub cumulative_work: [u8; 32], // Big-endian U256
    pub emitted_supply: u64,       // Total minted stops up to and including this block
}

#[derive(Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    ExtendedCanonical {
        height: u64,
        hash: Hash,
        applied_tx_ids: Vec<Hash>,
    },
    StoredSideChain {
        height: u64,
        hash: Hash,
    },
    Reorged {
        new_height: u64,
        new_tip: Hash,
        reverted_blocks: usize,
        applied_blocks: usize,
        reverted_txs: Vec<Transaction>,
        applied_tx_ids: Vec<Hash>,
    },
    AlreadyKnown,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database open error: {0}")]
    Database(#[source] Box<redb::DatabaseError>),
    #[error("database error: {0}")]
    Db(#[source] Box<redb::Error>),
    #[error("table error: {0}")]
    Table(#[source] Box<redb::TableError>),
    #[error("storage error: {0}")]
    Storage(#[source] Box<redb::StorageError>),
    #[error("transaction error: {0}")]
    Txn(#[source] Box<redb::TransactionError>),
    #[error("commit error: {0}")]
    Commit(#[source] Box<redb::CommitError>),
    #[error("codec error: {0}")]
    Codec(#[from] bincode::Error),
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("unknown parent block")]
    UnknownParent,
    #[error("chain is not initialized with genesis")]
    NotInitialized,
}

macro_rules! impl_boxed_from {
    ($($err:ty => $variant:ident),+ $(,)?) => {
        $(
            impl From<$err> for StorageError {
                fn from(err: $err) -> Self {
                    Self::$variant(Box::new(err))
                }
            }
        )+
    };
}

impl_boxed_from!(
    redb::DatabaseError => Database,
    redb::Error => Db,
    redb::TableError => Table,
    redb::StorageError => Storage,
    redb::TransactionError => Txn,
    redb::CommitError => Commit,
);

pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        let wtx = db.begin_write()?;
        {
            let _ = wtx.open_table(BLOCKS)?;
            let _ = wtx.open_table(BLOCK_META)?;
            let _ = wtx.open_table(CANONICAL)?;
            let _ = wtx.open_table(ACCOUNTS)?;
            let _ = wtx.open_table(UNDO_LOGS)?;
            let _ = wtx.open_table(META)?;
        }
        wtx.commit()?;
        Ok(Self { db })
    }

    /// Initializes deterministic Genesis with `GENESIS_MINER` if the database is empty.
    pub fn ensure_default_genesis(&self) -> Result<Hash, StorageError> {
        self.ensure_genesis(GENESIS_MINER)
    }

    /// Initializes deterministic Genesis if the database is empty.
    pub fn ensure_genesis(&self, genesis_miner: Address) -> Result<Hash, StorageError> {
        if let Some(tip) = self.chain_tip()? {
            return Ok(tip);
        }

        let empty = BTreeMap::new();
        let (next_state, undo, state_root, reward) =
            execute_block_txs(&empty, 0, genesis_miner, &[])?;
        let header = mine_header(BlockHeader::new_template(
            0,
            GENESIS_TIMESTAMP,
            [0u8; 32],
            compute_tx_root(&[]),
            state_root,
            genesis_miner,
            MAX_TARGET_BYTES,
        ));
        let genesis = Block {
            header,
            transactions: vec![],
        };
        let hash = genesis.hash();
        let work = block_work(&genesis.header.target).to_be_bytes::<32>();
        let meta = BlockMeta {
            height: 0,
            prev_hash: [0u8; 32],
            cumulative_work: work,
            emitted_supply: reward,
        };

        let wtx = self.db.begin_write()?;
        {
            wtx.open_table(BLOCKS)?
                .insert(hash.as_slice(), bincode::serialize(&genesis)?.as_slice())?;
            wtx.open_table(BLOCK_META)?
                .insert(hash.as_slice(), bincode::serialize(&meta)?.as_slice())?;
            wtx.open_table(CANONICAL)?.insert(0u64, hash.as_slice())?;
            wtx.open_table(UNDO_LOGS)?
                .insert(hash.as_slice(), bincode::serialize(&undo)?.as_slice())?;
            let mut accts = wtx.open_table(ACCOUNTS)?;
            for (addr, acct) in &next_state {
                accts.insert(addr.as_slice(), bincode::serialize(acct)?.as_slice())?;
            }
            wtx.open_table(META)?
                .insert(KEY_CHAIN_TIP, hash.as_slice())?;
        }
        wtx.commit()?;
        Ok(hash)
    }

    pub fn chain_tip(&self) -> Result<Option<Hash>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(META)?;
        Ok(table.get(KEY_CHAIN_TIP)?.map(|v| to_hash(v.value())))
    }

    pub fn tip_header(&self) -> Result<BlockHeader, StorageError> {
        let tip = self.chain_tip()?.ok_or(StorageError::NotInitialized)?;
        let blk = self.get_block(&tip)?.ok_or(StorageError::NotInitialized)?;
        Ok(blk.header)
    }

    pub fn genesis_hash(&self) -> Result<Hash, StorageError> {
        self.canonical_hash_at(0)?
            .ok_or(StorageError::NotInitialized)
    }

    pub fn tip_meta(&self) -> Result<(Hash, BlockMeta), StorageError> {
        let rtx = self.db.begin_read()?;
        let meta_kv = rtx.open_table(META)?;
        let tip = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );
        let block_meta = rtx.open_table(BLOCK_META)?;
        let meta: BlockMeta = bincode::deserialize(
            block_meta
                .get(tip.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?;
        Ok((tip, meta))
    }

    pub fn has_block(&self, hash: &Hash) -> Result<bool, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(BLOCKS)?;
        Ok(table.get(hash.as_slice())?.is_some())
    }

    pub fn canonical_hash_at(&self, height: u64) -> Result<Option<Hash>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(CANONICAL)?;
        Ok(table.get(height)?.map(|v| to_hash(v.value())))
    }

    /// Builds a block locator: top 10 consecutive canonical hashes, then exponentially
    /// increasing steps (2, 4, 8, ...), always ending with genesis.
    pub fn build_block_locator(&self) -> Result<Vec<Hash>, StorageError> {
        let rtx = self.db.begin_read()?;
        let meta_kv = rtx.open_table(META)?;
        let tip = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );
        let block_meta = rtx.open_table(BLOCK_META)?;
        let tip_meta: BlockMeta = bincode::deserialize(
            block_meta
                .get(tip.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?;
        let canonical = rtx.open_table(CANONICAL)?;

        let mut locator = Vec::new();
        let mut height = tip_meta.height;
        let mut step: u64 = 1;

        loop {
            if let Some(raw) = canonical.get(height)? {
                locator.push(to_hash(raw.value()));
            }
            if height == 0 {
                break;
            }
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }

        // Ensure genesis is always present as the final entry.
        if let Some(genesis_raw) = canonical.get(0u64)? {
            let genesis = to_hash(genesis_raw.value());
            if locator.last().copied() != Some(genesis) {
                locator.push(genesis);
            }
        }
        Ok(locator)
    }

    /// Finds the highest hash in `locator` present on the canonical chain and returns
    /// up to `max_headers` subsequent canonical headers.
    pub fn headers_after_locator(
        &self,
        locator: &[Hash],
        max_headers: usize,
    ) -> Result<Vec<BlockHeader>, StorageError> {
        if max_headers == 0 {
            return Ok(Vec::new());
        }

        let rtx = self.db.begin_read()?;
        let meta_kv = rtx.open_table(META)?;
        let tip = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );
        let block_meta = rtx.open_table(BLOCK_META)?;
        let tip_height = bincode::deserialize::<BlockMeta>(
            block_meta
                .get(tip.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?
        .height;
        let canonical = rtx.open_table(CANONICAL)?;
        let blocks = rtx.open_table(BLOCKS)?;

        let mut start_height: Option<u64> = None;
        for hash in locator {
            let Some(raw_meta) = block_meta.get(hash.as_slice())? else {
                continue;
            };
            let meta: BlockMeta = bincode::deserialize(raw_meta.value())?;
            let is_canonical = canonical
                .get(meta.height)?
                .is_some_and(|v| to_hash(v.value()) == *hash);
            if is_canonical {
                start_height = Some(match start_height {
                    Some(prev) => prev.max(meta.height),
                    None => meta.height,
                });
            }
        }

        let Some(anchor_height) = start_height else {
            return Ok(Vec::new());
        };

        let mut headers = Vec::new();
        let mut h = anchor_height.saturating_add(1);
        while h <= tip_height && headers.len() < max_headers {
            let Some(raw_hash) = canonical.get(h)? else {
                break;
            };
            let hash = to_hash(raw_hash.value());
            if let Some(raw_blk) = blocks.get(hash.as_slice())? {
                let blk: Block = bincode::deserialize(raw_blk.value())?;
                headers.push(blk.header);
            }
            h += 1;
        }
        Ok(headers)
    }

    pub fn get_block(&self, hash: &Hash) -> Result<Option<Block>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(BLOCKS)?;
        match table.get(hash.as_slice())? {
            Some(v) => Ok(Some(bincode::deserialize(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_account(&self, addr: &Address) -> Result<AccountState, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(ACCOUNTS)?;
        match table.get(addr.as_slice())? {
            Some(v) => Ok(bincode::deserialize(v.value())?),
            None => Ok(AccountState::default()),
        }
    }

    pub fn snapshot_accounts(&self) -> Result<BTreeMap<Address, AccountState>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(ACCOUNTS)?;
        let mut map = BTreeMap::new();
        for item in table.iter()? {
            let (k, v) = item?;
            map.insert(to_hash(k.value()), bincode::deserialize(v.value())?);
        }
        Ok(map)
    }

    /// Builds a valid block template on top of any parent (defaults to current tip).
    pub fn build_block_template(
        &self,
        parent_hash: Hash,
        miner: Address,
        timestamp: u64,
        txs: Vec<Transaction>,
        base_state: &BTreeMap<Address, AccountState>,
    ) -> Result<Block, StorageError> {
        let rtx = self.db.begin_read()?;
        let blocks_tbl = rtx.open_table(BLOCKS)?;
        let meta_tbl = rtx.open_table(BLOCK_META)?;
        let parent: Block = bincode::deserialize(
            blocks_tbl
                .get(parent_hash.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
        let parent_meta: BlockMeta = bincode::deserialize(
            meta_tbl
                .get(parent_hash.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
        let ancestors = load_ancestor_headers(&blocks_tbl, parent_hash, LWMA_WINDOW + 1)?;
        let target = lwma_next_target(&ancestors);
        let next_height = parent.header.height + 1;
        let (_, _, state_root, _) =
            execute_block_txs(base_state, parent_meta.emitted_supply, miner, &txs)?;
        let tx_root = compute_tx_root(&txs);

        Ok(Block {
            header: BlockHeader::new_template(
                next_height,
                timestamp,
                parent_hash,
                tx_root,
                state_root,
                miner,
                target,
            ),
            transactions: txs,
        })
    }

    /// Validates, persists, and automatically executes heaviest-chain reorgs atomically.
    pub fn submit_block(&self, block: Block, now_unix: u64) -> Result<SubmitOutcome, StorageError> {
        validate_block_structure(&block)?;
        let block_hash = block.hash();

        let wtx = self.db.begin_write()?;
        let outcome = {
            let mut blocks_tbl = wtx.open_table(BLOCKS)?;
            if blocks_tbl.get(block_hash.as_slice())?.is_some() {
                return Ok(SubmitOutcome::AlreadyKnown);
            }

            let mut meta_tbl = wtx.open_table(BLOCK_META)?;
            let parent_meta: BlockMeta = bincode::deserialize(
                meta_tbl
                    .get(block.header.prev_hash.as_slice())?
                    .ok_or(StorageError::UnknownParent)?
                    .value(),
            )?;

            if block.header.height != parent_meta.height + 1 {
                return Err(ConsensusError::BadHeight {
                    expected: parent_meta.height + 1,
                    got: block.header.height,
                }
                .into());
            }

            let ancestors =
                load_ancestor_headers(&blocks_tbl, block.header.prev_hash, LWMA_WINDOW + 1)?;
            let mtp_slice: Vec<u64> = ancestors
                .iter()
                .rev()
                .take(MTP_WINDOW)
                .map(|h| h.timestamp)
                .collect();
            if block.header.timestamp <= median_time_past(&mtp_slice) {
                return Err(ConsensusError::TimestampTooOld.into());
            }
            if block.header.timestamp > now_unix.saturating_add(MAX_FUTURE_DRIFT_SECS) {
                return Err(ConsensusError::TimestampTooFuture.into());
            }

            let expected_target = lwma_next_target(&ancestors);
            if block.header.target != expected_target {
                return Err(ConsensusError::BadTarget.into());
            }

            let parent_work = U256::from_be_bytes(parent_meta.cumulative_work);
            let new_work = parent_work.saturating_add(block_work(&block.header.target));
            let reward = block_reward(parent_meta.emitted_supply);
            let new_emitted = parent_meta
                .emitted_supply
                .checked_add(reward)
                .ok_or(ConsensusError::Overflow)?;
            let new_meta = BlockMeta {
                height: block.header.height,
                prev_hash: block.header.prev_hash,
                cumulative_work: new_work.to_be_bytes::<32>(),
                emitted_supply: new_emitted,
            };

            let meta_kv = wtx.open_table(META)?;
            let current_tip = to_hash(
                meta_kv
                    .get(KEY_CHAIN_TIP)?
                    .ok_or(StorageError::NotInitialized)?
                    .value(),
            );
            let tip_meta: BlockMeta = bincode::deserialize(
                meta_tbl
                    .get(current_tip.as_slice())?
                    .ok_or(StorageError::NotInitialized)?
                    .value(),
            )?;
            let tip_work = U256::from_be_bytes(tip_meta.cumulative_work);

            // Store the header-verified block first (rolled back if state validation fails).
            blocks_tbl.insert(
                block_hash.as_slice(),
                bincode::serialize(&block)?.as_slice(),
            )?;
            meta_tbl.insert(
                block_hash.as_slice(),
                bincode::serialize(&new_meta)?.as_slice(),
            )?;

            drop(blocks_tbl);
            drop(meta_tbl);
            drop(meta_kv);

            if block.header.prev_hash == current_tip {
                let applied_tx_ids = block.transactions.iter().map(Transaction::tx_id).collect();
                apply_canonical_block(&wtx, &block, parent_meta.emitted_supply)?;
                SubmitOutcome::ExtendedCanonical {
                    height: block.header.height,
                    hash: block_hash,
                    applied_tx_ids,
                }
            } else if new_work > tip_work {
                let (reverted, applied, reverted_txs, applied_tx_ids) =
                    reorg_to(&wtx, current_tip, block_hash)?;
                SubmitOutcome::Reorged {
                    new_height: block.header.height,
                    new_tip: block_hash,
                    reverted_blocks: reverted,
                    applied_blocks: applied,
                    reverted_txs,
                    applied_tx_ids,
                }
            } else {
                SubmitOutcome::StoredSideChain {
                    height: block.header.height,
                    hash: block_hash,
                }
            }
        };

        wtx.commit()?;
        Ok(outcome)
    }
}

fn apply_canonical_block(
    wtx: &WriteTransaction,
    block: &Block,
    emitted_before: u64,
) -> Result<(), StorageError> {
    let mut state = load_accounts_wtx(wtx)?;
    let (next_state, undo, computed_root, _) = execute_block_txs(
        &state,
        emitted_before,
        block.header.miner,
        &block.transactions,
    )?;

    if computed_root != block.header.state_root {
        return Err(ConsensusError::BadStateRoot.into());
    }

    write_account_diff(wtx, &state, &next_state)?;
    state.clear(); // Explicit drop intent

    let hash = block.hash();
    wtx.open_table(UNDO_LOGS)?
        .insert(hash.as_slice(), bincode::serialize(&undo)?.as_slice())?;
    wtx.open_table(CANONICAL)?
        .insert(block.header.height, hash.as_slice())?;
    wtx.open_table(META)?
        .insert(KEY_CHAIN_TIP, hash.as_slice())?;
    Ok(())
}

fn reorg_to(
    wtx: &WriteTransaction,
    old_tip: Hash,
    new_tip: Hash,
) -> Result<(usize, usize, Vec<Transaction>, Vec<Hash>), StorageError> {
    let meta_tbl = wtx.open_table(BLOCK_META)?;
    let mut a = old_tip;
    let mut b = new_tip;
    let mut meta_a: BlockMeta = bincode::deserialize(
        meta_tbl
            .get(a.as_slice())?
            .ok_or(StorageError::NotInitialized)?
            .value(),
    )?;
    let mut meta_b: BlockMeta = bincode::deserialize(
        meta_tbl
            .get(b.as_slice())?
            .ok_or(StorageError::NotInitialized)?
            .value(),
    )?;

    let mut to_revert = Vec::new();
    let mut to_apply = Vec::new();

    while meta_a.height > meta_b.height {
        to_revert.push((a, meta_a.height));
        a = meta_a.prev_hash;
        meta_a = bincode::deserialize(
            meta_tbl
                .get(a.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
    }
    while meta_b.height > meta_a.height {
        to_apply.push(b);
        b = meta_b.prev_hash;
        meta_b = bincode::deserialize(
            meta_tbl
                .get(b.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
    }
    while a != b {
        to_revert.push((a, meta_a.height));
        to_apply.push(b);
        a = meta_a.prev_hash;
        b = meta_b.prev_hash;
        meta_a = bincode::deserialize(
            meta_tbl
                .get(a.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
        meta_b = bincode::deserialize(
            meta_tbl
                .get(b.as_slice())?
                .ok_or(StorageError::UnknownParent)?
                .value(),
        )?;
    }
    drop(meta_tbl);

    // Collect reverted transactions in chronological (oldest -> newest) block order
    // so per-sender nonce chains can be resurrected cleanly by the mempool.
    let mut reverted_txs = Vec::new();
    for (hash, _) in to_revert.iter().rev() {
        let block: Block = {
            let tbl = wtx.open_table(BLOCKS)?;
            let val = bincode::deserialize(
                tbl.get(hash.as_slice())?
                    .ok_or(StorageError::UnknownParent)?
                    .value(),
            )?;
            drop(tbl);
            val
        };
        reverted_txs.extend(block.transactions);
    }

    // 1. Roll back old branch down to LCA using undo logs.
    for (hash, height) in &to_revert {
        let undo: UndoLog = {
            let tbl = wtx.open_table(UNDO_LOGS)?;
            let val = bincode::deserialize(
                tbl.get(hash.as_slice())?
                    .ok_or(StorageError::NotInitialized)?
                    .value(),
            )?;
            drop(tbl);
            val
        };
        let mut accts = wtx.open_table(ACCOUNTS)?;
        for (addr, prev_state) in undo.entries {
            match prev_state {
                Some(s) => {
                    accts.insert(addr.as_slice(), bincode::serialize(&s)?.as_slice())?;
                }
                None => {
                    accts.remove(addr.as_slice())?;
                }
            }
        }
        drop(accts);
        wtx.open_table(CANONICAL)?.remove(*height)?;
    }

    // 2. Apply new branch from LCA upward (oldest -> newest).
    to_apply.reverse();
    let mut applied_tx_ids = Vec::new();
    for hash in &to_apply {
        let block: Block = {
            let tbl = wtx.open_table(BLOCKS)?;
            let val = bincode::deserialize(
                tbl.get(hash.as_slice())?
                    .ok_or(StorageError::UnknownParent)?
                    .value(),
            )?;
            drop(tbl);
            val
        };
        let emitted_before: u64 = {
            let meta_tbl = wtx.open_table(BLOCK_META)?;
            let parent_meta: BlockMeta = bincode::deserialize(
                meta_tbl
                    .get(block.header.prev_hash.as_slice())?
                    .ok_or(StorageError::UnknownParent)?
                    .value(),
            )?;
            drop(meta_tbl);
            parent_meta.emitted_supply
        };
        applied_tx_ids.extend(block.transactions.iter().map(Transaction::tx_id));
        apply_canonical_block(wtx, &block, emitted_before)?;
    }

    Ok((
        to_revert.len(),
        to_apply.len(),
        reverted_txs,
        applied_tx_ids,
    ))
}

fn load_ancestor_headers<T: ReadableTable<&'static [u8], &'static [u8]>>(
    blocks_tbl: &T,
    mut cursor: Hash,
    limit: usize,
) -> Result<Vec<BlockHeader>, StorageError> {
    let mut headers = Vec::with_capacity(limit);
    while headers.len() < limit {
        let Some(raw) = blocks_tbl.get(cursor.as_slice())? else {
            break;
        };
        let blk: Block = bincode::deserialize(raw.value())?;
        let prev = blk.header.prev_hash;
        let height = blk.header.height;
        headers.push(blk.header);
        if height == 0 {
            break;
        }
        cursor = prev;
    }
    headers.reverse(); // oldest -> newest
    Ok(headers)
}

fn load_accounts_wtx(
    wtx: &WriteTransaction,
) -> Result<BTreeMap<Address, AccountState>, StorageError> {
    let tbl = wtx.open_table(ACCOUNTS)?;
    let mut map = BTreeMap::new();
    for item in tbl.iter()? {
        let (k, v) = item?;
        map.insert(to_hash(k.value()), bincode::deserialize(v.value())?);
    }
    Ok(map)
}

fn write_account_diff(
    wtx: &WriteTransaction,
    old: &BTreeMap<Address, AccountState>,
    new: &BTreeMap<Address, AccountState>,
) -> Result<(), StorageError> {
    let mut tbl = wtx.open_table(ACCOUNTS)?;
    for addr in old.keys() {
        if !new.contains_key(addr) {
            tbl.remove(addr.as_slice())?;
        }
    }
    for (addr, acct) in new {
        if old.get(addr) != Some(acct) {
            tbl.insert(addr.as_slice(), bincode::serialize(acct)?.as_slice())?;
        }
    }
    Ok(())
}

fn to_hash(slice: &[u8]) -> Hash {
    slice.try_into().expect("stored hash must be 32 bytes")
}
