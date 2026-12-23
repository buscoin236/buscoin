use buscoin_core::consensus::{
    execute_block_txs_for_network, genesis_block_with_miner_for_network,
    validate_block_structure_for_network, AccountLookup, ConsensusError, UndoLog,
};
use buscoin_core::params::{block_reward, Network, LWMA_WINDOW, MAX_FUTURE_DRIFT_SECS, MTP_WINDOW};
use buscoin_core::pow::{block_work, lwma_next_target_for_network, median_time_past};
use buscoin_core::smt::{
    compute_smt_root, OverlaySmtStore, SmtError, SmtNode, SmtNodeKey, SmtProof, SmtReadStore,
    SparseMerkleTree,
};
use buscoin_core::types::{
    compute_tx_root, AccountState, Address, Block, BlockHeader, Hash, Transaction,
};
use redb::{Database, ReadableTable, Table, TableDefinition, WriteTransaction};
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use thiserror::Error;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const BLOCK_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_meta");
const CANONICAL: TableDefinition<u64, &[u8]> = TableDefinition::new("canonical");
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
const SMT_NODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("smt_nodes");
const UNDO_LOGS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo_logs");
const TX_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_index");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const KEY_CHAIN_TIP: &str = "chain_tip";
const KEY_NETWORK: &str = "network";

pub const MAX_RECENT_BLOCKS_LIMIT: usize = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockMeta {
    pub height: u64,
    pub prev_hash: Hash,
    pub cumulative_work: [u8; 32], // Big-endian U256
    pub emitted_supply: u64,       // Total minted stops up to and including this block
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TxLocation {
    block_hash: Hash,
    height: u64,
    tx_index: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum BlockId {
    Height(u64),
    Hash(Hash),
}

#[derive(Clone, Debug)]
pub struct BlockSummary {
    pub height: u64,
    pub hash: Hash,
    pub header: BlockHeader,
    pub tx_count: usize,
    pub reward: u64,
    pub cumulative_work: [u8; 32],
    pub emitted_supply: u64,
}

#[derive(Clone, Debug)]
pub struct BlockDetails {
    pub hash: Hash,
    pub header: BlockHeader,
    pub tx_count: usize,
    pub reward: u64,
    pub cumulative_work: [u8; 32],
    pub emitted_supply: u64,
    pub transactions: Vec<Transaction>,
}

#[derive(Clone, Debug)]
pub struct AccountProofBundle {
    pub height: u64,
    pub block_hash: Hash,
    pub header: BlockHeader,
    pub account: Option<AccountState>,
    pub proof: SmtProof,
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
    #[error("SMT error: {0}")]
    Smt(#[from] SmtError),
    #[error("unknown parent block")]
    UnknownParent,
    #[error("chain is not initialized with genesis")]
    NotInitialized,
    #[error("network mismatch: database is '{expected}', opened as '{got}'")]
    NetworkMismatch { expected: String, got: String },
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

struct TableAccountLookup<'a, T>(&'a T);

impl<T: ReadableTable<&'static [u8], &'static [u8]>> AccountLookup for TableAccountLookup<'_, T> {
    fn get_account(&self, addr: &Address) -> Result<Option<AccountState>, ConsensusError> {
        let raw = self
            .0
            .get(addr.as_slice())
            .map_err(|e| ConsensusError::AccountLookup(e.to_string()))?;
        match raw {
            Some(v) => {
                let acct: AccountState = bincode::deserialize(v.value())
                    .map_err(|e| ConsensusError::AccountLookup(e.to_string()))?;
                Ok(Some(acct))
            }
            None => Ok(None),
        }
    }
}

struct OverlayAccountLookup<'a, A: AccountLookup> {
    backing: &'a A,
    overlay: HashMap<Address, Option<AccountState>>,
}

impl<'a, A: AccountLookup> OverlayAccountLookup<'a, A> {
    fn new(backing: &'a A) -> Self {
        Self {
            backing,
            overlay: HashMap::new(),
        }
    }

    fn set(&mut self, addr: Address, state: Option<AccountState>) {
        self.overlay.insert(addr, state.filter(|s| !s.is_empty()));
    }
}

impl<A: AccountLookup> AccountLookup for OverlayAccountLookup<'_, A> {
    fn get_account(&self, addr: &Address) -> Result<Option<AccountState>, ConsensusError> {
        if let Some(entry) = self.overlay.get(addr) {
            return Ok(entry.clone());
        }
        self.backing.get_account(addr)
    }
}

struct TableSmtRead<'a, T>(&'a T);

impl<T: ReadableTable<&'static [u8], &'static [u8]>> SmtReadStore for TableSmtRead<'_, T> {
    fn get_node(&self, key: &SmtNodeKey) -> Result<Option<SmtNode>, SmtError> {
        let raw_key = key.to_bytes();
        let raw = self
            .0
            .get(raw_key.as_slice())
            .map_err(|e| SmtError::Store(e.to_string()))?;
        match raw {
            Some(v) => {
                let node: SmtNode =
                    bincode::deserialize(v.value()).map_err(|e| SmtError::Store(e.to_string()))?;
                Ok(Some(node))
            }
            None => Ok(None),
        }
    }
}

pub struct ChainStore {
    db: Database,
    network: Network,
}

impl ChainStore {
    /// Opens (or creates) a `ChainStore` bound to `network`.
    pub fn open_for_network<P: AsRef<Path>>(
        path: P,
        network: Network,
    ) -> Result<Self, StorageError> {
        let db = Database::create(path)?;
        let wtx = db.begin_write()?;
        {
            let _ = wtx.open_table(BLOCKS)?;
            let _ = wtx.open_table(BLOCK_META)?;
            let _ = wtx.open_table(CANONICAL)?;
            let _ = wtx.open_table(ACCOUNTS)?;
            let _ = wtx.open_table(SMT_NODES)?;
            let _ = wtx.open_table(UNDO_LOGS)?;
            let _ = wtx.open_table(TX_INDEX)?;
            let existing_net = {
                let meta_kv = wtx.open_table(META)?;
                let val = meta_kv
                    .get(KEY_NETWORK)?
                    .map(|v| String::from_utf8_lossy(v.value()).to_string());
                drop(meta_kv);
                val
            };
            if let Some(expected) = existing_net {
                if expected != network.as_str() {
                    return Err(StorageError::NetworkMismatch {
                        expected,
                        got: network.as_str().to_string(),
                    });
                }
            }
        }
        wtx.commit()?;
        Ok(Self { db, network })
    }

    /// Opens (or creates) a Devnet `ChainStore`.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        Self::open_for_network(path, Network::Devnet)
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// Initializes deterministic Genesis with `self.network.params().genesis_miner` if empty.
    pub fn ensure_default_genesis(&self) -> Result<Hash, StorageError> {
        self.ensure_genesis(self.network.params().genesis_miner)
    }

    /// Initializes deterministic Genesis if the database is empty.
    pub fn ensure_genesis(&self, genesis_miner: Address) -> Result<Hash, StorageError> {
        if let Some(tip) = self.chain_tip()? {
            return Ok(tip);
        }

        let (genesis, _) = genesis_block_with_miner_for_network(self.network, genesis_miner);
        let hash = genesis.hash();
        let work = block_work(&genesis.header.target).to_be_bytes::<32>();

        let wtx = self.db.begin_write()?;
        {
            let empty_accts: BTreeMap<Address, AccountState> = BTreeMap::new();
            let mut smt_tbl = wtx.open_table(SMT_NODES)?;
            let smt_changes = {
                let smt_reader = TableSmtRead(&smt_tbl);
                let mut overlay = OverlaySmtStore::new(&smt_reader);
                let transition = execute_block_txs_for_network(
                    &empty_accts,
                    &mut overlay,
                    0,
                    genesis_miner,
                    &[],
                    self.network,
                )?;
                if transition.state_root != genesis.header.state_root {
                    return Err(ConsensusError::BadStateRoot.into());
                }

                let mut accts = wtx.open_table(ACCOUNTS)?;
                write_account_updates(&mut accts, &transition.modified_accounts)?;
                wtx.open_table(UNDO_LOGS)?.insert(
                    hash.as_slice(),
                    bincode::serialize(&transition.undo_log)?.as_slice(),
                )?;

                let meta = BlockMeta {
                    height: 0,
                    prev_hash: [0u8; 32],
                    cumulative_work: work,
                    emitted_supply: transition.reward,
                };
                wtx.open_table(BLOCKS)?
                    .insert(hash.as_slice(), bincode::serialize(&genesis)?.as_slice())?;
                wtx.open_table(BLOCK_META)?
                    .insert(hash.as_slice(), bincode::serialize(&meta)?.as_slice())?;
                wtx.open_table(CANONICAL)?.insert(0u64, hash.as_slice())?;
                let mut meta_kv = wtx.open_table(META)?;
                meta_kv.insert(KEY_CHAIN_TIP, hash.as_slice())?;
                meta_kv.insert(KEY_NETWORK, self.network.as_str().as_bytes())?;

                overlay.into_changes()
            };
            flush_smt_changes(&mut smt_tbl, smt_changes)?;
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

    pub fn get_block_meta(&self, hash: &Hash) -> Result<Option<BlockMeta>, StorageError> {
        let rtx = self.db.begin_read()?;
        let table = rtx.open_table(BLOCK_META)?;
        match table.get(hash.as_slice())? {
            Some(v) => Ok(Some(bincode::deserialize(v.value())?)),
            None => Ok(None),
        }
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

    /// Returns up to `limit` (capped at 100) recent canonical block summaries, ordered newest -> oldest.
    pub fn get_recent_headers(
        &self,
        limit: usize,
        before_height: Option<u64>,
    ) -> Result<Vec<BlockSummary>, StorageError> {
        let capped = limit.min(MAX_RECENT_BLOCKS_LIMIT);
        if capped == 0 {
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
        let meta_tbl = rtx.open_table(BLOCK_META)?;
        let tip_meta: BlockMeta = bincode::deserialize(
            meta_tbl
                .get(tip.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?;

        let mut height = match before_height {
            Some(0) => return Ok(Vec::new()),
            Some(h) => (h - 1).min(tip_meta.height),
            None => tip_meta.height,
        };

        let canonical = rtx.open_table(CANONICAL)?;
        let blocks = rtx.open_table(BLOCKS)?;
        let mut out = Vec::with_capacity(capped);

        while out.len() < capped {
            let Some(raw_hash) = canonical.get(height)? else {
                break;
            };
            let hash = to_hash(raw_hash.value());
            let Some(raw_blk) = blocks.get(hash.as_slice())? else {
                break;
            };
            let Some(raw_meta) = meta_tbl.get(hash.as_slice())? else {
                break;
            };
            let blk: Block = bincode::deserialize(raw_blk.value())?;
            let meta: BlockMeta = bincode::deserialize(raw_meta.value())?;
            let emitted_before = if meta.height == 0 {
                0
            } else {
                meta_tbl
                    .get(meta.prev_hash.as_slice())?
                    .map(|raw| {
                        bincode::deserialize::<BlockMeta>(raw.value()).map(|m| m.emitted_supply)
                    })
                    .transpose()?
                    .unwrap_or(0)
            };

            out.push(BlockSummary {
                height: meta.height,
                hash,
                header: blk.header,
                tx_count: blk.transactions.len(),
                reward: block_reward(emitted_before),
                cumulative_work: meta.cumulative_work,
                emitted_supply: meta.emitted_supply,
            });

            if height == 0 {
                break;
            }
            height -= 1;
        }

        Ok(out)
    }

    /// Looks up a block and its metadata by canonical height or block hash.
    pub fn get_block_by_hash_or_height(
        &self,
        id: BlockId,
    ) -> Result<Option<BlockDetails>, StorageError> {
        let rtx = self.db.begin_read()?;
        let canonical = rtx.open_table(CANONICAL)?;
        let hash = match id {
            BlockId::Height(h) => match canonical.get(h)? {
                Some(raw) => to_hash(raw.value()),
                None => return Ok(None),
            },
            BlockId::Hash(h) => h,
        };

        let blocks = rtx.open_table(BLOCKS)?;
        let Some(raw_blk) = blocks.get(hash.as_slice())? else {
            return Ok(None);
        };
        let meta_tbl = rtx.open_table(BLOCK_META)?;
        let Some(raw_meta) = meta_tbl.get(hash.as_slice())? else {
            return Ok(None);
        };

        let blk: Block = bincode::deserialize(raw_blk.value())?;
        let meta: BlockMeta = bincode::deserialize(raw_meta.value())?;
        let emitted_before = if meta.height == 0 {
            0
        } else {
            meta_tbl
                .get(meta.prev_hash.as_slice())?
                .map(|raw| bincode::deserialize::<BlockMeta>(raw.value()).map(|m| m.emitted_supply))
                .transpose()?
                .unwrap_or(0)
        };

        Ok(Some(BlockDetails {
            hash,
            header: blk.header,
            tx_count: blk.transactions.len(),
            reward: block_reward(emitted_before),
            cumulative_work: meta.cumulative_work,
            emitted_supply: meta.emitted_supply,
            transactions: blk.transactions,
        }))
    }

    /// Looks up a confirmed transaction in the canonical chain via `TX_INDEX`.
    pub fn get_tx_location(
        &self,
        txid: &[u8; 32],
    ) -> Result<Option<(Hash, u64, u32, Transaction)>, StorageError> {
        let rtx = self.db.begin_read()?;
        let tx_idx = rtx.open_table(TX_INDEX)?;
        let Some(raw_loc) = tx_idx.get(txid.as_slice())? else {
            return Ok(None);
        };
        let loc: TxLocation = bincode::deserialize(raw_loc.value())?;
        let blocks = rtx.open_table(BLOCKS)?;
        let Some(raw_blk) = blocks.get(loc.block_hash.as_slice())? else {
            return Ok(None);
        };
        let blk: Block = bincode::deserialize(raw_blk.value())?;
        let Some(tx) = blk.transactions.get(loc.tx_index as usize).cloned() else {
            return Ok(None);
        };
        Ok(Some((loc.block_hash, loc.height, loc.tx_index, tx)))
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

    /// Reads `(tip_height, tip_hash, tip_header, account_state, smt_proof)` atomically
    /// inside a single `redb` read transaction so the proof matches `header.state_root`.
    pub fn get_account_proof(&self, addr: &Address) -> Result<AccountProofBundle, StorageError> {
        let rtx = self.db.begin_read()?;
        let meta_kv = rtx.open_table(META)?;
        let tip_hash = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );
        let blocks_tbl = rtx.open_table(BLOCKS)?;
        let tip_block: Block = bincode::deserialize(
            blocks_tbl
                .get(tip_hash.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?;
        let accts_tbl = rtx.open_table(ACCOUNTS)?;
        let account = match accts_tbl.get(addr.as_slice())? {
            Some(v) => {
                let a: AccountState = bincode::deserialize(v.value())?;
                if a.is_empty() {
                    None
                } else {
                    Some(a)
                }
            }
            None => None,
        };
        let smt_tbl = rtx.open_table(SMT_NODES)?;
        let mut smt_reader = TableSmtRead(&smt_tbl);
        let smt = SparseMerkleTree::from_reader(&mut smt_reader);
        let proof = smt.prove(addr)?;

        Ok(AccountProofBundle {
            height: tip_block.header.height,
            block_hash: tip_hash,
            header: tip_block.header,
            account,
            proof,
        })
    }

    /// Rebuilds an in-memory SMT from `ACCOUNTS` and asserts it matches `SMT_NODES` and tip `state_root`.
    pub fn verify_smt_integrity(&self) -> Result<(), StorageError> {
        let rtx = self.db.begin_read()?;
        let meta_kv = rtx.open_table(META)?;
        let tip_hash = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );
        let blocks_tbl = rtx.open_table(BLOCKS)?;
        let tip_block: Block = bincode::deserialize(
            blocks_tbl
                .get(tip_hash.as_slice())?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        )?;

        let accts_tbl = rtx.open_table(ACCOUNTS)?;
        let mut accounts = BTreeMap::new();
        for item in accts_tbl.iter()? {
            let (k, v) = item?;
            accounts.insert(to_hash(k.value()), bincode::deserialize(v.value())?);
        }
        let rebuilt_root = compute_smt_root(&accounts)?;

        let smt_tbl = rtx.open_table(SMT_NODES)?;
        let mut smt_reader = TableSmtRead(&smt_tbl);
        let persisted_root = SparseMerkleTree::from_reader(&mut smt_reader).root()?;

        if rebuilt_root != persisted_root || persisted_root != tip_block.header.state_root {
            return Err(ConsensusError::BadStateRoot.into());
        }
        Ok(())
    }

    /// Builds a valid block template in $O(k \log N)$ on the canonical tip (using `OverlaySmtStore`)
    /// or on any side-chain `parent_hash` (by rewinding/replaying an in-memory overlay from LCA).
    pub fn build_block_template(
        &self,
        parent_hash: Hash,
        miner: Address,
        timestamp: u64,
        txs: Vec<Transaction>,
    ) -> Result<Block, StorageError> {
        let rtx = self.db.begin_read()?;
        let blocks_tbl = rtx.open_table(BLOCKS)?;
        let meta_tbl = rtx.open_table(BLOCK_META)?;
        let meta_kv = rtx.open_table(META)?;
        let current_tip = to_hash(
            meta_kv
                .get(KEY_CHAIN_TIP)?
                .ok_or(StorageError::NotInitialized)?
                .value(),
        );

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
        let target = lwma_next_target_for_network(&ancestors, self.network);
        let next_height = parent.header.height + 1;

        let accts_tbl = rtx.open_table(ACCOUNTS)?;
        let smt_tbl = rtx.open_table(SMT_NODES)?;
        let acct_backing = TableAccountLookup(&accts_tbl);
        let smt_backing = TableSmtRead(&smt_tbl);

        let mut acct_overlay = OverlayAccountLookup::new(&acct_backing);
        let mut smt_overlay = OverlaySmtStore::new(&smt_backing);

        if parent_hash != current_tip {
            // Rewind/replay overlay from canonical tip -> LCA -> parent_hash.
            let undo_tbl = rtx.open_table(UNDO_LOGS)?;
            let mut a = current_tip;
            let mut b = parent_hash;
            let mut ma: BlockMeta = bincode::deserialize(
                meta_tbl
                    .get(a.as_slice())?
                    .ok_or(StorageError::NotInitialized)?
                    .value(),
            )?;
            let mut mb = parent_meta.clone();

            let mut to_revert = Vec::new();
            let mut to_apply = Vec::new();

            while ma.height > mb.height {
                to_revert.push(a);
                a = ma.prev_hash;
                ma = bincode::deserialize(
                    meta_tbl
                        .get(a.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
            }
            while mb.height > ma.height {
                to_apply.push(b);
                b = mb.prev_hash;
                mb = bincode::deserialize(
                    meta_tbl
                        .get(b.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
            }
            while a != b {
                to_revert.push(a);
                to_apply.push(b);
                a = ma.prev_hash;
                b = mb.prev_hash;
                ma = bincode::deserialize(
                    meta_tbl
                        .get(a.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
                mb = bincode::deserialize(
                    meta_tbl
                        .get(b.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
            }

            for h in &to_revert {
                let undo: UndoLog = bincode::deserialize(
                    undo_tbl
                        .get(h.as_slice())?
                        .ok_or(StorageError::NotInitialized)?
                        .value(),
                )?;
                let mut smt = SparseMerkleTree::new(&mut smt_overlay);
                for (addr, prev_state) in undo.entries {
                    acct_overlay.set(addr, prev_state.clone());
                    smt.update(addr, prev_state)?;
                }
            }

            to_apply.reverse();
            for h in &to_apply {
                let blk: Block = bincode::deserialize(
                    blocks_tbl
                        .get(h.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
                let prev_m: BlockMeta = bincode::deserialize(
                    meta_tbl
                        .get(blk.header.prev_hash.as_slice())?
                        .ok_or(StorageError::UnknownParent)?
                        .value(),
                )?;
                let tr = execute_block_txs_for_network(
                    &acct_overlay,
                    &mut smt_overlay,
                    prev_m.emitted_supply,
                    blk.header.miner,
                    &blk.transactions,
                    self.network,
                )?;
                for (addr, st) in tr.modified_accounts {
                    acct_overlay.set(addr, Some(st));
                }
            }
        }

        let transition = execute_block_txs_for_network(
            &acct_overlay,
            &mut smt_overlay,
            parent_meta.emitted_supply,
            miner,
            &txs,
            self.network,
        )?;
        let tx_root = compute_tx_root(&txs);

        Ok(Block {
            header: BlockHeader::new_template(
                next_height,
                timestamp,
                parent_hash,
                tx_root,
                transition.state_root,
                miner,
                target,
            ),
            transactions: txs,
        })
    }

    /// Validates, persists, and automatically executes heaviest-chain reorgs atomically.
    pub fn submit_block(&self, block: Block, now_unix: u64) -> Result<SubmitOutcome, StorageError> {
        validate_block_structure_for_network(&block, self.network)?;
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

            let expected_target = lwma_next_target_for_network(&ancestors, self.network);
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
                apply_canonical_block(&wtx, &block, parent_meta.emitted_supply, self.network)?;
                SubmitOutcome::ExtendedCanonical {
                    height: block.header.height,
                    hash: block_hash,
                    applied_tx_ids,
                }
            } else if new_work > tip_work {
                let (reverted, applied, reverted_txs, applied_tx_ids) =
                    reorg_to(&wtx, current_tip, block_hash, self.network)?;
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
    network: Network,
) -> Result<(), StorageError> {
    let mut accts_tbl = wtx.open_table(ACCOUNTS)?;
    let mut smt_tbl = wtx.open_table(SMT_NODES)?;

    let (transition, smt_changes) = {
        let acct_lookup = TableAccountLookup(&accts_tbl);
        let smt_reader = TableSmtRead(&smt_tbl);
        let mut smt_overlay = OverlaySmtStore::new(&smt_reader);
        let tr = execute_block_txs_for_network(
            &acct_lookup,
            &mut smt_overlay,
            emitted_before,
            block.header.miner,
            &block.transactions,
            network,
        )?;
        if tr.state_root != block.header.state_root {
            return Err(ConsensusError::BadStateRoot.into());
        }
        (tr, smt_overlay.into_changes())
    };

    write_account_updates(&mut accts_tbl, &transition.modified_accounts)?;
    flush_smt_changes(&mut smt_tbl, smt_changes)?;
    drop(accts_tbl);
    drop(smt_tbl);

    let hash = block.hash();
    wtx.open_table(UNDO_LOGS)?.insert(
        hash.as_slice(),
        bincode::serialize(&transition.undo_log)?.as_slice(),
    )?;
    wtx.open_table(CANONICAL)?
        .insert(block.header.height, hash.as_slice())?;
    let mut tx_idx_tbl = wtx.open_table(TX_INDEX)?;
    for (idx, tx) in block.transactions.iter().enumerate() {
        let loc = TxLocation {
            block_hash: hash,
            height: block.header.height,
            tx_index: idx as u32,
        };
        tx_idx_tbl.insert(tx.tx_id().as_slice(), bincode::serialize(&loc)?.as_slice())?;
    }
    drop(tx_idx_tbl);
    wtx.open_table(META)?
        .insert(KEY_CHAIN_TIP, hash.as_slice())?;
    Ok(())
}

fn reorg_to(
    wtx: &WriteTransaction,
    old_tip: Hash,
    new_tip: Hash,
    network: Network,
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
        let mut tx_idx_tbl = wtx.open_table(TX_INDEX)?;
        for tx in &block.transactions {
            tx_idx_tbl.remove(tx.tx_id().as_slice())?;
        }
        drop(tx_idx_tbl);
        reverted_txs.extend(block.transactions);
    }

    // 1. Roll back old branch down to LCA using undo logs (updating ACCOUNTS and SMT_NODES).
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
        let mut smt_tbl = wtx.open_table(SMT_NODES)?;
        let smt_changes = {
            let smt_reader = TableSmtRead(&smt_tbl);
            let mut smt_overlay = OverlaySmtStore::new(&smt_reader);
            let mut smt = SparseMerkleTree::new(&mut smt_overlay);

            for (addr, prev_state) in undo.entries {
                match &prev_state {
                    Some(s) if !s.is_empty() => {
                        accts.insert(addr.as_slice(), bincode::serialize(s)?.as_slice())?;
                    }
                    _ => {
                        accts.remove(addr.as_slice())?;
                    }
                }
                smt.update(addr, prev_state)?;
            }
            smt_overlay.into_changes()
        };
        flush_smt_changes(&mut smt_tbl, smt_changes)?;
        drop(accts);
        drop(smt_tbl);
        wtx.open_table(CANONICAL)?.remove(*height)?;
    }

    // 2. Apply new branch from LCA upward (oldest -> newest), rebuilding TX_INDEX atomically.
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
        apply_canonical_block(wtx, &block, emitted_before, network)?;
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
    headers.reverse();
    Ok(headers)
}

fn write_account_updates(
    tbl: &mut Table<&'static [u8], &'static [u8]>,
    updates: &BTreeMap<Address, AccountState>,
) -> Result<(), StorageError> {
    for (addr, acct) in updates {
        if acct.is_empty() {
            tbl.remove(addr.as_slice())?;
        } else {
            tbl.insert(addr.as_slice(), bincode::serialize(acct)?.as_slice())?;
        }
    }
    Ok(())
}

fn flush_smt_changes(
    tbl: &mut Table<&'static [u8], &'static [u8]>,
    changes: HashMap<SmtNodeKey, Option<SmtNode>>,
) -> Result<(), StorageError> {
    for (key, opt_node) in changes {
        let raw_key = key.to_bytes();
        match opt_node {
            Some(node) => {
                tbl.insert(raw_key.as_slice(), bincode::serialize(&node)?.as_slice())?;
            }
            None => {
                tbl.remove(raw_key.as_slice())?;
            }
        }
    }
    Ok(())
}

fn to_hash(slice: &[u8]) -> Hash {
    slice.try_into().expect("stored hash must be 32 bytes")
}
