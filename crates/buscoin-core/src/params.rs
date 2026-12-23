use ruint::aliases::U256;

/// Prevents replay across mainnet / testnet / forks (Bus Coin v1.0).
pub const CHAIN_ID: u32 = 0x4255_5302; // "BUS\x02"
pub const PROTOCOL_VERSION: u32 = 1;

/// 1 BUS = 1_000_000 stops (pure-integer currency math, zero floats).
pub const STOPS_PER_BUS: u64 = 1_000_000;
pub const MAX_SUPPLY_BUS: u64 = 23_420_000;
pub const MAX_SUPPLY_STOPS: u64 = MAX_SUPPLY_BUS * STOPS_PER_BUS;
pub const U236_HALF_LIFE_BLOCKS: u64 = 2_360_000;
pub const U236_DECAY_DIVISOR: u64 = 3_404_760; // round(2_360_000 / ln(2))

/// Target timing, LWMA difficulty window, and block/tx limits.
pub const TARGET_BLOCK_TIME_SECS: u64 = 60;
pub const LWMA_WINDOW: usize = 60;
pub const MTP_WINDOW: usize = 11;
pub const MAX_FUTURE_DRIFT_SECS: u64 = 120;
pub const MAX_TXS_PER_BLOCK: usize = 2_000;
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_TX_BYTES: usize = 32 * 1024; // 32 KiB
pub const MIN_FEE_PER_BYTE: u64 = 1; // 1 stop/byte minimum fee rate

/// Mempool policy constants (non-consensus).
pub const MAX_MEMPOOL_TXS: usize = 5_000;
pub const MAX_MEMPOOL_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_PENDING_PER_SENDER: usize = 64;

/// Fixed genesis timestamp and miner so every node derives the exact same genesis hash.
pub const GENESIS_TIMESTAMP: u64 = 1_766_400_000;
pub const GENESIS_MINER: [u8; 32] = [0u8; 32];

/// Network & RPC framing limits.
pub const MAX_P2P_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
pub const MAX_RPC_BODY_BYTES: usize = 128 * 1024; // 128 KiB

/// Easiest allowed target (~16 leading zero bits = fast local devnet).
/// Tighten the leading bytes before mainnet launch.
pub const MAX_TARGET_BYTES: [u8; 32] = [
    0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

pub fn max_target() -> U256 {
    U256::from_be_bytes(MAX_TARGET_BYTES)
}

pub fn min_target() -> U256 {
    U256::from(1u64)
}

/// Pure-integer U-236 smooth radioactive decay block reward.
pub fn block_reward(emitted_before: u64) -> u64 {
    let remaining = MAX_SUPPLY_STOPS.saturating_sub(emitted_before);
    remaining / U236_DECAY_DIVISOR
}
