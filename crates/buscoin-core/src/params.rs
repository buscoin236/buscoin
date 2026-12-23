use ruint::aliases::U256;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Prevents replay across mainnet / testnet / forks (Bus Coin v1.0).
pub const DEVNET_CHAIN_ID: u32 = 0x4255_5302; // "BUS\x02"
pub const CHAIN_ID: u32 = DEVNET_CHAIN_ID;
pub const TESTNET_CHAIN_ID: u32 = 0x4255_5354; // "BUST"
pub const MAINNET_CHAIN_ID: u32 = 0x4255_534D; // "BUSM"
pub const PROTOCOL_VERSION: u32 = 1;

/// Pre-launch safety lock preventing accidental mainnet startup before official launch.
pub const MAINNET_LAUNCHED: bool = false;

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

/// Fixed genesis timestamps and miner so every node derives the exact same genesis hash.
pub const GENESIS_TIMESTAMP: u64 = 1_766_400_000;
pub const TESTNET_GENESIS_TIMESTAMP: u64 = 1_766_450_000;
pub const MAINNET_GENESIS_TIMESTAMP: u64 = 1_766_500_000;
pub const GENESIS_MINER: [u8; 32] = [0u8; 32];

/// Pre-mined deterministic genesis nonces (set to exact mined values for instant startup).
pub const TESTNET_GENESIS_NONCE: u64 = 1_745_714;
pub const MAINNET_GENESIS_NONCE: u64 = 54_787;

/// Network & RPC framing limits.
pub const MAX_P2P_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
pub const MAX_RPC_BODY_BYTES: usize = 128 * 1024; // 128 KiB

/// Easiest allowed target (~16 leading zero bits = fast local devnet).
pub const MAX_TARGET_BYTES: [u8; 32] = [
    0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Testnet initial / ceiling target (~22 leading zero bits: CPU-friendly ~5-20s genesis blocks).
pub const TESTNET_INITIAL_TARGET_BYTES: [u8; 32] = [
    0x00, 0x00, 0x03, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Mainnet initial / ceiling target (~24 leading zero bits).
pub const MAINNET_INITIAL_TARGET_BYTES: [u8; 32] = [
    0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

pub const TESTNET_DEFAULT_SEEDS: &[&str] = &["seed1.testnet.buscoin.invalid:19001"];

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    #[default]
    Devnet,
    Testnet,
    Mainnet,
}

impl Network {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Testnet => "testnet",
            Self::Mainnet => "mainnet",
        }
    }

    pub const fn params(self) -> NetworkParams {
        match self {
            Self::Devnet => NetworkParams {
                network: Self::Devnet,
                name: "devnet",
                chain_id: DEVNET_CHAIN_ID,
                hrp: "bus",
                initial_target_bytes: MAX_TARGET_BYTES,
                genesis_timestamp: GENESIS_TIMESTAMP,
                genesis_miner: GENESIS_MINER,
                genesis_nonce: None,
                default_p2p_port: 9001,
                default_rpc_port: 8545,
                default_seeds: &[],
            },
            Self::Testnet => NetworkParams {
                network: Self::Testnet,
                name: "testnet",
                chain_id: TESTNET_CHAIN_ID,
                hrp: "tbus",
                initial_target_bytes: TESTNET_INITIAL_TARGET_BYTES,
                genesis_timestamp: TESTNET_GENESIS_TIMESTAMP,
                genesis_miner: GENESIS_MINER,
                genesis_nonce: Some(TESTNET_GENESIS_NONCE),
                default_p2p_port: 19001,
                default_rpc_port: 18545,
                default_seeds: TESTNET_DEFAULT_SEEDS,
            },
            Self::Mainnet => NetworkParams {
                network: Self::Mainnet,
                name: "mainnet",
                chain_id: MAINNET_CHAIN_ID,
                hrp: "bus",
                initial_target_bytes: MAINNET_INITIAL_TARGET_BYTES,
                genesis_timestamp: MAINNET_GENESIS_TIMESTAMP,
                genesis_miner: GENESIS_MINER,
                genesis_nonce: Some(MAINNET_GENESIS_NONCE),
                default_p2p_port: 9333,
                default_rpc_port: 8332,
                default_seeds: &[],
            },
        }
    }

    pub fn max_target(self) -> U256 {
        U256::from_be_bytes(self.params().initial_target_bytes)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "devnet" => Ok(Self::Devnet),
            "testnet" => Ok(Self::Testnet),
            "mainnet" => Ok(Self::Mainnet),
            other => Err(format!(
                "unknown network '{other}' (expected devnet, testnet, or mainnet)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: Network,
    pub name: &'static str,
    pub chain_id: u32,
    pub hrp: &'static str,
    pub initial_target_bytes: [u8; 32],
    pub genesis_timestamp: u64,
    pub genesis_miner: [u8; 32],
    pub genesis_nonce: Option<u64>,
    pub default_p2p_port: u16,
    pub default_rpc_port: u16,
    pub default_seeds: &'static [&'static str],
}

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
