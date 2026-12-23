use crate::params::{min_target, Network, LWMA_WINDOW, TARGET_BLOCK_TIME_SECS};
use crate::types::{BlockHeader, Hash};
use ruint::aliases::{U256, U512};

pub fn meets_target_for_network(hash: &Hash, target_bytes: &[u8; 32], network: Network) -> bool {
    let target = U256::from_be_bytes(*target_bytes);
    if target < min_target() || target > network.max_target() {
        return false;
    }
    U256::from_be_bytes(*hash) <= target
}

pub fn meets_target(hash: &Hash, target_bytes: &[u8; 32]) -> bool {
    meets_target_for_network(hash, target_bytes, Network::Devnet)
}

/// Exact expected hashes for a target: floor(2^256 / (T + 1)) = (!T / (T + 1)) + 1.
pub fn block_work(target_bytes: &[u8; 32]) -> U256 {
    let t = U256::from_be_bytes(*target_bytes).max(min_target());
    if t == U256::MAX {
        return U256::from(1u64);
    }
    ((!t) / (t + U256::from(1u64))) + U256::from(1u64)
}

/// Median Time Past over the provided recent timestamps (oldest or newest order).
pub fn median_time_past(timestamps: &[u64]) -> u64 {
    if timestamps.is_empty() {
        return 0;
    }
    let mut sorted = timestamps.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Pure-integer LWMA per-block difficulty retargeting bounded by `network.max_target()`.
/// `recent_headers` must be ordered oldest -> newest ending at the parent block.
pub fn lwma_next_target_for_network(recent_headers: &[BlockHeader], network: Network) -> [u8; 32] {
    let net_max = network.max_target();
    if recent_headers.len() < 2 {
        return net_max.to_be_bytes::<32>();
    }

    let window = recent_headers.len().min(LWMA_WINDOW + 1);
    let slice = &recent_headers[recent_headers.len() - window..];
    let k = (slice.len() - 1) as u64;

    let mut weighted_solvetimes: u128 = 0;
    let mut sum_targets = U512::ZERO;
    let max_st = 6 * TARGET_BLOCK_TIME_SECS;

    for i in 1..slice.len() {
        let raw_st = slice[i].timestamp.saturating_sub(slice[i - 1].timestamp);
        let clamped_st = raw_st.clamp(1, max_st);
        weighted_solvetimes += (i as u128) * (clamped_st as u128);
        sum_targets += U512::from_be_slice(&slice[i].target);
    }

    let avg_target = sum_targets / U512::from(k);
    let weight_sum = (k as u128) * ((k + 1) as u128) / 2;
    let expected_weighted = weight_sum * (TARGET_BLOCK_TIME_SECS as u128);

    let next_u512 = (avg_target * U512::from(weighted_solvetimes)) / U512::from(expected_weighted);
    let max_u512 = U512::from_be_slice(&net_max.to_be_bytes::<32>());

    let clamped = if next_u512 >= max_u512 {
        net_max
    } else {
        let be64 = next_u512.to_be_bytes::<64>();
        let mut be32 = [0u8; 32];
        be32.copy_from_slice(&be64[32..64]);
        U256::from_be_bytes(be32).max(min_target())
    };

    clamped.to_be_bytes::<32>()
}

/// Pure-integer LWMA per-block difficulty retargeting (Devnet ceiling target).
pub fn lwma_next_target(recent_headers: &[BlockHeader]) -> [u8; 32] {
    lwma_next_target_for_network(recent_headers, Network::Devnet)
}

/// Single-threaded PoW helper parameterized by `network`.
pub fn mine_header_for_network(mut header: BlockHeader, network: Network) -> BlockHeader {
    loop {
        let h = header.hash();
        if meets_target_for_network(&h, &header.target, network) {
            return header;
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
}

/// Single-threaded PoW helper (Devnet).
pub fn mine_header(header: BlockHeader) -> BlockHeader {
    mine_header_for_network(header, Network::Devnet)
}
