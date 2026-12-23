use crate::params::{max_target, min_target, LWMA_WINDOW, TARGET_BLOCK_TIME_SECS};
use crate::types::{BlockHeader, Hash};
use ruint::aliases::{U256, U512};

pub fn meets_target(hash: &Hash, target_bytes: &[u8; 32]) -> bool {
    let target = U256::from_be_bytes(*target_bytes);
    if target < min_target() || target > max_target() {
        return false;
    }
    U256::from_be_bytes(*hash) <= target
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

/// Pure-integer LWMA per-block difficulty retargeting.
/// `recent_headers` must be ordered oldest -> newest ending at the parent block.
pub fn lwma_next_target(recent_headers: &[BlockHeader]) -> [u8; 32] {
    if recent_headers.len() < 2 {
        return max_target().to_be_bytes::<32>();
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
    let max_u512 = U512::from_be_slice(&max_target().to_be_bytes::<32>());

    let clamped = if next_u512 >= max_u512 {
        max_target()
    } else {
        let be64 = next_u512.to_be_bytes::<64>();
        let mut be32 = [0u8; 32];
        be32.copy_from_slice(&be64[32..64]);
        U256::from_be_bytes(be32).max(min_target())
    };

    clamped.to_be_bytes::<32>()
}

/// Simple single-threaded mine helper (replaced by cancellable rayon miner in Milestone 2).
pub fn mine_header(mut header: BlockHeader) -> BlockHeader {
    loop {
        let h = header.hash();
        if meets_target(&h, &header.target) {
            return header;
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
}
