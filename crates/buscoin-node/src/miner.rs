use buscoin_core::params::Network;
use buscoin_core::pow::meets_target_for_network;
use buscoin_core::types::BlockHeader;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

const CANCEL_CHECK_INTERVAL: u64 = 4_096;

#[derive(Clone, Debug)]
pub struct MineReport {
    pub header: BlockHeader,
    pub hashes_tried: u64,
    pub elapsed_ms: u128,
}

/// Multi-core cancellable PoW miner parameterized by `network`.
pub fn mine_parallel_for_network(
    template: BlockHeader,
    cancel: Arc<AtomicBool>,
    num_threads: usize,
    network: Network,
) -> Option<MineReport> {
    let threads = num_threads.max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .ok()?;

    let start = Instant::now();
    let total_hashes = AtomicU64::new(0);
    let target = template.target;
    let base_nonce = template.nonce;
    let step = threads as u64;

    let winning_nonce: Option<u64> = pool.install(|| {
        (0..threads).into_par_iter().find_map_any(|t| {
            let thread_prefix = template.prefix_hasher();
            let mut nonce = base_nonce.wrapping_add(t as u64);
            let mut local_hashes: u64 = 0;

            loop {
                if local_hashes & (CANCEL_CHECK_INTERVAL - 1) == 0 && cancel.load(Ordering::Relaxed)
                {
                    if local_hashes > 0 {
                        total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                    }
                    return None;
                }

                let mut h = thread_prefix.clone();
                h.update(&nonce.to_le_bytes());
                let digest = *h.finalize().as_bytes();
                local_hashes += 1;

                if meets_target_for_network(&digest, &target, network) {
                    total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                    cancel.store(true, Ordering::Relaxed);
                    return Some(nonce);
                }

                nonce = nonce.wrapping_add(step);
            }
        })
    });

    winning_nonce.map(|nonce| {
        let mut header = template;
        header.nonce = nonce;
        MineReport {
            header,
            hashes_tried: total_hashes.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis(),
        }
    })
}

/// Multi-core cancellable PoW miner sharing `BlockHeader::prefix_hasher()`.
/// Returns `None` if cancelled before a valid nonce is found.
pub fn mine_parallel(
    template: BlockHeader,
    cancel: Arc<AtomicBool>,
    num_threads: usize,
) -> Option<MineReport> {
    mine_parallel_for_network(template, cancel, num_threads, Network::Devnet)
}
