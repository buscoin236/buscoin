use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerBookEntry {
    pub addr: SocketAddr,
    pub last_seen: u64,
    pub last_attempt: u64,
    pub failures: u32,
}

struct RuntimeEntry {
    persisted: PeerBookEntry,
    next_attempt_at: Instant,
}

/// Bounded peer discovery and reconnect tracker with atomic disk persistence.
pub struct PeerBook {
    entries: HashMap<SocketAddr, RuntimeEntry>,
    seeds: HashSet<SocketAddr>,
    cap: usize,
    path: Option<PathBuf>,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl PeerBook {
    pub fn load_or_new(
        path: Option<PathBuf>,
        cap: usize,
        base_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        let mut book = Self {
            entries: HashMap::new(),
            seeds: HashSet::new(),
            cap,
            path,
            base_backoff,
            max_backoff,
        };
        if let Some(ref p) = book.path {
            if p.exists() {
                if let Ok(raw) = std::fs::read_to_string(p) {
                    if let Ok(list) = serde_json::from_str::<Vec<PeerBookEntry>>(&raw) {
                        let now = Instant::now();
                        for item in list.into_iter().take(cap) {
                            book.entries.insert(
                                item.addr,
                                RuntimeEntry {
                                    persisted: item,
                                    next_attempt_at: now,
                                },
                            );
                        }
                    }
                }
            }
        }
        book
    }

    pub fn add_seed(&mut self, addr: SocketAddr) {
        self.seeds.insert(addr);
        self.insert_or_touch(addr);
    }

    pub fn insert_or_touch(&mut self, addr: SocketAddr) {
        let now_unix = unix_now();
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.persisted.last_seen = now_unix;
            return;
        }
        if self.cap == 0 {
            return;
        }
        while self.entries.len() >= self.cap {
            // Evict a non-seed entry with the most failures / oldest last_seen.
            let victim = self
                .entries
                .iter()
                .filter(|(a, _)| !self.seeds.contains(a))
                .min_by_key(|(_, e)| {
                    (
                        std::cmp::Reverse(e.persisted.failures),
                        e.persisted.last_seen,
                    )
                })
                .map(|(&a, _)| a);
            match victim {
                Some(v) => {
                    self.entries.remove(&v);
                }
                None => break,
            }
        }
        self.entries.insert(
            addr,
            RuntimeEntry {
                persisted: PeerBookEntry {
                    addr,
                    last_seen: now_unix,
                    last_attempt: 0,
                    failures: 0,
                },
                next_attempt_at: Instant::now(),
            },
        );
    }

    pub fn mark_connected(&mut self, addr: SocketAddr) {
        let now_unix = unix_now();
        self.insert_or_touch(addr);
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.persisted.last_seen = now_unix;
            entry.persisted.last_attempt = now_unix;
            entry.persisted.failures = 0;
            entry.next_attempt_at = Instant::now();
        }
    }

    pub fn mark_attempt_failed(&mut self, addr: SocketAddr) {
        let now_unix = unix_now();
        let Some(entry) = self.entries.get_mut(&addr) else {
            return;
        };
        entry.persisted.last_attempt = now_unix;
        entry.persisted.failures = entry.persisted.failures.saturating_add(1);
        let shift = entry.persisted.failures.saturating_sub(1).min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let delay = self.base_backoff.saturating_mul(mult).min(self.max_backoff);
        entry.next_attempt_at = Instant::now() + delay;
    }

    pub fn remove_addr(&mut self, addr: SocketAddr) {
        self.seeds.remove(&addr);
        self.entries.remove(&addr);
    }

    pub fn contains(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(addr)
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn dial_candidates(&self, connected_addrs: &HashSet<SocketAddr>) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut candidates: Vec<(bool, u32, SocketAddr)> = self
            .entries
            .values()
            .filter(|e| !connected_addrs.contains(&e.persisted.addr) && now >= e.next_attempt_at)
            .map(|e| {
                (
                    !self.seeds.contains(&e.persisted.addr), // seeds first (false < true)
                    e.persisted.failures,
                    e.persisted.addr,
                )
            })
            .collect();
        candidates.sort();
        candidates.into_iter().map(|(_, _, a)| a).collect()
    }

    pub fn gossip_addrs(&self, limit: usize) -> Vec<SocketAddr> {
        let mut items: Vec<(u64, SocketAddr)> = self
            .entries
            .values()
            .map(|e| (e.persisted.last_seen, e.persisted.addr))
            .collect();
        items.sort_by(|a, b| b.cmp(a));
        items.into_iter().take(limit).map(|(_, a)| a).collect()
    }

    pub fn save_atomic(&self) {
        let Some(ref target) = self.path else {
            return;
        };
        let list: Vec<&PeerBookEntry> = self.entries.values().map(|e| &e.persisted).collect();
        let Ok(json) = serde_json::to_vec_pretty(&list) else {
            return;
        };
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut suffix = [0u8; 8];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = std::io::Read::read_exact(&mut f, &mut suffix);
        }
        let tmp_name = format!(
            ".{}.tmp.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("peers"),
            hex::encode(suffix)
        );
        let tmp_path = parent.join(tmp_name);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            let _ = f.write_all(&json);
            let _ = f.sync_all();
            drop(f);
            let _ = std::fs::rename(&tmp_path, target);
        }
    }
}

/// Validates peer addresses, rejecting port 0 and bogon/unroutable IP ranges
/// (allowing loopback only when the node itself is bound to loopback).
pub fn is_valid_peer_addr(addr: SocketAddr, allow_loopback: bool) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return allow_loopback;
            }
            if v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_documentation()
            {
                return false;
            }
            if v4.is_private() && !allow_loopback {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return allow_loopback;
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Reject link-local (fe80::/10), unique-local (fc00::/7), and documentation (2001:db8::/32).
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_unique_local = (seg[0] & 0xfe00) == 0xfc00;
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            !(is_link_local || is_doc || (is_unique_local && !allow_loopback))
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
