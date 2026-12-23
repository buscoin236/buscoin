use buscoin_core::params::MAX_P2P_FRAME_BYTES;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct P2pConfig {
    pub max_outbound_peers: usize,
    pub max_inbound_peers: usize,
    pub max_inbound_per_subnet: usize,
    pub max_outbound_per_subnet: usize,
    pub enforce_subnet_limits: bool,
    pub enforce_subnet_limits_on_loopback: bool,
    pub handshake_timeout: Duration,
    pub inbound_rate_burst: u64,
    pub inbound_rate_per_sec: u64,
    pub peer_msg_rate_burst: u64,
    pub peer_msg_rate_per_sec: u64,
    pub peer_bytes_burst: u64,
    pub peer_bytes_per_sec: u64,
    pub ban_duration: Duration,
    pub max_bans: usize,
    pub max_peer_book: usize,
    pub peer_discovery_interval: Duration,
    pub dial_interval: Duration,
    pub reconnect_base_delay: Duration,
    pub reconnect_max_delay: Duration,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            max_outbound_peers: 8,
            max_inbound_peers: 32,
            max_inbound_per_subnet: 2,
            max_outbound_per_subnet: 1,
            enforce_subnet_limits: true,
            enforce_subnet_limits_on_loopback: false,
            handshake_timeout: Duration::from_secs(5),
            inbound_rate_burst: 10,
            inbound_rate_per_sec: 2,
            peer_msg_rate_burst: 200,
            peer_msg_rate_per_sec: 100,
            peer_bytes_burst: MAX_P2P_FRAME_BYTES as u64,
            peer_bytes_per_sec: 16 * 1024 * 1024,
            ban_duration: Duration::from_secs(15 * 60),
            max_bans: 4_096,
            max_peer_book: 1_024,
            peer_discovery_interval: Duration::from_secs(60),
            dial_interval: Duration::from_secs(1),
            reconnect_base_delay: Duration::from_secs(2),
            reconnect_max_delay: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubnetPrefix {
    V4([u8; 2]), // /16
    V6([u8; 4]), // /32
}

pub fn subnet_of(ip: IpAddr) -> SubnetPrefix {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            SubnetPrefix::V4([o[0], o[1]])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            SubnetPrefix::V6([o[0], o[1], o[2], o[3]])
        }
    }
}

pub fn should_enforce_subnet(ip: IpAddr, cfg: &P2pConfig) -> bool {
    if !cfg.enforce_subnet_limits {
        return false;
    }
    if ip.is_loopback() && !cfg.enforce_subnet_limits_on_loopback {
        return false;
    }
    true
}

/// Pure-integer token bucket rate limiter (zero floating-point math).
#[derive(Clone, Debug)]
pub struct TokenBucket {
    tokens: u64,
    capacity: u64,
    refill_per_sec: u64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u64, refill_per_sec: u64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: Instant::now(),
        }
    }

    pub fn try_consume(&mut self, cost: u64) -> bool {
        self.refill(Instant::now());
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let millis = elapsed.as_millis();
        if millis == 0 || self.refill_per_sec == 0 {
            return;
        }
        let added = (millis.saturating_mul(self.refill_per_sec as u128)) / 1_000;
        if added > 0 {
            let added_u64 = u64::try_from(added).unwrap_or(u64::MAX);
            self.tokens = self.tokens.saturating_add(added_u64).min(self.capacity);
            let consumed_millis = (added.saturating_mul(1_000)) / (self.refill_per_sec as u128);
            self.last_refill += Duration::from_millis(consumed_millis.max(1) as u64);
        }
    }
}

/// Bounded IP ban list with automatic expiry pruning.
pub struct BanList {
    entries: HashMap<IpAddr, Instant>,
    cap: usize,
    duration: Duration,
}

impl BanList {
    pub fn new(cap: usize, duration: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            cap,
            duration,
        }
    }

    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if let Some(&until) = self.entries.get(&ip) {
            if now < until {
                return true;
            }
            self.entries.remove(&ip);
        }
        false
    }

    pub fn ban(&mut self, ip: IpAddr) {
        if self.cap == 0 {
            return;
        }
        let now = Instant::now();
        self.entries.retain(|_, &mut until| now < until);
        if self.entries.len() >= self.cap && !self.entries.contains_key(&ip) {
            if let Some((&oldest_ip, _)) = self.entries.iter().min_by_key(|(_, &until)| until) {
                self.entries.remove(&oldest_ip);
            }
        }
        self.entries.insert(ip, now + self.duration);
    }
}
