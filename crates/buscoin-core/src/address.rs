use crate::params::STOPS_PER_BUS;
use crate::types::Address;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use thiserror::Error;

pub const ADDRESS_HRP: &str = "bus";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddressError {
    #[error("invalid bech32m encoding: {0}")]
    InvalidBech32m(String),
    #[error("invalid address HRP: expected '{expected}', got '{got}'")]
    BadHrp { expected: String, got: String },
    #[error("invalid address length: expected 32 bytes, got {0}")]
    BadLength(usize),
    #[error("non-canonical address encoding")]
    NonCanonical,
    #[error("invalid hex address")]
    InvalidHex,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AmountError {
    #[error("amount cannot be empty")]
    Empty,
    #[error("invalid amount format")]
    InvalidFormat,
    #[error("too many decimal places (max 6)")]
    TooManyDecimals,
    #[error("amount overflow")]
    Overflow,
}

/// Encodes a 32-byte Ed25519 public key as a Bech32m `bus1...` address.
pub fn encode_address(addr: &Address) -> String {
    let hrp = Hrp::parse_unchecked(ADDRESS_HRP);
    bech32::encode::<Bech32m>(hrp, addr).expect("valid static HRP and 32-byte payload")
}

/// Decodes and strictly validates a Bech32m `bus1...` address (checksum, HRP, 32-byte length).
pub fn decode_address(s: &str) -> Result<Address, AddressError> {
    let trimmed = s.trim();
    let checked = CheckedHrpstring::new::<Bech32m>(trimmed)
        .map_err(|e| AddressError::InvalidBech32m(e.to_string()))?;

    let expected_hrp = Hrp::parse_unchecked(ADDRESS_HRP);
    if checked.hrp() != expected_hrp {
        return Err(AddressError::BadHrp {
            expected: ADDRESS_HRP.to_string(),
            got: checked.hrp().to_string(),
        });
    }

    let bytes: Vec<u8> = checked.byte_iter().collect();
    if bytes.len() != 32 {
        return Err(AddressError::BadLength(bytes.len()));
    }

    let addr: Address = bytes
        .try_into()
        .map_err(|v: Vec<u8>| AddressError::BadLength(v.len()))?;

    // Reject non-zero trailing padding bits by requiring canonical round-trip equality.
    if !encode_address(&addr).eq_ignore_ascii_case(trimmed) {
        return Err(AddressError::NonCanonical);
    }
    Ok(addr)
}

/// Accepts either a Bech32m `bus1...` address or a 64-character hex public key.
pub fn parse_address_flexible(s: &str) -> Result<Address, AddressError> {
    let trimmed = s.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|_| AddressError::InvalidHex)?;
            *slot = byte;
        }
        return Ok(out);
    }
    decode_address(trimmed)
}

/// Pure-integer decimal BUS parser (zero floats, max 6 decimal places).
pub fn parse_bus_amount(s: &str) -> Result<u64, AmountError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(AmountError::Empty);
    }

    let mut parts = trimmed.split('.');
    let whole_str = parts.next().ok_or(AmountError::Empty)?;
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(AmountError::InvalidFormat);
    }

    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AmountError::InvalidFormat);
    }

    let whole: u64 = whole_str.parse().map_err(|_| AmountError::Overflow)?;
    let whole_stops = whole
        .checked_mul(STOPS_PER_BUS)
        .ok_or(AmountError::Overflow)?;

    let frac_stops: u64 = match frac_str {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AmountError::InvalidFormat);
            }
            if frac.len() > 6 {
                return Err(AmountError::TooManyDecimals);
            }
            let parsed: u64 = frac.parse().map_err(|_| AmountError::Overflow)?;
            let scale = 10u64.pow((6 - frac.len()) as u32);
            parsed.checked_mul(scale).ok_or(AmountError::Overflow)?
        }
    };

    whole_stops
        .checked_add(frac_stops)
        .ok_or(AmountError::Overflow)
}

/// Pure-integer formatter for BUS amounts (e.g. `12_500_000` -> `"12.500000 BUS"`).
pub fn format_bus_amount(stops: u64) -> String {
    let whole = stops / STOPS_PER_BUS;
    let frac = stops % STOPS_PER_BUS;
    format!("{whole}.{frac:06} BUS")
}
