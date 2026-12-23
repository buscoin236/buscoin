use crate::params::{Network, STOPS_PER_BUS};
use crate::types::Address;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use thiserror::Error;

pub const ADDRESS_HRP: &str = "bus";
pub const TESTNET_ADDRESS_HRP: &str = "tbus";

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

/// Encodes a 32-byte hash-committed address as Bech32m using `network.params().hrp`.
pub fn encode_address_for_network(addr: &Address, network: Network) -> String {
    let hrp_str = network.params().hrp;
    let hrp = Hrp::parse_unchecked(hrp_str);
    bech32::encode::<Bech32m>(hrp, addr).expect("valid static HRP and 32-byte payload")
}

/// Encodes a 32-byte address with the default `bus` HRP (Mainnet / Devnet).
pub fn encode_address(addr: &Address) -> String {
    encode_address_for_network(addr, Network::Devnet)
}

/// Decodes and validates a Bech32m address against `network.params().hrp`.
pub fn decode_address_for_network(s: &str, network: Network) -> Result<Address, AddressError> {
    let expected_str = network.params().hrp;
    let trimmed = s.trim();
    let checked = CheckedHrpstring::new::<Bech32m>(trimmed)
        .map_err(|e| AddressError::InvalidBech32m(e.to_string()))?;

    let expected_hrp = Hrp::parse_unchecked(expected_str);
    if checked.hrp() != expected_hrp {
        return Err(AddressError::BadHrp {
            expected: expected_str.to_string(),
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

    if !encode_address_for_network(&addr, network).eq_ignore_ascii_case(trimmed) {
        return Err(AddressError::NonCanonical);
    }
    Ok(addr)
}

/// Decodes a Bech32m address allowing either `bus` (Mainnet/Devnet) or `tbus` (Testnet),
/// returning the detected `Network` alongside the decoded 32-byte `Address`.
pub fn decode_address_any_network(s: &str) -> Result<(Network, Address), AddressError> {
    if let Ok(addr) = decode_address_for_network(s, Network::Devnet) {
        return Ok((Network::Devnet, addr));
    }
    match decode_address_for_network(s, Network::Testnet) {
        Ok(addr) => Ok((Network::Testnet, addr)),
        Err(err) => Err(err),
    }
}

/// Decodes and strictly validates a Bech32m `bus1...` address (checksum, HRP, 32-byte length).
pub fn decode_address(s: &str) -> Result<Address, AddressError> {
    decode_address_for_network(s, Network::Devnet)
}

/// Accepts either a network-matching Bech32m address or a 64-character hex address.
pub fn parse_address_flexible_for_network(
    s: &str,
    network: Network,
) -> Result<Address, AddressError> {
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
    decode_address_for_network(trimmed, network)
}

/// Accepts either a Bech32m `bus1...` address or a 64-character hex address.
pub fn parse_address_flexible(s: &str) -> Result<Address, AddressError> {
    parse_address_flexible_for_network(s, Network::Devnet)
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
