use bech32::{Bech32, Bech32m, Hrp};
use buscoin_core::address::{
    decode_address, encode_address, format_bus_amount, parse_address_flexible, parse_bus_amount,
    AddressError, AmountError,
};

#[test]
fn bech32m_roundtrip_and_error_cases() {
    let raw = [0x5Au8; 32];
    let encoded = encode_address(&raw);
    assert!(encoded.starts_with("bus1"));
    assert_eq!(decode_address(&encoded).unwrap(), raw);

    // Flexible parser accepts both Bech32m and 64-char hex.
    assert_eq!(parse_address_flexible(&encoded).unwrap(), raw);
    let hex_str = "5a".repeat(32);
    assert_eq!(parse_address_flexible(&hex_str).unwrap(), raw);

    // Single-character typo rejected.
    let mut chars: Vec<char> = encoded.chars().collect();
    let last_idx = chars.len() - 1;
    chars[last_idx] = if chars[last_idx] == 'q' { 'p' } else { 'q' };
    let typo: String = chars.into_iter().collect();
    assert!(decode_address(&typo).is_err());

    // Wrong HRP rejected.
    let wrong_hrp = bech32::encode::<Bech32m>(Hrp::parse_unchecked("btc"), &raw).unwrap();
    assert!(matches!(
        decode_address(&wrong_hrp),
        Err(AddressError::BadHrp { .. })
    ));

    // Legacy Bech32 (non-Bech32m) checksum rejected.
    let legacy_bech32 = bech32::encode::<Bech32>(Hrp::parse_unchecked("bus"), &raw).unwrap();
    assert!(decode_address(&legacy_bech32).is_err());

    // Wrong payload length rejected.
    let short_payload = bech32::encode::<Bech32m>(Hrp::parse_unchecked("bus"), &[1u8; 20]).unwrap();
    assert!(matches!(
        decode_address(&short_payload),
        Err(AddressError::BadLength(20))
    ));
}

#[test]
fn amount_parse_and_format_edge_cases() {
    assert_eq!(parse_bus_amount("0").unwrap(), 0);
    assert_eq!(parse_bus_amount("0.000000").unwrap(), 0);
    assert_eq!(parse_bus_amount("0.000001").unwrap(), 1);
    assert_eq!(parse_bus_amount("12").unwrap(), 12_000_000);
    assert_eq!(parse_bus_amount("12.5").unwrap(), 12_500_000);
    assert_eq!(parse_bus_amount("12.500000").unwrap(), 12_500_000);
    assert_eq!(parse_bus_amount("0.123456").unwrap(), 123_456);

    assert_eq!(format_bus_amount(0), "0.000000 BUS");
    assert_eq!(format_bus_amount(1), "0.000001 BUS");
    assert_eq!(format_bus_amount(12_500_000), "12.500000 BUS");

    assert_eq!(parse_bus_amount(""), Err(AmountError::Empty));
    assert_eq!(parse_bus_amount("-1"), Err(AmountError::InvalidFormat));
    assert_eq!(parse_bus_amount("1."), Err(AmountError::InvalidFormat));
    assert_eq!(parse_bus_amount(".5"), Err(AmountError::InvalidFormat));
    assert_eq!(parse_bus_amount("1.2.3"), Err(AmountError::InvalidFormat));
    assert_eq!(
        parse_bus_amount("0.0000001"),
        Err(AmountError::TooManyDecimals)
    );
    assert_eq!(
        parse_bus_amount("18446744073710"),
        Err(AmountError::Overflow)
    );
    assert_eq!(
        parse_bus_amount("18446744073709.551616"),
        Err(AmountError::Overflow)
    );
}
