use buscoin_core::address::{
    decode_address_for_network, encode_address_for_network, parse_address_flexible_for_network,
};
use buscoin_core::consensus::{genesis_block_for_network, validate_block_structure_for_network};
use buscoin_core::crypto::KeyMaterial;
use buscoin_core::params::{
    Network, DEVNET_CHAIN_ID, MAINNET_CHAIN_ID, MAINNET_LAUNCHED, STOPS_PER_BUS, TESTNET_CHAIN_ID,
};
use buscoin_core::pow::meets_target_for_network;
use buscoin_core::types::Transaction;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn network_golden_vectors_and_isolation() {
    const {
        assert!(!MAINNET_LAUNCHED);
        assert!(DEVNET_CHAIN_ID != TESTNET_CHAIN_ID);
        assert!(TESTNET_CHAIN_ID != MAINNET_CHAIN_ID);
        assert!(DEVNET_CHAIN_ID != MAINNET_CHAIN_ID);
    }

    // 1. Devnet golden vectors must stay 100% identical.
    let dev_gen = genesis_block_for_network(Network::Devnet);
    assert_eq!(
        to_hex(&dev_gen.header.state_root),
        "892a7e3899689dbed9a1adf367d0674b37174f577e5ca767d0643cfc3d58b3b2"
    );
    assert_eq!(
        to_hex(&dev_gen.hash()),
        "0000ee4e5b584fa354d0cd586ad6b35e34e76b500790f95e5b4d77f436149f08"
    );
    assert!(validate_block_structure_for_network(&dev_gen, Network::Devnet).is_ok());

    // 2. Deterministic Testnet & Mainnet genesis blocks (pre-mined nonces, pinned hashes).
    let test_gen = genesis_block_for_network(Network::Testnet);
    assert_eq!(test_gen.header.nonce, 1_745_714);
    assert_eq!(
        to_hex(&test_gen.hash()),
        "000001117b331d2f3f07127b431acc5d2b5a933011d44378f8779be5d1055ce7"
    );
    assert_eq!(
        to_hex(&test_gen.header.state_root),
        "892a7e3899689dbed9a1adf367d0674b37174f577e5ca767d0643cfc3d58b3b2"
    );
    assert!(validate_block_structure_for_network(&test_gen, Network::Testnet).is_ok());
    assert!(meets_target_for_network(
        &test_gen.hash(),
        &test_gen.header.target,
        Network::Testnet
    ));

    let main_gen = genesis_block_for_network(Network::Mainnet);
    assert_eq!(main_gen.header.nonce, 54_787);
    assert_eq!(
        to_hex(&main_gen.hash()),
        "00000079b6a0e43fc8c500ace69077e98ef4801c22507caea66156f13c26323d"
    );
    assert_eq!(
        to_hex(&main_gen.header.state_root),
        "892a7e3899689dbed9a1adf367d0674b37174f577e5ca767d0643cfc3d58b3b2"
    );
    assert!(validate_block_structure_for_network(&main_gen, Network::Mainnet).is_ok());
    assert!(meets_target_for_network(
        &main_gen.hash(),
        &main_gen.header.target,
        Network::Mainnet
    ));

    // 3. Address HRP isolation: tbus1... strictly Testnet, bus1... Mainnet/Devnet only.
    let alice = KeyMaterial::generate_standard();
    let bob = KeyMaterial::generate_vault();
    let alice_tbus = encode_address_for_network(&alice.address(), Network::Testnet);
    let alice_bus = encode_address_for_network(&alice.address(), Network::Mainnet);
    assert!(alice_tbus.starts_with("tbus1"));
    assert!(alice_bus.starts_with("bus1"));

    assert_eq!(
        decode_address_for_network(&alice_tbus, Network::Testnet).unwrap(),
        alice.address()
    );
    assert!(decode_address_for_network(&alice_tbus, Network::Mainnet).is_err());
    assert!(decode_address_for_network(&alice_tbus, Network::Devnet).is_err());
    assert!(decode_address_for_network(&alice_bus, Network::Testnet).is_err());
    assert!(parse_address_flexible_for_network(&alice_tbus, Network::Mainnet).is_err());

    // 4. Cross-network transaction signature isolation.
    let tx_testnet = Transaction::new_signed_for_network(
        Network::Testnet,
        &alice,
        bob.address(),
        STOPS_PER_BUS,
        20_000,
        0,
    );
    assert!(tx_testnet.verify_signature_for_network(Network::Testnet));
    assert!(!tx_testnet.verify_signature_for_network(Network::Devnet));
    assert!(!tx_testnet.verify_signature_for_network(Network::Mainnet));
    assert!(!tx_testnet.verify_signature());

    let tx_mainnet = Transaction::new_signed_for_network(
        Network::Mainnet,
        &alice,
        bob.address(),
        STOPS_PER_BUS,
        20_000,
        0,
    );
    assert!(tx_mainnet.verify_signature_for_network(Network::Mainnet));
    assert!(!tx_mainnet.verify_signature_for_network(Network::Testnet));
    assert!(!tx_mainnet.verify_signature_for_network(Network::Devnet));
}
