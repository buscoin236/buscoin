#![no_main]

use buscoin_core::types::decode_tx_bounded;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = decode_tx_bounded(data) {
        let _ = tx.verify_signature();
    }
});
