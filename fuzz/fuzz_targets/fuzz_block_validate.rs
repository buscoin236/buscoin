#![no_main]

use buscoin_core::consensus::validate_block_structure;
use buscoin_core::types::decode_block_bounded;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(block) = decode_block_bounded(data) {
        let _ = validate_block_structure(&block);
    }
});
