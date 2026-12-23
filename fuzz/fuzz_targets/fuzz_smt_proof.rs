#![no_main]

use buscoin_core::smt::{decode_smt_proof_bounded, verify_smt_proof};
use buscoin_core::types::AccountState;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 80 {
        let _ = decode_smt_proof_bounded(data);
        return;
    }
    let mut root = [0u8; 32];
    let mut target = [0u8; 32];
    root.copy_from_slice(&data[0..32]);
    target.copy_from_slice(&data[32..64]);
    let balance = u64::from_le_bytes(data[64..72].try_into().unwrap());
    let nonce = u64::from_le_bytes(data[72..80].try_into().unwrap());
    let state = if data[80..].first().copied().unwrap_or(0) & 1 == 1 {
        Some(AccountState { balance, nonce })
    } else {
        None
    };

    if let Ok(proof) = decode_smt_proof_bounded(&data[80..]) {
        let _ = verify_smt_proof(&root, &target, state.as_ref(), &proof);
    }
});
