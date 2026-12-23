#![no_main]

use buscoin_node::p2p::noise::reassemble_noise_chunks;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        let _ = reassemble_noise_chunks(&[]);
        return;
    }
    let mid = data.len() / 2;
    let _ = reassemble_noise_chunks(&[data]);
    let _ = reassemble_noise_chunks(&[&data[..mid], &data[mid..]]);
});
