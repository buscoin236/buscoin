#![no_main]

use buscoin_node::p2p::protocol::decode_msg;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_msg(data);
});
