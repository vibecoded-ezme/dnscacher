#![no_main]

use hickory_proto::op::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(wire) = dnscacher::server::decode_doh_get_query(value) {
        let _ = Message::from_vec(&wire);
    }
});
