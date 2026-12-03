#![no_main]

use hickory_proto::op::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut message) = Message::from_vec(data) {
        let name = message
            .queries
            .first()
            .map(|query| query.name.to_ascii().to_ascii_lowercase())
            .unwrap_or_default();
        dnscacher::server::sanitize_bailiwick(&name, &mut message);
        let _ = message.truncate().to_vec();
        if let Ok(wire) = message.to_vec() {
            let _ = Message::from_vec(&wire);
        }
    }
});
