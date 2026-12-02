#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let hosts = dnscacher::hosts::Hosts::parse_text(text);
    let _ = hosts.lookup("example.com");
    let _ = hosts.denied("ads.example.com");
    let _ = hosts.lookup_ptr("4.3.2.1.in-addr.arpa");
});
