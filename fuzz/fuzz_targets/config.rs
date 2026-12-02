#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(config) = dnscacher::config::Config::parse(text) {
        // Building upstreams exercises domain pattern, URL, port and
        // transport-order validation without touching the filesystem.
        let _ = config.dns.build_upstreams();
    }
});
