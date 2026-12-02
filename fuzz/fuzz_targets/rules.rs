#![no_main]

use hickory_proto::rr::RecordType;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let rules = dnscacher::rules::RuleSet::parse_text(text);
    for query_type in [RecordType::A, RecordType::AAAA, RecordType::CNAME, RecordType::TXT] {
        let _ = rules.rewrite("example.com", query_type);
        let _ = rules.rewrite("sub.example.com", query_type);
    }
});
