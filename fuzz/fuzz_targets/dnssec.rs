#![no_main]

use hickory_proto::{
    dnssec::{
        rdata::DNSSECRData,
        Verifier,
    },
    op::Message,
    rr::{DNSClass, RData},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::from_vec(data) else {
        return;
    };
    let records: Vec<_> = message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
        .collect();

    for record in &records {
        let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data else {
            continue;
        };
        for candidate in &records {
            let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = &candidate.data else {
                continue;
            };
            // Exercise RRSIG canonicalisation and signature verification with
            // arbitrary key material and record sets.
            let _ = key.verify_rrsig(&record.name, DNSClass::IN, sig, records.iter().copied());
        }
    }
});
