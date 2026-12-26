#![no_main]
//! The plaintext of a sealed Kêr state entry, as a staff key (or a thief
//! of the read key) can write it: refused whole or decoded, never a panic.
//! What decodes is the one canonical encoding: it encodes back to the same
//! bytes.
use libfuzzer_sys::fuzz_target;
use qxp_core::ker::{decode_plain, encode_plain};
use qxp_core::model::KerId;

fuzz_target!(|data: &[u8]| {
    let ker = KerId::from_bytes([7; 32]);
    // The fuzzer rarely writes a whole bucket: pad what it gives, so the
    // op decoders are reached.
    let mut plain = vec![1];
    plain.extend_from_slice(ker.as_bytes());
    plain.extend_from_slice(data);
    if let Some(bucket) = qxp_core::ker::PLAIN_BUCKETS.iter().find(|b| **b >= plain.len()) {
        plain.resize(*bucket, 0);
    }
    for bytes in [data, plain.as_slice()] {
        if let Ok(ops) = decode_plain(&ker, bytes) {
            assert_eq!(encode_plain(&ker, &ops).unwrap(), bytes);
        }
    }
});
