#![no_main]
//! A decoded message rebuilt by `MessageBuilder` decodes to the same
//! records: the builder accepts everything the decoder lets through, and
//! the padding it adds never changes what the peer reads.
use libfuzzer_sys::fuzz_target;
use qxp_wire::{decode_message, Direction, MessageBuilder, Record};

fuzz_target!(|data: &[u8]| {
    for direction in [Direction::ClientToServer, Direction::ServerToClient] {
        let Ok(parsed) = decode_message(data, direction) else {
            continue;
        };
        let records: Vec<Record<'_>> = parsed.records().collect();
        assert_eq!(records.len(), parsed.len());
        if records.is_empty() {
            continue;
        }
        let mut builder = MessageBuilder::new(direction);
        for r in &records {
            builder
                .push(r.op, r.flags, r.rid, r.body)
                .unwrap_or_else(|e| panic!("decoded record refused by the builder: {e:?} {r:?}"));
        }
        let rebuilt = builder.finish().expect("rebuilt message");
        assert!(rebuilt.len() <= data.len(), "rebuilt message in a larger tier");
        let again = decode_message(&rebuilt, direction).expect("rebuilt message decodes");
        let again: Vec<Record<'_>> = again.records().collect();
        assert_eq!(again, records);
    }
});
