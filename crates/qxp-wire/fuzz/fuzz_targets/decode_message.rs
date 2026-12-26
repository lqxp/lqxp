#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_wire::{decode_message, Direction, Op};

fuzz_target!(|data: &[u8]| {
    for direction in [Direction::ClientToServer, Direction::ServerToClient] {
        if let Ok(parsed) = decode_message(data, direction) {
            assert!(qxp_wire::TIERS.contains(&data.len()));
            for record in parsed.records() {
                let spec = Op::spec(record.op).expect("known op");
                assert!(record.body.len() <= spec.body.max());
            }
        }
    }
});
