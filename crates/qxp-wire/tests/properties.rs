//! Property tests of the framing (round trip of every op;
//! unknown op without `MUST_UNDERSTAND` ignored, with it rejected; decoder
//! never panics on hostile input).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use qxp_wire::{
    decode_message, decode_varint, encode_varint, op, varint_len, BodyLen, Direction, Flags,
    MessageBuilder, Op, TIERS,
};

/// Client-sendable operations with their body rule.
fn client_ops() -> Vec<(u8, BodyLen)> {
    [
        op::PING,
        op::CREDIT,
        op::SUBSCRIBE,
        op::DEPOSIT,
        op::PROOF_REQ,
        op::OBJECT_GET,
        op::OBJECT_DELETE,
        op::OPAQUE_KE1,
        op::OPAQUE_KE3,
        op::TOKENS_REQ,
        op::ACCOUNT,
        op::CHANNEL_APPEND,
        op::LOG_APPEND,
        op::LOG_SUBSCRIBE,
        op::REPORT_KEYS,
        op::REPORT,
    ]
    .iter()
    .map(|&code| (code, Op::spec(code).unwrap().body))
    .collect()
}

fn record_strategy() -> impl Strategy<Value = (u8, u8, u64, Vec<u8>)> {
    let ops = client_ops();
    (0..ops.len(), prop_oneof![Just(0u8), Just(Flags::MUST_UNDERSTAND), Just(Flags::END)], 1u64..=u64::MAX)
        .prop_flat_map(move |(i, flags, rid)| {
            let (code, rule) = ops[i];
            let len = match rule {
                BodyLen::Fixed(n) => (n..=n).boxed(),
                BodyLen::Max(n) => (0..=n.min(3_000)).boxed(),
            };
            let body = len.prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n));
            (Just(code), Just(flags), Just(rid), body)
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, .. ProptestConfig::default() })]

    #[test]
    fn varint_round_trip(value in any::<u64>()) {
        let mut buf = [0u8; 10];
        let n = encode_varint(value, &mut buf).unwrap();
        prop_assert_eq!(n, varint_len(value));
        prop_assert_eq!(decode_varint(&buf[..n]).unwrap(), (value, n));
    }

    #[test]
    fn varint_decoding_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..12)) {
        if let Ok((value, n)) = decode_varint(&bytes) {
            let mut buf = [0u8; 10];
            let m = encode_varint(value, &mut buf).unwrap();
            // Only the minimal encoding is accepted.
            prop_assert_eq!(&buf[..m], &bytes[..n]);
        }
    }

    #[test]
    fn encoded_records_round_trip(records in proptest::collection::vec(record_strategy(), 1..5)) {
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        let mut pushed = Vec::new();
        for (code, flags, rid, body) in &records {
            if builder.fits(*rid, body.len()) {
                builder.push(*code, Flags::from_byte(*flags).unwrap(), *rid, body).unwrap();
                pushed.push((*code, *flags, *rid, body.clone()));
            }
        }
        prop_assume!(!pushed.is_empty());
        let msg = builder.finish().unwrap();
        prop_assert!(TIERS.contains(&msg.len()));
        let parsed = decode_message(&msg, Direction::ClientToServer).unwrap();
        let got: Vec<_> = parsed.records().map(|r| (r.op, r.flags.bits(), r.rid, r.body.to_vec())).collect();
        prop_assert_eq!(got, pushed);
    }

    #[test]
    fn decoder_never_panics_on_arbitrary_bytes(
        tier in 0usize..4,
        bytes in proptest::collection::vec(any::<u8>(), 0..4_700),
        direction in prop_oneof![Just(Direction::ClientToServer), Just(Direction::ServerToClient)],
    ) {
        let mut msg = bytes;
        // Half of the cases at an exact tier length so deeper paths run.
        if tier < 2 {
            msg.resize(TIERS[tier], 0);
        }
        if let Ok(parsed) = decode_message(&msg, direction) {
            prop_assert!(TIERS.contains(&msg.len()));
            for record in parsed.records() {
                let spec = Op::spec(record.op).unwrap();
                prop_assert!(record.body.len() <= spec.body.max());
            }
        }
    }

    #[test]
    fn single_byte_mutations_never_panic(records in proptest::collection::vec(record_strategy(), 1..3), index in any::<usize>(), value in any::<u8>()) {
        let mut builder = MessageBuilder::new(Direction::ClientToServer);
        for (code, flags, rid, body) in &records {
            if builder.fits(*rid, body.len()) {
                builder.push(*code, Flags::from_byte(*flags).unwrap(), *rid, body).unwrap();
            }
        }
        if let Ok(mut msg) = builder.finish() {
            let i = index % msg.len();
            msg[i] = value;
            let _ = decode_message(&msg, Direction::ClientToServer);
        }
    }

    #[test]
    fn unknown_ops_follow_the_extension_rule(code in 0x70u8..=0xff, mu in any::<bool>(), body in proptest::collection::vec(any::<u8>(), 0..64)) {
        // Hand-built record (the builder refuses unknown codes on purpose).
        let mut content = vec![code, if mu { Flags::MUST_UNDERSTAND } else { 0 }, 1];
        let mut len = [0u8; 10];
        let n = encode_varint(body.len() as u64, &mut len).unwrap();
        content.extend_from_slice(&len[..n]);
        content.extend_from_slice(&body);
        // Followed by a known PING so a skipped record leaves one record.
        content.extend_from_slice(&[op::PING, 0, 1, 8]);
        content.extend_from_slice(&[0u8; 8]);
        let r = 512 - content.len();
        // One COVER of exactly r bytes: 3 header bytes + varint(L) + L = r.
        let l = (1..=3usize)
            .find_map(|v| r.checked_sub(3 + v).filter(|l| varint_len(*l as u64) == v))
            .unwrap();
        content.extend_from_slice(&[op::COVER, 0, 0]);
        let n = encode_varint(l as u64, &mut len).unwrap();
        content.extend_from_slice(&len[..n]);
        content.resize(512, 0);
        let result = decode_message(&content, Direction::ClientToServer);
        if mu {
            prop_assert_eq!(result.err(), Some(qxp_wire::WireError::UnsupportedOp));
        } else {
            let parsed = result.unwrap();
            prop_assert_eq!(parsed.len(), 1);
            prop_assert_eq!(parsed.first().unwrap().op, op::PING);
        }
    }

    #[test]
    fn watch_refuses_exactly_the_lists_with_a_duplicate(
        // Few distinct values: random lists often repeat an entry.
        seeds in proptest::collection::vec((1u8..=64, 0u64..4), 0..=qxp_wire::body::WATCH_MAX_ENTRIES),
        dup in any::<proptest::sample::Index>(),
        force in any::<bool>(),
    ) {
        use qxp_wire::body::{Watch, WatchEntry, WATCH_MAX_ENTRIES, WATCH_MAX_LEN};
        let mut entries: Vec<WatchEntry> = seeds
            .iter()
            .map(|(bits, v)| WatchEntry::new(*bits, (*v << 62) & WatchEntry::mask(*bits)).unwrap())
            .collect();
        if force && !entries.is_empty() && entries.len() < WATCH_MAX_ENTRIES {
            let copy = entries[dup.index(entries.len())];
            entries.push(copy);
        }
        let distinct = entries.iter().collect::<std::collections::HashSet<_>>().len() == entries.len();
        let mut body = vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(&entries, &mut body).unwrap();
        match Watch::decode(&body[..n]) {
            Ok(w) => {
                prop_assert!(distinct, "a list with a duplicate was accepted");
                prop_assert_eq!(w.iter().collect::<Vec<_>>(), entries);
            }
            Err(e) => {
                prop_assert!(!distinct, "a list of distinct entries was refused");
                prop_assert_eq!(e, qxp_wire::WireError::BadField);
            }
        }
    }

    #[test]
    fn watch_accepts_exactly_the_canonical_entries(bits in any::<u8>(), prefix in any::<u64>(), clear in any::<bool>()) {
        use qxp_wire::body::{Watch, WatchEntry};
        // About half the cases canonical.
        let prefix = if clear { prefix & WatchEntry::mask(bits) } else { prefix };
        let mut body = [0u8; 11];
        body[1] = 1;
        body[2] = bits;
        body[3..].copy_from_slice(&prefix.to_be_bytes());
        let canonical = (1..=64).contains(&bits) && prefix & !WatchEntry::mask(bits) == 0;
        match Watch::decode(&body) {
            Ok(w) => {
                prop_assert!(canonical);
                let e = w.iter().next().unwrap();
                prop_assert_eq!((e.bits(), e.prefix()), (bits, prefix));
            }
            Err(e) => {
                prop_assert!(!canonical);
                prop_assert_eq!(e, qxp_wire::WireError::BadField);
            }
        }
    }
}
