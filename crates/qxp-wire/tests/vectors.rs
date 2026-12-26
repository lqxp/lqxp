//! Shared framing vectors, produced by an independent implementation
//! (`vectors/gen_vectors.py`). The web client runs this same Rust decoder
//! compiled to WebAssembly, so these vectors cover both.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qxp_wire::body::{
    CallSignal, CheckpointGet, ErrorBody, ErrorCode, FeedCosignaturesGet, Goaway, MediaTransport, ProofBatch, RelayBox, RelayKind, Subscribe, Subscribed, Watch,
    NATIVE_TOKEN_LEN, RELAY_PEER,
};
use qxp_wire::{decode_message, op, Direction, WireError};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    tiers: Vec<usize>,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    direction: String,
    hex: String,
    ok: bool,
    #[serde(default)]
    records: Vec<Expected>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct Expected {
    op: u8,
    flags: u8,
    rid: u64,
    body_len: usize,
    /// For a `WATCH_*` record: the entries its body decodes to (prefix in
    /// decimal), or the body error.
    #[serde(default)]
    watch: Option<Vec<(u8, String)>>,
    #[serde(default)]
    watch_error: String,
    /// A `CALL_SIGNAL` to or from the media relay: its box.
    #[serde(default)]
    relay: Option<Relay>,
    /// For a `SUBSCRIBE`, `SUBSCRIBED`, `CHECKPOINT_GET`, `FEED_COSIGNATURES_GET`, `GOAWAY`, `ERROR` or batch `PROOF` record: its fields in
    /// order (64-bit values in decimal), or the body error.
    #[serde(default)]
    body: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    body_error: String,
}

#[derive(Deserialize)]
struct Relay {
    kind: u8,
    content: String,
}

/// The fields of a feed control body, as the generator lists them.
fn body_fields(code: u8, body: &[u8]) -> Result<Vec<String>, WireError> {
    Ok(match code {
        op::SUBSCRIBE => {
            let s = Subscribe::decode(body)?;
            vec![s.feed_id.to_string(), s.mode.to_string(), s.slot.to_string(), s.from_seq.to_string()]
        }
        op::SUBSCRIBED => {
            let s = Subscribed::decode(body)?;
            vec![s.slot.to_string(), s.head_seq.to_string()]
        }
        op::CHECKPOINT_GET => {
            let g = CheckpointGet::decode(body)?;
            vec![g.feed_id.to_string(), g.epoch.to_string(), g.window.to_string()]
        }
        op::FEED_COSIGNATURES_GET => {
            let g = FeedCosignaturesGet::decode(body)?;
            vec![g.feed_id.to_string(), g.epoch.to_string(), g.window.to_string()]
        }
        op::GOAWAY => {
            let g = Goaway::decode(body)?;
            vec![g.reason.to_string(), g.retry_after_ms.to_string()]
        }
        op::ERROR => {
            let e = ErrorBody::decode(body)?;
            assert!(ErrorCode::from_u16(e.code).is_some(), "unknown error code {}", e.code);
            vec![e.code.to_string(), e.retry_after_ms.to_string()]
        }
        op::PROOF => {
            let b = ProofBatch::decode(body)?;
            let mut fields = vec![b.epoch.to_string(), b.tree_size.to_string()];
            fields.extend(b.iter().map(|(seq, h)| format!("{seq}:{}", h.len())));
            fields
        }
        other => panic!("no body check for op {other:#x}"),
    })
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn error_name(e: WireError) -> String {
    format!("{e:?}")
}

#[test]
fn shared_vectors() {
    let file: File = serde_json::from_str(include_str!("../vectors.json")).unwrap();
    assert_eq!(file.tiers, qxp_wire::TIERS.to_vec());
    assert!(file.vectors.len() >= 25);
    for v in &file.vectors {
        let direction = match v.direction.as_str() {
            "c2s" => Direction::ClientToServer,
            "s2c" => Direction::ServerToClient,
            other => panic!("bad direction {other}"),
        };
        let msg = hex(&v.hex);
        let result = decode_message(&msg, direction);
        if v.ok {
            let parsed = result.unwrap_or_else(|e| panic!("{}: unexpected error {e:?}", v.name));
            let got: Vec<_> = parsed.records().collect();
            assert_eq!(got.len(), v.records.len(), "{}: record count", v.name);
            for (g, e) in got.iter().zip(&v.records) {
                assert_eq!(g.op, e.op, "{}", v.name);
                assert_eq!(g.flags.bits(), e.flags, "{}", v.name);
                assert_eq!(g.rid, e.rid, "{}", v.name);
                assert_eq!(g.body.len(), e.body_len, "{}", v.name);
                if let Some(entries) = &e.watch {
                    let got: Vec<(u8, u64)> =
                        Watch::decode(g.body).unwrap().iter().map(|w| (w.bits(), w.prefix())).collect();
                    let want: Vec<(u8, u64)> = entries.iter().map(|(b, p)| (*b, p.parse().unwrap())).collect();
                    assert_eq!(got, want, "{}", v.name);
                }
                if let Some(fields) = &e.body {
                    let want: Vec<String> =
                        fields.iter().map(|f| f.as_str().map_or_else(|| f.to_string(), str::to_owned)).collect();
                    let got = body_fields(g.op, g.body).unwrap_or_else(|e| panic!("{}: body refused {e:?}", v.name));
                    assert_eq!(got, want, "{}", v.name);
                }
                if !e.body_error.is_empty() {
                    let err = body_fields(g.op, g.body).err().unwrap_or_else(|| panic!("{}: body accepted", v.name));
                    assert_eq!(error_name(err), e.body_error, "{}", v.name);
                }
                if !e.watch_error.is_empty() {
                    let err = Watch::decode(g.body).err().unwrap_or_else(|| panic!("{}: body accepted", v.name));
                    assert_eq!(error_name(err), e.watch_error, "{}", v.name);
                }
                if let Some(relay) = &e.relay {
                    let signal = CallSignal::decode(g.body).unwrap();
                    assert_eq!(signal.peer, RELAY_PEER, "{}", v.name);
                    let b = RelayBox::decode(signal.sealed).unwrap();
                    assert_eq!((b.kind as u8, b.content), (relay.kind, hex(&relay.content).as_slice()), "{}", v.name);
                    match b.kind {
                        RelayKind::Open => {
                            MediaTransport::decode(b.content).unwrap();
                        }
                        RelayKind::Native => assert_eq!(b.content.len(), NATIVE_TOKEN_LEN, "{}", v.name),
                        _ => {}
                    }
                }
            }
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{}: accepted", v.name));
            assert_eq!(error_name(err), v.error, "{}", v.name);
        }
    }
}
