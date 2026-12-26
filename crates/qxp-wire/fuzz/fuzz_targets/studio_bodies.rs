#![no_main]
//! Studio bodies have fixed lengths a byte-level fuzzer rarely hits (the
//! signal body is 12 292 bytes): the input is zero-extended or cut to each
//! length, then decoded; an accepted body must re-encode to the same bytes.
use libfuzzer_sys::fuzz_target;
use qxp_wire::body::*;

fn fitted(data: &[u8], len: usize) -> Vec<u8> {
    let mut body = data[..len.min(data.len())].to_vec();
    body.resize(len, 0);
    body
}

fuzz_target!(|data: &[u8]| {
    let b = fitted(data, CALL_JOIN_LEN);
    if let Ok(j) = CallJoin::decode(&b) {
        let mut out = [0u8; CALL_JOIN_LEN];
        j.encode(&mut out).expect("decoded CALL_JOIN encodes");
        assert_eq!(out[..], b[..]);
    }
    let b = fitted(data, CALL_SIGNAL_LEN);
    let s = CallSignal::decode(&b).expect("any CALL_SIGNAL of the right length decodes");
    let mut out = vec![0u8; CALL_SIGNAL_LEN];
    s.encode(&mut out).expect("decoded CALL_SIGNAL encodes");
    assert_eq!(out, b);
    let b = fitted(data, LAYER_SELECT_LEN);
    if let Ok(s) = LayerSelect::decode(&b) {
        assert_eq!(s.encode()[..], b[..]);
        let mut streams: Vec<u32> = s.choices().iter().map(|c| c.stream).collect();
        streams.sort_unstable();
        streams.dedup();
        assert_eq!(streams.len(), s.choices().len());
    }
    let b = fitted(data, CALL_JOINED_LEN);
    if let Ok(j) = CallJoined::decode(&b) {
        assert_eq!(j.encode()[..], b[..]);
    }
    let b = fitted(data, CALL_ROSTER_LEN);
    if let Ok(r) = CallRoster::decode(&b) {
        let entries: Vec<RosterEntry> = r.iter().collect();
        let mut out = [0u8; CALL_ROSTER_LEN];
        CallRoster::encode(&entries, &mut out).expect("decoded CALL_ROSTER encodes");
        assert_eq!(out[..], b[..]);
    }
    let b = fitted(data, CALL_REFUSED_LEN);
    if let Ok(r) = CallRefused::decode(&b) {
        assert_eq!(r.encode()[..], b[..]);
    }
    // Relay boxes: whole box, then the raw input as content of each kind.
    let b = fitted(data, SIGNAL_BOX_LEN);
    if let Ok(r) = RelayBox::decode(&b) {
        let mut out = vec![0u8; SIGNAL_BOX_LEN];
        r.encode(&mut out).expect("decoded relay box encodes");
        assert_eq!(out, b);
    }
    if let Ok(t) = MediaTransport::decode(data) {
        assert_eq!([t as u8][..], data[..]);
    }
    if let Ok(g) = TurnGrant::decode(data) {
        assert_eq!(g.encode().expect("decoded TURN grant encodes"), data);
    }
    if let Ok(lines) = StreamLines::decode(data) {
        assert_eq!(StreamLines::encode(&lines).expect("decoded stream lines encode"), data);
    }
});
