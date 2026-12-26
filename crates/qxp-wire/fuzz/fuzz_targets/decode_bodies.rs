#![no_main]
use libfuzzer_sys::fuzz_target;
use qxp_wire::body::*;

fuzz_target!(|data: &[u8]| {
    let _ = Hello::decode(data);
    let _ = Welcome::decode(data);
    let _ = ErrorBody::decode(data);
    let _ = Goaway::decode(data);
    if let Ok(s) = Subscribe::decode(data) {
        // Accepted: a mode this version serves; only a channel reader
        // names a position.
        assert!(matches!(s.mode, SUBSCRIBE_LIVE | SUBSCRIBE_CATCH_UP | SUBSCRIBE_CHANNEL));
        assert!(s.mode == SUBSCRIBE_CHANNEL || s.from_seq == 0);
    }
    let _ = Subscribed::decode(data);
    let _ = Item::decode(data);
    let _ = Seal::decode(data);
    let _ = Checkpoint::decode(data);
    let _ = Gap::decode(data);
    let _ = FeedCosignature::decode(data);
    if let Ok(g) = FeedCosignaturesGet::decode(data) {
        assert!((1..=MAX_EPOCH_WINDOW).contains(&g.window) && g.epoch != LATEST_EPOCH);
    }
    let _ = Deposit::decode(data);
    let _ = DepositAck::decode(data);
    if let Ok(s) = Signal::decode(data) {
        assert_eq!(s.relay().encode().expect("relay of a decoded SIGNAL"), data[TOKEN_LEN..]);
    }
    let _ = SignalRelay::decode(data);
    let _ = ProofReq::decode(data);
    if let Ok(g) = CheckpointGet::decode(data) {
        assert!((1..=MAX_EPOCH_WINDOW).contains(&g.window));
    }
    if let Ok(p) = Proof::decode(data) {
        assert!(p.hashes.len() <= MAX_PROOF_HASHES);
        let _ = p.hashes.iter().count();
    }
    if let Ok(b) = ProofBatch::decode(data) {
        // Accepted: at least one path, seqs strictly ascending, each path bounded.
        let paths: Vec<(u64, usize)> = b.iter().map(|(seq, h)| (seq, h.len())).collect();
        assert!(!paths.is_empty() && paths.len() == b.len());
        assert!(paths.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(paths.iter().all(|&(_, n)| n <= MAX_PROOF_HASHES));
    }
    if let Ok(a) = ChannelAppend::decode(data) {
        assert!(!a.entry.is_empty() && a.entry.len() <= CHANNEL_APPEND_MAX_LEN);
    }
    if let Ok(a) = LogAppend::decode(data) {
        let mut out = [0u8; LOG_APPEND_MAX_LEN];
        let n = a.encode(&mut out).expect("a decoded LOG_APPEND encodes");
        assert_eq!(&out[..n], data);
    }
    if let Ok(s) = LogSubscribe::decode(data) {
        let mut out = [0u8; LOG_SUBSCRIBE_LEN];
        s.encode(&mut out).expect("a decoded LOG_SUBSCRIBE encodes");
        assert_eq!(out, data);
    }
    if let Ok(k) = ReportKeys::decode(data) {
        let mut out = [0u8; REPORT_KEYS_MAX_LEN];
        let n = k.encode(&mut out).expect("a decoded REPORT_KEYS encodes");
        assert_eq!(&out[..n], data);
    }
    if let Ok(r) = Report::decode(data) {
        let mut out = [0u8; REPORT_MAX_LEN];
        let n = r.encode(&mut out).expect("a decoded REPORT encodes");
        assert_eq!(&out[..n], data);
    }
    if let Ok(a) = ReportAck::decode(data) {
        assert_eq!(a.encode(), data);
    }
    if let Ok(a) = ChannelAppendAck::decode(data) {
        assert!((1..=CHANNEL_MAX_LEAVES).contains(&a.leaves));
    }
    let _ = ObjectPut::decode(data);
    let _ = ObjectPutAck::decode(data);
    let _ = ObjectGet::decode(data);
    let _ = Object::decode(data);
    let _ = ObjectDelete::decode(data);
    let _ = BackupPut::decode(data);
    let _ = BackupPutAck::decode(data);
    let _ = BackupGet::decode(data);
    if let Ok(p) = BackupPart::decode(data) {
        assert!(p.index < p.parts && p.version != 0);
    }
    if let Ok(w) = Watch::decode(data) {
        // Accepted: within the bound, every entry canonical and distinct.
        assert!(w.len() <= WATCH_MAX_ENTRIES);
        let mut entries: Vec<WatchEntry> = w.iter().collect();
        assert_eq!(entries.len(), w.len());
        for e in &entries {
            assert!((1..=64).contains(&e.bits()));
            assert_eq!(e.prefix() & !WatchEntry::mask(e.bits()), 0);
            assert_eq!(WatchEntry::new(e.bits(), e.prefix()), Ok(*e));
        }
        entries.sort_unstable();
        entries.dedup();
        assert_eq!(entries.len(), w.len());
    }
    let _ = CallJoin::decode(data);
    let _ = CallSignal::decode(data);
    let _ = MediaState::decode(data);
    if let Ok(s) = LayerSelect::decode(data) {
        assert!(s.choices().len() <= LAYER_SELECT_MAX);
    }
    let _ = CallLeave::decode(data);
    if let Ok(j) = CallJoined::decode(data) {
        assert!(j.peer != 0);
    }
    if let Ok(r) = CallRoster::decode(data) {
        assert!(r.len() <= ROSTER_MAX && r.iter().all(|e| e.peer != 0));
    }
    let _ = CallRefused::decode(data);
});
