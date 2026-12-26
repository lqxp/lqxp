#![no_main]
//! Every body encoding is canonical: a body that decodes re-encodes to the
//! same bytes. A decoder that accepts two spellings of one value would let
//! a peer tag messages or slip past a byte-level comparison.
use libfuzzer_sys::fuzz_target;
use qxp_wire::body::*;

fn same(data: &[u8], encoded: &[u8], what: &str) {
    assert_eq!(encoded, data, "{what} re-encodes differently");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = Hello::decode(data) {
        same(data, &b.encode(), "HELLO");
    }
    if let Ok(b) = Welcome::decode(data) {
        same(data, &b.encode(), "WELCOME");
    }
    if let Ok(b) = ErrorBody::decode(data) {
        same(data, &b.encode(), "ERROR");
    }
    if let Ok(b) = Goaway::decode(data) {
        same(data, &b.encode(), "GOAWAY");
    }
    if let Ok(b) = Subscribe::decode(data) {
        let mut out = [0u8; SUBSCRIBE_LEN];
        b.encode(&mut out).expect("decoded SUBSCRIBE encodes");
        same(data, &out, "SUBSCRIBE");
    }
    if let Ok(b) = Subscribed::decode(data) {
        same(data, &b.encode(), "SUBSCRIBED");
    }
    if let Ok(b) = Item::decode(data) {
        let mut out = vec![0u8; ITEM_LEN];
        b.encode((&mut out[..]).try_into().unwrap()).expect("decoded ITEM encodes");
        same(data, &out, "ITEM");
    }
    if let Ok(b) = Seal::decode(data) {
        same(data, &b.encode(), "SEAL");
    }
    if let Ok(b) = Checkpoint::decode(data) {
        let mut out = vec![0u8; CHECKPOINT_LEN];
        b.encode((&mut out[..]).try_into().unwrap()).expect("decoded CHECKPOINT encodes");
        same(data, &out, "CHECKPOINT");
    }
    if let Ok(b) = FeedCosignaturesGet::decode(data) {
        same(data, &b.encode(), "FEED_COSIGNATURES_GET");
    }
    if let Ok(b) = FeedCosignature::decode(data) {
        same(data, &b.encode().expect("decoded FEED_COSIGNATURE encodes"), "FEED_COSIGNATURE");
    }
    if let Ok(b) = Gap::decode(data) {
        same(data, &b.encode(), "GAP");
    }
    if let Ok(b) = Deposit::decode(data) {
        let mut out = vec![0u8; DEPOSIT_LEN];
        b.encode((&mut out[..]).try_into().unwrap()).expect("decoded DEPOSIT encodes");
        same(data, &out, "DEPOSIT");
    }
    if let Ok(b) = Signal::decode(data) {
        let mut out = [0u8; SIGNAL_LEN];
        b.encode(&mut out).expect("decoded SIGNAL encodes");
        same(data, &out, "SIGNAL");
    }
    if let Ok(b) = SignalRelay::decode(data) {
        same(data, &b.encode().expect("decoded SIGNAL relay encodes"), "SIGNAL relay");
    }
    if let Ok(b) = DepositAck::decode(data) {
        same(data, &b.encode(), "DEPOSIT_ACK");
    }
    if let Ok(b) = ProofReq::decode(data) {
        same(data, &b.encode(), "PROOF_REQ");
    }
    if let Ok(b) = CheckpointGet::decode(data) {
        same(data, &b.encode(), "CHECKPOINT_GET");
    }
    if let Ok(b) = Proof::decode(data) {
        let hashes: Vec<[u8; HASH_LEN]> = b.hashes.iter().collect();
        let mut out = [0u8; PROOF_MAX_LEN];
        let n = Proof::encode(b.kind, &hashes, &mut out).expect("decoded PROOF encodes");
        same(data, &out[..n], "PROOF");
    }
    if let Ok(b) = ProofBatch::decode(data) {
        let owned: Vec<(u64, Vec<[u8; HASH_LEN]>)> = b.iter().map(|(seq, h)| (seq, h.iter().collect())).collect();
        let paths: Vec<(u64, &[[u8; HASH_LEN]])> = owned.iter().map(|(seq, h)| (*seq, &h[..])).collect();
        let mut out = [0u8; PROOF_BATCH_MAX_LEN];
        let n = ProofBatch::encode(b.epoch, b.tree_size, &paths, &mut out).expect("decoded PROOF batch encodes");
        same(data, &out[..n], "PROOF batch");
    }
    if let Ok(b) = Watch::decode(data) {
        let entries: Vec<WatchEntry> = b.iter().collect();
        let mut out = vec![0u8; WATCH_MAX_LEN];
        let n = Watch::encode(&entries, &mut out).expect("decoded WATCH encodes");
        same(data, &out[..n], "WATCH");
    }
    if let Ok(b) = ChannelAppendAck::decode(data) {
        same(data, &b.encode(), "CHANNEL_APPEND_ACK");
    }
    if let Ok(b) = ObjectPut::decode(data) {
        let mut out = vec![0u8; OBJECT_PUT_MAX_LEN];
        let n = b.encode(&mut out).expect("decoded OBJECT_PUT encodes");
        same(data, &out[..n], "OBJECT_PUT");
    }
    if let Ok(b) = ObjectPutAck::decode(data) {
        same(data, &b.encode(), "OBJECT_PUT_ACK");
    }
    if let Ok(b) = ObjectGet::decode(data) {
        let mut out = [0u8; OBJECT_GET_LEN];
        b.encode(&mut out).expect("decoded OBJECT_GET encodes");
        same(data, &out, "OBJECT_GET");
    }
    if let Ok(b) = Object::decode(data) {
        let mut out = vec![0u8; OBJECT_MAX_LEN];
        let n = b.encode(&mut out).expect("decoded OBJECT encodes");
        same(data, &out[..n], "OBJECT");
    }
    if let Ok(b) = ObjectDelete::decode(data) {
        let mut out = [0u8; OBJECT_DELETE_LEN];
        b.encode(&mut out).expect("decoded OBJECT_DELETE encodes");
        same(data, &out, "OBJECT_DELETE");
    }
    if let Ok(b) = BackupPut::decode(data) {
        let mut out = vec![0u8; BACKUP_PUT_LEN];
        b.encode((&mut out[..]).try_into().unwrap()).expect("decoded BACKUP_PUT encodes");
        same(data, &out, "BACKUP_PUT");
    }
    if let Ok(b) = BackupPutAck::decode(data) {
        same(data, &b.encode(), "BACKUP_PUT_ACK");
    }
    if let Ok(b) = BackupGet::decode(data) {
        let mut out = [0u8; BACKUP_GET_LEN];
        b.encode(&mut out).expect("decoded BACKUP_GET encodes");
        same(data, &out, "BACKUP_GET");
    }
    if let Ok(b) = BackupPart::decode(data) {
        let mut out = vec![0u8; BACKUP_PART_LEN];
        b.encode((&mut out[..]).try_into().unwrap()).expect("decoded BACKUP_PART encodes");
        same(data, &out, "BACKUP_PART");
    }
    studio_roundtrip(data);
});

fn studio_roundtrip(data: &[u8]) {
    if let Ok(b) = CallJoin::decode(data) {
        let mut out = [0u8; CALL_JOIN_LEN];
        b.encode(&mut out).expect("decoded CALL_JOIN encodes");
        same(data, &out, "CALL_JOIN");
    }
    if let Ok(b) = CallSignal::decode(data) {
        let mut out = vec![0u8; CALL_SIGNAL_LEN];
        b.encode(&mut out).expect("decoded CALL_SIGNAL encodes");
        same(data, &out, "CALL_SIGNAL");
    }
    if let Ok(b) = MediaState::decode(data) {
        let mut out = [0u8; MEDIA_STATE_LEN];
        b.encode(&mut out).expect("decoded MEDIA_STATE encodes");
        same(data, &out, "MEDIA_STATE");
    }
    if let Ok(b) = LayerSelect::decode(data) {
        same(data, &b.encode(), "LAYER_SELECT");
    }
    if let Ok(b) = CallLeave::decode(data) {
        same(data, &b.encode(), "CALL_LEAVE");
    }
    if let Ok(b) = CallJoined::decode(data) {
        same(data, &b.encode(), "CALL_JOINED");
    }
    if let Ok(b) = CallRoster::decode(data) {
        let entries: Vec<RosterEntry> = b.iter().collect();
        let mut out = [0u8; CALL_ROSTER_LEN];
        CallRoster::encode(&entries, &mut out).expect("decoded CALL_ROSTER encodes");
        same(data, &out, "CALL_ROSTER");
    }
    if let Ok(b) = CallRefused::decode(data) {
        same(data, &b.encode(), "CALL_REFUSED");
    }
}
