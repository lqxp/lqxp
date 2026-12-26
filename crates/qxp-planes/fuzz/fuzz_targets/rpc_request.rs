#![no_main]
//! A decrypted request message on a Guichet or Poste connection, decoded
//! the way the server does: message, plane of every record, then the body
//! decoder of its operation. The decoders must agree with the op table: a
//! body they accept fits the operation's bound.
use libfuzzer_sys::fuzz_target;
use qxp_core::proto;
use qxp_wire::body::*;
use qxp_wire::{decode_message, op, Direction, Op, Plane};

fn body(code: u8, body: &[u8]) -> bool {
    match code {
        op::ACCOUNT => proto::decode::<proto::AccountRequest>(body).is_ok_and(|r| r.req.is_some()),
        op::OPAQUE_KE1 => proto::decode::<proto::LoginStart>(body).is_ok(),
        op::OPAQUE_KE3 => proto::decode::<proto::LoginFinish>(body).is_ok(),
        op::RECOVERY => proto::decode::<proto::RecoveryRequest>(body).is_ok_and(|r| r.req.is_some()),
        op::SESSION_PROOF => proto::decode::<proto::SessionProof>(body).is_ok(),
        op::TOKENS_REQ => proto::decode::<proto::TokensRequest>(body).is_ok(),
        op::BADGE_ISSUE => proto::decode::<proto::BadgeIssueRequest>(body).is_ok(),
        op::DEPOSIT => Deposit::decode(body).is_ok(),
        op::OBJECT_PUT => ObjectPut::decode(body).is_ok(),
        op::OBJECT_GET => ObjectGet::decode(body).is_ok(),
        op::OBJECT_DELETE => ObjectDelete::decode(body).is_ok(),
        op::BACKUP_SLOT_PUT => BackupPut::decode(body).is_ok(),
        op::BACKUP_SLOT_GET => BackupGet::decode(body).is_ok(),
        op::PROOF_REQ => ProofReq::decode(body).is_ok(),
        op::SUBSCRIBE => Subscribe::decode(body).is_ok(),
        op::WATCH_SET | op::WATCH_ADD | op::WATCH_DEL => Watch::decode(body).is_ok(),
        op::CHECKPOINT_GET => CheckpointGet::decode(body).is_ok(),
        op::CHANNEL_APPEND => ChannelAppend::decode(body).is_ok(),
        op::BACKUP_LOG => BackupLog::decode(body).is_ok(),
        op::KT_PUT => KtPut::decode(body).is_ok(),
        op::KT_LOOKUP => KtLookup::decode(body).is_ok(),
        op::REPORT_KEYS => body.is_empty(),
        op::REPORT => Report::decode(body).is_ok(),
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(parsed) = decode_message(data, Direction::ClientToServer) else {
        return;
    };
    for plane in [Plane::Guichet, Plane::Poste] {
        for record in parsed.records() {
            match Plane::of_code(record.op) {
                Some(p) if p == plane || p == Plane::Common => {}
                _ => break,
            }
            let spec = Op::spec(record.op).expect("decoded op is in the table");
            assert!(spec.allowed(Direction::ClientToServer));
            if body(record.op, record.body) {
                assert!(record.body.len() <= spec.body.max());
            }
        }
    }
});
