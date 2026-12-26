#![no_main]
//! Protobuf bodies: the Guichet requests the server decodes (account,
//! login, recovery, session proof, tokens), the replies the client decodes,
//! and the application messages, profiles and invitations a contact sends.
//! An accepted body decodes, re-encodes and decodes again to the same value
//! (unknown fields are dropped once, then the encoding is stable).
use libfuzzer_sys::fuzz_target;
use qxp_core::proto;

fn roundtrip<M: prost::Message + Default + PartialEq + std::fmt::Debug>(data: &[u8]) {
    let Ok(m) = proto::decode::<M>(data) else {
        return;
    };
    let encoded = proto::encode(&m);
    let again: M = proto::decode(&encoded).expect("re-encoded body decodes");
    assert_eq!(again, m);
    assert_eq!(proto::encode(&again), encoded, "encoding is not stable");
}

fuzz_target!(|data: &[u8]| {
    roundtrip::<proto::ObjectRefMsg>(data);
    roundtrip::<proto::InvitePayload>(data);
    roundtrip::<proto::InviteReply>(data);
    roundtrip::<proto::AccountRequest>(data);
    roundtrip::<proto::BadgesRequest>(data);
    roundtrip::<proto::BadgeList>(data);
    roundtrip::<proto::RegisterStart>(data);
    roundtrip::<proto::RegisterFinish>(data);
    roundtrip::<proto::DeleteAccount>(data);
    roundtrip::<proto::ChangePassword>(data);
    roundtrip::<proto::RecoverySetup>(data);
    roundtrip::<proto::StatusRequest>(data);
    roundtrip::<proto::AccountStatus>(data);
    roundtrip::<proto::RecoveryRequest>(data);
    roundtrip::<proto::AccountReply>(data);
    roundtrip::<proto::Done>(data);
    roundtrip::<proto::LoginStart>(data);
    roundtrip::<proto::LoginResponse>(data);
    roundtrip::<proto::LoginFinish>(data);
    roundtrip::<proto::SessionProof>(data);
    roundtrip::<proto::SessionReply>(data);
    roundtrip::<proto::TokensRequest>(data);
    roundtrip::<proto::TokensResponse>(data);
    roundtrip::<proto::FeedHead>(data);
    roundtrip::<proto::AppMessage>(data);
    roundtrip::<proto::LogHeadMsg>(data);
    roundtrip::<proto::ProfileBody>(data);
    roundtrip::<proto::ProfileExtraBody>(data);
});
