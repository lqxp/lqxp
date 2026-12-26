//! Every persisted or signed format decodes and verifies as its committed
//! bytes, and refuses what it does not know. Each format has one version:
//! nothing written before the first release is read.
//! The log entries and heads, checkpoints, feed items and tokens of
//! `tests/data/v1/` were written by the code of commit b99273e
//! (`crates/qxp-planes/tests/data/planes-v1`); its two state blobs are the
//! accounts of b99273e and 0efbbdb, read and written again by the code
//! that made state blobs version 1.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures::future::LocalBoxFuture;
use qxp_core::checkpoint::SignedCheckpoint;
use qxp_core::client::state::ContactState;
use qxp_core::client::message_store::{PAGE_RECORDS, STORE_MAGIC};
use qxp_core::client::{Client, ClientConfig, MessageStatus, Platform, Socket, STATE_BLOB_VERSION, STATE_MAGIC};
use qxp_core::model::{Author, ContactKeyId, ConversationId};
use qxp_core::envelope::open_envelope;
use qxp_core::merkle::{leaf_data, ProofTree};
use qxp_core::sig::MlDsa65Public;
use qxp_core::tokens::{self, Challenge, Context};
use qxp_core::translog::{LogEntry, LogHead};
use qxp_core::{CoreError, Result};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/v1");

/// A platform without network: decoding needs none.
struct Offline;

#[async_trait(?Send)]
impl Platform for Offline {
    async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
        Err(CoreError::Network("offline"))
    }
    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("offline"))
    }
    fn now_ms(&self) -> u64 {
        1_761_264_000_000
    }
    fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(DATA).join(name)).unwrap()
}

fn config() -> ClientConfig {
    serde_json::from_slice(&read("client-config.json")).unwrap()
}

/// A committed configuration of the lines, which required no
/// witness, as clients now accept it: one witness required (these tests
/// never reach a server).
fn witnessed(config: ClientConfig) -> ClientConfig {
    ClientConfig { witnesses: vec![config.checkpoint_key.clone()], witness_threshold: 1, ..config }
}

fn json() -> serde_json::Value {
    serde_json::from_slice(&read("planes-v1.json")).unwrap()
}

fn hexs(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn client(blob: &[u8]) -> Client {
    Client::new(config(), Box::new(Offline), Some(blob)).unwrap()
}

/// The state blob of one account with a conversation and its tokens, and
/// the same account later with a verified log (`alice-log.state`): each
/// reads back to the same bytes. Hostile or unknown blobs are refused,
/// never half-read.
#[test]
fn client_state_blob_round_trips_and_refuses_hostile_input() {
    let mut alice = client(&read("alice.state"));
    assert_eq!(alice.contacts().len(), 1);
    assert!(!alice.state().tokens.is_empty());
    let mut log = client(&read("alice-log.state"));
    assert!(log.state().ext.log.size() >= 15);
    assert_eq!(log.contacts()[0].id, alice.contacts()[0].id);

    for (name, c) in [("alice.state", &mut alice), ("alice-log.state", &mut log)] {
        let blob = read(name);
        assert_eq!(&blob[..4], STATE_MAGIC);
        assert_eq!(u16::from_be_bytes([blob[4], blob[5]]), STATE_BLOB_VERSION);
        assert_eq!(STATE_BLOB_VERSION, 1);
        assert!(c.state().pending.is_empty() && c.state().retry.is_empty(), "{name}");
        assert_eq!(c.export_state().unwrap(), blob, "{name}: round trip");
    }

    let blob = log.export_state().unwrap();
    let with_version = |version: u16| {
        let mut other = blob.clone();
        other[4..6].copy_from_slice(&version.to_be_bytes());
        Client::new(config(), Box::new(Offline), Some(&other)).err()
    };
    assert!(matches!(with_version(0), Some(CoreError::State(_))));
    // A newer app can read it: told apart from damage.
    assert!(matches!(with_version(STATE_BLOB_VERSION + 1), Some(CoreError::Unsupported)));
    for bad in [
        blob[..5].to_vec(),
        blob[..10].to_vec(),
        blob[..blob.len() - 1].to_vec(),
        [&blob[..6], &[0xff, 0xff, 0xff, 0xff], &blob[10..]].concat(),
        STATE_MAGIC.to_vec(),
        blob[6..].to_vec(),
        Vec::new(),
    ] {
        assert!(Client::new(config(), Box::new(Offline), Some(&bad)).is_err());
    }
}

/// A client configuration written before the slot settings existed gets
/// the provisional ones (and before the cosigned anchors, the longest
/// period its threshold allows); a signed one with a setting out of range
/// is refused before anything uses it.
#[test]
fn client_configs_without_slot_settings_get_defaults_and_bad_ones_are_refused() {
    let old = config();
    assert_eq!(old.slot_params().unwrap(), qxp_core::label::SlotParams::new(qxp_core::label::PROVISIONAL_SLOT_SETTINGS).unwrap());
    assert_eq!((old.witness_anchor_ms, old.witness_anchor_ms()), (None, 2 * 3_600_000));
    let client = Client::new(old.clone(), Box::new(Offline), None).unwrap();
    assert_eq!(client.slot_now(), 1_761_264_000_000 / 3_600_000);
    for bad in [
        ClientConfig { bucket_bits_small: 25, ..old.clone() },
        ClientConfig { rotation_window_ms: 3_600_000, ..old.clone() },
        ClientConfig { slot_ms: 0, ..old.clone() },
        ClientConfig { witness_anchor_ms: Some(3 * 3_600_000), ..old.clone() },
    ] {
        assert_eq!(
            Client::new(bad, Box::new(Offline), None).err(),
            Some(CoreError::Config(qxp_core::signedconfig::ConfigFault::Invalid))
        );
    }
    let mut json: serde_json::Value = serde_json::from_slice(&read("client-config.json")).unwrap();
    json["bucketBitsSmall"] = 256.into();
    assert!(serde_json::from_value::<ClientConfig>(json).is_err());
}

/// A state whose stored MLS epoch secrets have the wrong shape (CBOR
/// null) is refused as corrupted, without panic.
#[test]
fn a_state_with_a_wrong_shaped_storage_value_is_refused() {
    let refused = Client::new(config(), Box::new(Offline), Some(&read("alice-damaged.state"))).err();
    assert_eq!(refused, Some(CoreError::StateCorrupted));
}

#[test]
fn log_entries_and_heads_verify() {
    let data = json();
    let log_key = B64.decode(&config().log_key).unwrap();
    let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
    let mut token_keys = 0;
    for entry in data["logEntries"].as_array().unwrap() {
        let bytes = hexs(entry);
        let decoded = LogEntry::decode(&bytes).unwrap();
        assert_eq!(decoded.encode(), bytes, "canonical re-encoding");
        if let LogEntry::TokenKey { generation, .. } = decoded {
            assert_eq!(generation, 0);
            token_keys += 1;
        }
        tree.push(bytes).unwrap();
    }
    assert!(token_keys >= 4);
    let head = LogHead {
        tree_size: data["head"]["treeSize"].as_u64().unwrap(),
        root: hexs(&data["head"]["root"]).try_into().unwrap(),
        time_ms: data["head"]["timeMs"].as_u64().unwrap(),
        signature: hexs(&data["head"]["signature"]),
    };
    head.verify(&log_key).unwrap();
    assert_eq!(head.root, tree.root_at(head.tree_size).unwrap());
    // A modified head does not verify.
    let mut forged = head.clone();
    forged.time_ms += 1;
    assert!(forged.verify(&log_key).is_err());
}

#[test]
fn checkpoints_and_feed_roots_verify() {
    let data = json();
    let key = MlDsa65Public::from_bytes(&B64.decode(&config().checkpoint_key).unwrap()).unwrap();
    let body = hexs(&data["checkpoint"]["body"]);
    let cp = SignedCheckpoint::verify(&body, &key).unwrap();
    assert_eq!(cp.tree_size, data["checkpoint"]["treeSize"].as_u64().unwrap());
    assert_eq!(cp.encode().unwrap().to_vec(), body, "canonical re-encoding");
    let mut feed: ProofTree = ProofTree::new();
    for item in data["feedItems"].as_array().unwrap() {
        let label: [u8; 32] = hexs(&item["label"]).try_into().unwrap();
        feed.push(leaf_data(item["seq"].as_u64().unwrap(), &label, &hexs(&item["envelope"]))).unwrap();
    }
    assert_eq!(feed.root_at(cp.tree_size).unwrap(), cp.root);
    let mut tampered = body.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(SignedCheckpoint::verify(&tampered, &key).is_err());
}

#[test]
fn tokens_verify_under_their_logged_key() {
    let data = json();
    let config = config();
    let alice = client(&read("alice.state"));
    let mut checked = 0;
    for stored in &alice.state().tokens {
        let spki = data["logEntries"].as_array().unwrap().iter().find_map(|e| match LogEntry::decode(&hexs(e)).unwrap() {
            LogEntry::TokenKey { context, day, spki, .. } if context == stored.context && day == stored.day => Some(spki),
            _ => None,
        });
        let public = tokens::public_key_from_spki(&spki.unwrap()).unwrap();
        let key_id = tokens::token_key_id(&public).unwrap();
        let context = Context::from_code(stored.context).unwrap();
        let challenge = Challenge::new(&config.issuer, &config.origin, context, stored.day).unwrap();
        let parsed = tokens::parse(&stored.token).unwrap();
        tokens::verify(&public, &key_id, &challenge.digest(), &parsed).unwrap();
        checked += 1;
    }
    assert!(checked >= 4);
}

#[test]
fn envelopes_open() {
    // Sealed by the version-1 construction (`qxp/envelope/v1`, unchanged
    // since b99273e): key, label, payload and envelope pinned in
    // `envelope-v1.json`.
    let path = Path::new(DATA).join("envelope-v1.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let key: [u8; 32] = hexs(&v["key"]).try_into().unwrap();
    let label: [u8; 32] = hexs(&v["label"]).try_into().unwrap();
    let envelope = hexs(&v["envelope"]);
    assert_eq!(open_envelope(&key, &label, &envelope).unwrap(), hexs(&v["payload"]));
    assert!(open_envelope(&key, &[0u8; 32], &envelope).is_err(), "bound to its label");
}

// ---- formats (tests/data/p1, written by the code that introduced them) ----

const P1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p1");

/// Signed configuration, version 1 (file written by `signedconfig::sign`
/// when the format was introduced): still verifies, fields as written.
#[test]
fn signed_config_v1_fixture_verifies() {
    let bytes = std::fs::read(Path::new(P1).join("signed-config-v1.qxcf")).unwrap();
    let config = qxp_core::signedconfig::verify(&bytes).unwrap();
    assert_eq!((config.seq, config.expires_day), (1, 20_400));
    let json: serde_json::Value = serde_json::from_slice(&config.json).unwrap();
    assert_eq!(json["minWebVersion"], "1.0.0");
    assert_eq!(config.digest, qxp_core::signedconfig::digest(&bytes));
    // Expired since day 20 400: refused at that check, not at decoding.
    assert_eq!(config.check(None, 20_401), Err(qxp_core::signedconfig::ConfigFault::Expired));
}

/// Log entries added in (kinds 4 and 5), pinned bytes; earlier kinds
/// keep their encoding.
#[test]
fn p1_log_entries_have_pinned_encodings() {
    let config = LogEntry::SignedConfig { seq: 7, digest: [0xab; 32] };
    let mut expected = vec![4u8, 0, 0, 0, 0, 0, 0, 0, 7];
    expected.extend_from_slice(&[0xab; 32]);
    assert_eq!(config.encode(), expected);
    assert_eq!(LogEntry::decode(&expected).unwrap(), config);
    let release = LogEntry::WebRelease {
        version: "1.2.3".into(),
        manifest_sha256: [1; 32],
        slh_key_id: [2; 32],
    };
    let mut expected = vec![5u8, 5];
    expected.extend_from_slice(b"1.2.3");
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[2; 32]);
    assert_eq!(release.encode(), expected);
    assert_eq!(LogEntry::decode(&expected).unwrap(), release);
    // Hostile: wrong lengths, bad versions.
    assert!(LogEntry::decode(&expected[..expected.len() - 1]).is_err());
    let mut bad = expected.clone();
    bad[2] = b'x';
    assert!(LogEntry::decode(&bad).is_err());
    assert!(LogEntry::decode(&[4, 0, 0]).is_err());
}

/// App release entry (kind 6) and the updater state, version 1:
/// pinned bytes.
#[test]
fn app_release_entry_and_updater_state_have_pinned_encodings() {
    use qxp_core::release::{AppPlatform, ArtifactDigest};
    let entry = LogEntry::AppRelease {
        platform: AppPlatform::LinuxX86_64,
        version: "2.0.0".into(),
        size: 0x0102,
        sha512: ArtifactDigest([3; 64]),
        key_id: [4; 32],
    };
    let mut expected = vec![6u8, 1, 5];
    expected.extend_from_slice(b"2.0.0");
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2]);
    expected.extend_from_slice(&[3; 64]);
    expected.extend_from_slice(&[4; 32]);
    assert_eq!(entry.encode(), expected);
    assert_eq!(LogEntry::decode(&expected).unwrap(), entry);

    let stored = include_bytes!("data/v1/updater-state-v1.json");
    let state = qxp_core::update::UpdateState::decode(stored).unwrap();
    assert_eq!(
        (state.delegation_not_after_ms, state.seq, state.index_digest, state.log_size, state.log_root),
        (1_800_000_000_000, 5, [1; 32], 12, [2; 32])
    );
    assert_eq!(state.encode().unwrap(), stored.to_vec());
}

/// Release delegation (kind 11) and revocation (kind 12) entries:
/// pinned bytes, and the id and labels the
/// map derives from them, as Python's `hashlib` computes them. The
/// signatures here are patterns; signed ones are in the qxp-vectors
/// fixture.
#[test]
fn release_delegation_and_revocation_entries_have_pinned_encodings() {
    use qxp_core::release::Delegation;
    use qxp_core::sig::{SLHDSA_PK_LEN, SLHDSA_SIG_LEN};
    use qxp_core::translog::{release_delegation_digest, release_delegation_id, release_delegation_label, release_revocation_digest, release_revoked_label};
    let online_key: [u8; SLHDSA_PK_LEN] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let signature: Vec<u8> = (0..SLHDSA_SIG_LEN).map(|i| (i % 251) as u8).collect();
    let date = [1, 2, 3, 4, 5, 6, 7, 8];
    let delegation = Delegation { online_key, not_after_ms: 0x0102_0304_0506_0708, root_signature: signature.clone() };
    let mut expected = vec![11u8];
    expected.extend_from_slice(&online_key);
    expected.extend_from_slice(&date);
    expected.extend_from_slice(&signature);
    assert_eq!(expected.len(), 7_897);
    let entry = LogEntry::ReleaseDelegation { delegation: delegation.clone() };
    assert_eq!(entry.encode(), expected);
    assert_eq!(LogEntry::decode(&expected).unwrap(), entry);

    let revocation = LogEntry::ReleaseRevocation { id: [0xab; 32], not_before_ms: 0x0102_0304_0506_0708, root_signature: signature.clone() };
    let mut expected = vec![12u8];
    expected.extend_from_slice(&[0xab; 32]);
    expected.extend_from_slice(&date);
    expected.extend_from_slice(&signature);
    assert_eq!(expected.len(), 7_897);
    assert_eq!(revocation.encode(), expected);
    assert_eq!(LogEntry::decode(&expected).unwrap(), revocation);

    // hashlib.sha256 over the same bytes.
    let python = |h: &str| <[u8; 32]>::try_from(hex::decode(h).unwrap()).unwrap();
    let id = python("97f0273c63a78685317bc40018614b273f9d22989dd6270b9141c46b28f5f170");
    assert_eq!(release_delegation_id(&delegation), id);
    assert_eq!(*release_delegation_label(&id), python("f07fc17ea97b60bad708fe151105047719143fdedf880210f91290abcb56e943"));
    assert_eq!(*release_revoked_label(&id), python("dd7bd692b5dc1ed9a8dbd152769949d0e9c626fcf563a188384c715bb613e78b"));
    assert_eq!(release_delegation_digest(&delegation), python("e752069cf5896384d9fe33475bfe6a484a6cc4fcc68e2ec429c66631e6cb5042"));
    assert_eq!(release_revocation_digest(&revocation), python("5960f7cfb31ccdf4f35b7d039a99692af3b69c97d886a9a0bc672b8fcd207cde"));

    // Entries clients write are stored under a domain of their own.
    assert_eq!(*qxp_core::translog::kt_put_label(&[0xab; 32]), python("693cc4e11a2e147b1c06b980ea96214da26d74c68592e07243641cadc89dc325"));

    // Hostile: a byte short or more, and the next kind is no entry.
    let bytes = entry.encode();
    assert!(LogEntry::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut long = bytes.clone();
    long.push(0);
    assert!(LogEntry::decode(&long).is_err());
    let mut next = bytes.clone();
    next[0] = 13;
    assert!(LogEntry::decode(&next).is_err());
    let bytes = revocation.encode();
    assert!(LogEntry::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(LogEntry::decode(&bytes[1..]).is_err());
}

/// Safety-number QR payload, version 1.
#[test]
fn safety_qr_v1_decodes() {
    let text = "QXSN:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    assert_eq!(
        qxp_core::qr::decode(text).unwrap(),
        qxp_core::qr::QrPayload::SafetyNumber { version: 1, shower: [1; 32], scanner: [2; 32] }
    );
}

/// Replay records of a household authority device, version 1:
/// one key of device `sha256([9; 32])` certified in conversation `[1; 32]`
/// on day 20 400, the same device revoked that day.
#[test]
fn household_issuer_records_refuse_replays() {
    use qxp_core::household::enrol::{CertifyError, DeviceId, EnrolRefusal, GroupId, Issuer, KeyEntry, Payload};
    use qxp_core::household::group::Roster;
    let blob = hex::decode(
        "01018c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05010101010101010101010101010101010101010101010101010101010101\
         0101435a04f4eebae13d5f684ac705cb77009866b9fc0e4ddac53ad9f4677a450363b09f01000000b09f01018c0cc17a04942cc4f8e0fe0b302606d3108860c1\
         26428ba2ceeb5f9ed41c2b05b09f01",
    )
    .unwrap();
    let mut issuer = Issuer::from_records(&blob).unwrap();
    assert_eq!(issuer.records().unwrap(), blob, "written back to the same bytes");
    let mut other = blob.clone();
    other[0] = 2;
    assert!(Issuer::from_records(&other).is_err());
    let group = GroupId::from_bytes([1; 32]);
    issuer.hold(group, Roster::OneToOne, qxp_core::sig::IdentityKey::generate().unwrap());
    let replayed = Payload::KeyRequest(vec![KeyEntry { group_id: group, device_key: vec![7; 1312] }]);
    let other = DeviceId::of_key(&[8; 32]);
    assert_eq!(issuer.certify(other, &replayed, 20_401).err(), Some(CertifyError::Refused(EnrolRefusal::ReplayedKey)));
    assert_eq!(issuer.certify(DeviceId::of_key(&[9; 32]), &replayed, 20_401).err(), Some(CertifyError::Refused(EnrolRefusal::Revoked)));
}

/// Records of the delegated acceptances on an authority device, version 1:
/// capability `[0x11; 16]` of device `sha256([9; 32])`, two uses,
/// issued on day 20 400; its use 0 accepted into conversation `[1; 32]`
/// (1:1) by a leaf key hashing to `[5; 32]`.
#[test]
fn household_delegation_records_refuse_replays() {
    use qxp_core::household::delegate::{CapabilityId, Delegation, Delegator, UseEntry};
    use qxp_core::household::enrol::{DeviceId, EnrolRefusal, GroupId};
    use qxp_core::household::group::Roster;
    let blob = hex::decode(
        "0101111111111111111111111111111111118c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b0502ce9f01b09f0101000001111111\
         11111111111111111111111111008c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05010101010101010101010101010101010101\
         0101010101010101010101010101010505050505050505050505050505050505050505050505050505050505050505b09f0100",
    )
    .unwrap();
    let mut delegator = Delegator::from_records(&blob).unwrap();
    assert_eq!(delegator.records().unwrap(), blob);
    let ik = qxp_core::sig::IdentityKey::generate().unwrap();
    let held = delegator.hold_all(&ik).unwrap();
    assert_eq!((held.len(), held[0].0, held[0].1), (1, GroupId::from_bytes([1; 32]), Roster::OneToOne));
    let device = DeviceId::of_key(&[9; 32]);
    let replayed = UseEntry {
        capability: CapabilityId::from_bytes([0x11; 16]),
        index: 0,
        group_id: GroupId::from_bytes([1; 32]),
        roster: Roster::OneToOne,
        device_key: vec![7; 1312],
        credential: vec![0; qxp_core::household::cert::MEMBER_CREDENTIAL_LEN],
    };
    let outcome = delegator.record_use(&ik, device, &Delegation::Used(vec![replayed]), 20_401).unwrap();
    assert_eq!(outcome.refused[0].2, EnrolRefusal::ReplayedUse);
    assert_eq!(delegator.revoke_device(device, 20_401), vec![(GroupId::from_bytes([1; 32]), [5; 32])]);
}

/// Accounts of real clients on the real planes (`alice*.state`,
/// `carol-split-view.state`), attachments sealed by `seal_file`, and the
/// content and stores written by [`new_format_fixture`].
const P2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p2");

/// SHA-256 of every file of `tests/data/p2`. The generator never
/// overwrites a file; a changed digest means a fixture was rewritten, and
/// committed bytes are what these tests exist to keep.
const P2_DIGESTS: &[(&str, &str)] = &[
    ("alice-key-changed.state", "d4f59753d0c554da7f6a9799ddb5abcfe0cb80978809ee62d4ae9e595df08015"),
    ("alice-notify.state", "04c4164021fb7168c703593671a4ea5a98d76dd2c66c6514a990029a3dcd22cb"),
    ("alice-profile.state", "9e15944a6ebf40bd4dfcc245a31fa596a50a57015f84b3c5775e95fae64192dd"),
    ("alice-receipts.state", "d2fb1af5dee6fa2908d263cfd136eff3efe47487511dea1a8980bcdf73c63784"),
    ("alice-settings.state", "3a140fe119c92b56794e2bbdb8fc6efd938b2cd140241e156104f153b9b7fdc5"),
    ("alice.messages", "3d91871e08ce687bdab5b5356e2a5f06a90a905cba5b032ab0aacb59589109b4"),
    ("alice.state", "fd8180f59e4a518dc26b36d06cd40bea9e3c4cb01ba9dfce3a7592ccde26b837"),
    ("app-attachment.bin", "e7e53963b3dc21554ac1536efbff6efa1b7e7070a48f4ebddf4ec16c4b5f6a52"),
    ("app-edit.bin", "8c0a2e45c988ede9e0839458578ad4a30e993a8b4597e538506f78cc0a7d462b"),
    ("app-expiry.bin", "1ca2aa04b3665c242c41e9f7a7b262714617c5c4782563ff13892f1b964bf431"),
    ("app-profile.bin", "4248f49ea9ffcac8b11df5224f8f8284ea75a2efa216f31f5cf717a6bba43a26"),
    ("app-reaction.bin", "b7a26d2a3d8fc11374e4a9c1242134a9d60825bb10af2f8a49ace146bf9cd2cd"),
    ("app-receipt-both.bin", "d6248a862bdbae51681432855ee482735d7cae2a74878154d537bcaa0a262000"),
    ("app-receipt-delivered.bin", "0cb2c7695ef88a352ae4bb55678d1ee1e4a2935e82f293bb176b1490637475c3"),
    ("app-receipt-read.bin", "c969b7466304c76384a8da7be4541c0e21d3e4d61654e14df11f61e01d6df42e"),
    ("app-reply.bin", "5e6f395f40adcd16417c064734e7f89086f45cd12f82e641cdf23f4e673a3101"),
    ("app-text-accepts-none.bin", "5d56fc272d8e3f07695e6b6ff482d68fae6f0c6af74d45b3ad1ef6348e58256a"),
    ("app-text-accepts-unknown.bin", "dfda857eb211e3bb1af94f7c6bca708a1f84278499c968edaa34f2bfab8dd484"),
    ("app-text-accepts.bin", "def5617df89af17f4459ccb2fd9cc6ca52f11795befbcfd77b3ad1965928b5ea"),
    ("app-text-receipt-accepts.bin", "3cbd71069d0daa45621faf2362e3f2f5887ca599c39442681caeef10f629d96f"),
    ("app-text-receipt.bin", "8970e8bbb4bfb3d41c5bbe4dd8b3b9ed115ca69b8bf69d29a132ac59f23ae60b"),
    ("app-text.bin", "807a8cd2bae23d17c10a395f6ffa8b68cbdc02f1b545ad742f8e34c1e746990a"),
    ("app-unknown.bin", "0003660434270287146bfe6baa2b6b8c8009ef00e21c41c3d2e3c950e204647b"),
    ("attachment-chunk-r1-0.bin", "ff823504a4ffbf85146a280de2b0ed4e7c6ea8c588a41b5700cc93555d968b93"),
    ("attachment-chunk-r1-1.bin", "dd4e984e5e6af25d789d7b848f61aafd1487ba51d0d20f625ac6306282adcd94"),
    ("attachment-manifest-voice.bin", "bc1b02d94ce920d81badf833b77639f20fa67afdfa814c3fbb74ba777cd90dc2"),
    ("attachment-manifest.bin", "4771ca1f51caf98783f36c2623aa494016afcc64cab8b607c580c353fb44a866"),
    ("attachments.messages", "b9f3ad08ea94b235f9c977eaa04ee94ed8d3b2bb5f2b16fd8643c23a5db35759"),
    ("carol-split-view.state", "df2832a168e81d76122676bdd19654964c623109997b47d84ac638d87338cca2"),
    ("client-config.json", "bac2b27046e5947c4602d6a2210bdf0928dfd3ddfa12ade6ec44822f4c83a168"),
    ("edits-reactions.messages", "cbf6f2fee076add76de9fedf6f7b4da6d8e1667638615faaf53c1f01e6b41450"),
    ("expiry.messages", "51e32e45dbf1837f747e451eadbf97df80e269f144c4b3d0914437af67a9f538"),
    ("replies.messages", "84ffa0828e2bcf9c012b9317429a65e8bcb853c4e8d7f4821f936510eb35e92a"),
    ("tombstone.messages", "d5e7c625f34b619332521fb5b0379ab8b7bc7eda65af9dccf9eda4803c2b5ada"),
    ("transfer-download.bin", "5382ec0fc9ab233ce64fcf3a78bc3f95bf8622a291b09b150681c30c29db37d9"),
    ("transfer-upload.bin", "7bcd9b4134e77ca37022602cf0d0d18d6b9139e7ab0ce33f73fda1434e6d3250"),
];

/// Texts of the conversation of `alice.state` (from me, text).
fn alice_texts() -> Vec<(bool, String)> {
    let mut expected: Vec<(bool, String)> = Vec::new();
    for i in 1..=10 {
        expected.push((true, format!("alice {i:02}")));
        expected.push((false, format!("bob {i:02}")));
    }
    expected.push((false, "after the gap".into()));
    expected.push((true, "held by send shaping".into()));
    expected
}

fn texts_of(client: &Client, contact: &str) -> Vec<(bool, String)> {
    client.messages(contact).iter().map(|m| (m.from_me(), m.text().unwrap().to_owned())).collect()
}

fn p2(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(P2).join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn p2_client(name: &str) -> Client {
    p2_client_from(&p2(name), name)
}

fn p2_client_from(blob: &[u8], what: &str) -> Client {
    let config = witnessed(serde_json::from_slice(&p2("client-config.json")).unwrap());
    Client::new(config, Box::new(Offline), Some(blob)).unwrap_or_else(|e| panic!("{what}: {e:?}"))
}

#[test]
fn p2_fixtures_are_the_committed_bytes() {
    use sha2::{Digest, Sha256};
    let mut names: Vec<String> = std::fs::read_dir(P2)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let pinned: Vec<&str> = P2_DIGESTS.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, pinned, "files of tests/data/p2 and pinned digests differ");
    for (name, digest) in P2_DIGESTS {
        assert_eq!(hex::encode(Sha256::digest(p2(name))), *digest, "fixture {name} was rewritten");
    }
}

/// The split view alarm stays raised across a restart until acknowledged.
#[test]
fn the_split_view_alarm_stays_raised_across_a_restart() {
    let mut carol = p2_client("carol-split-view.state");
    assert!(carol.feed_split_view());
    assert_eq!(carol.contacts().len(), 1);
    carol.acknowledge_feed_split_view();
    assert!(!carol.feed_split_view());
    assert!(!p2_client_from(&carol.export_state().unwrap(), "re-exported carol").feed_split_view());
}

/// Received messages carry the contact's leaf and the hash of its contact
/// key; ours are from `Me`.
fn assert_authors(client: &Client, contact: &str) {
    let peer = client.contacts().into_iter().find(|c| c.id == contact).unwrap().peer_ik;
    let key = ContactKeyId::from_bytes(qxp_core::kdf::sha256(&[peer.as_slice()]));
    let messages = client.messages(contact);
    let leaves: std::collections::BTreeSet<u32> = messages
        .iter()
        .map(|m| match m.author {
            Author::Me => {
                assert!(m.from_me());
                u32::MAX
            }
            Author::Peer { leaf, contact_key } => {
                assert_eq!(contact_key, key);
                leaf
            }
        })
        .filter(|l| *l != u32::MAX)
        .collect();
    assert_eq!(leaves.len(), 1, "one peer leaf in a one-to-one conversation: {leaves:?}");
    assert!(leaves.iter().all(|l| *l <= 1));
}

/// A fixture, written by the test that reads it when
/// `QXP_WRITE_P2_FIXTURES` is set and the file is missing; never
/// rewritten. Its SHA-256 is pinned in [`P2_DIGESTS`].
fn new_format_fixture(name: &str, bytes: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    let path = Path::new(P2).join(name);
    if !path.exists() && std::env::var_os("QXP_WRITE_P2_FIXTURES").is_some() {
        std::fs::write(&path, bytes()).unwrap();
    }
    p2(name)
}

/// One contact and its conversation: twenty texts and the one after a
/// withheld item, a text held by send shaping, an open invitation, a
/// group after one self update. The messages are in the message store.
#[test]
fn client_state_and_message_store_fixtures_decode() {
    let state = p2("alice.state");
    let store = p2("alice.messages");
    assert_eq!((&state[..4], u16::from_be_bytes([state[4], state[5]])), (STATE_MAGIC.as_slice(), STATE_BLOB_VERSION));
    assert_eq!((&store[..4], u16::from_be_bytes([store[4], store[5]])), (STORE_MAGIC.as_slice(), 1));

    let mut alice = p2_client_from(&state, "alice.state");
    assert_eq!(alice.export_state().unwrap(), state, "round trip");
    assert_eq!(alice.state().login.as_deref(), Some("alice"));
    let bob = &alice.state().contacts[0];
    assert_eq!((alice.state().contacts.len(), bob.display_name.as_str(), &bob.state), (1, "Bob", &ContactState::Active));
    let contact = bob.id.clone();
    assert!(alice.messages(&contact).is_empty());
    alice.import_message_store(&store).unwrap();
    assert_eq!(texts_of(&alice, &contact), alice_texts());
    assert_authors(&alice, &contact);
    let messages = alice.messages(&contact);
    assert!(messages.iter().filter(|m| m.from_me()).take(10).all(|m| m.seq.is_some()));
    assert_eq!(messages.last().unwrap().status, MessageStatus::Pending);
    // The held text waits unencrypted under its message id.
    let state = alice.state();
    assert!(state.pending.is_empty());
    let held = &state.ext.held;
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].contact_id.as_str(), &held[0].msg_id), (contact.as_str(), messages.last().unwrap().id.as_bytes()));
    assert_eq!(state.invites.iter().filter(|i| !i.used).count(), 1);
    let group = &state.groups[0];
    assert_eq!((group.contact_id.as_str(), group.epoch, group.msgs_since_update), (contact.as_str(), 2, 1));
    assert_eq!(group.epochs.iter().map(|e| e.keys.epoch).collect::<Vec<_>>(), [2]);
    assert!(state.ext.counter_gaps.is_empty() && !state.ext.feed_split_view);
    assert!(state.ext.log.size() > 0 && !state.tokens.is_empty());

    let page = alice
        .message_page(ConversationId::from_text(&contact).unwrap(), Some(messages[20].id), 3)
        .unwrap();
    assert_eq!(page.iter().map(|m| m.text().unwrap()).collect::<Vec<_>>(), ["bob 09", "alice 10", "bob 10"]);
    assert_eq!(alice.message_page(ConversationId::from_text(&contact).unwrap(), None, 1).unwrap().len(), 1);
    assert!(alice.message_page(ConversationId::from_text(&contact).unwrap(), None, 0).is_err());
    assert!(alice.message_page(ConversationId::from_text(&contact).unwrap(), None, PAGE_RECORDS + 1).is_err());

    // Hostile stores are refused whole: nothing half-loaded.
    let state = p2("alice.state");
    let mut fresh = p2_client_from(&state, "alice.state");
    let mut future = store.clone();
    future[5] = 7;
    for bad in [future, store[..store.len() - 1].to_vec(), [store.as_slice(), &[0]].concat(), Vec::new()] {
        assert!(fresh.import_message_store(&bad).is_err());
    }
    assert!(fresh.messages(&contact).is_empty());
}

/// A state written before `key_approvals`, whose only contact is marked
/// changed (`alice.state` with that mark, as the code of that time wrote
/// it). It does not say whether the contact had been verified: it counts
/// as verified, and asks. One without the mark opens as before.
#[test]
fn a_state_without_key_approvals_asks_for_the_contacts_marked_changed() {
    let state = p2("alice-key-changed.state");
    let mut alice = p2_client_from(&state, "alice-key-changed.state");
    assert_eq!(alice.export_state().unwrap(), state, "round trip");
    let contact = alice.contacts()[0].id.clone();
    let key = alice.unconfirmed_key(&contact).expect("asks");
    // Set not verified again: still asks, now from the new record.
    alice.set_verified(&contact, None).unwrap();
    let mut again = p2_client_from(&alice.export_state().unwrap(), "written again");
    assert_eq!(again.unconfirmed_key(&contact), Some(key));
    again.confirm_key(&contact, &key).unwrap();
    let confirmed = p2_client_from(&again.export_state().unwrap(), "confirmed");
    assert_eq!((confirmed.unconfirmed_key(&contact), confirmed.key_changed(&contact)), (None, true));

    let mut unmarked = p2_client("alice.state");
    assert_eq!(unmarked.unconfirmed_key(&contact), None);
    unmarked.set_verified(&contact, None).unwrap();
    assert_eq!(unmarked.unconfirmed_key(&contact), None);
}

/// An own text waits unencrypted for the next self update; its
/// disappearing timer ran out while the device was off. Once the store is
/// loaded, the text is erased, and nothing is left that could send it.
#[test]
fn a_held_text_whose_timer_ran_out_is_erased_at_import_and_never_sent() {
    use qxp_core::client::message_store::{decode_pages, encode_pages};
    use qxp_core::client::ClientEvent;
    let state = p2("alice.state");
    let mut pages = decode_pages(&p2("alice.messages")).unwrap();
    let held = pages.iter_mut().flat_map(|p| p.records.iter_mut()).filter(|r| r.status == MessageStatus::Pending).last().unwrap();
    let id = held.id;
    held.expires_at_ms = Some(Offline.now_ms() - 1);
    let store = encode_pages(&pages).unwrap();

    let mut alice = p2_client_from(&state, "alice.state");
    let contact = alice.contacts()[0].id.clone();
    assert_eq!(alice.state().ext.held.iter().map(|h| h.msg_id).collect::<Vec<_>>(), [*id.as_bytes()]);
    alice.import_message_store(&store).unwrap();
    assert!(alice.state().ext.held.is_empty(), "an expired text is held to be sent");
    assert!(alice.state().pending.is_empty());
    assert!(alice.messages(&contact).iter().all(|m| m.id != id));
    let expired = alice.drain_events().into_iter().filter(|e| matches!(e, ClientEvent::MessageExpired { message_id, .. } if *message_id == id.to_text())).count();
    assert_eq!(expired, 1);
    // Exported and read again: nothing comes back.
    let again = p2_client_from(&alice.export_state().unwrap(), "re-exported");
    assert!(again.state().ext.held.is_empty() && again.state().pending.is_empty());
}

/// Settings live in the JSON extension of the state blob: a blob without
/// them loads with the defaults, except read receipts, which were off for
/// every account when it was written; one written with them keeps every
/// value. Only a new account starts with read receipts on.
#[test]
fn settings_fixture_decodes_and_states_without_them_get_defaults() {
    use qxp_core::model::{
        AutoDownload, ConversationSettings, DeviceSettings, ExpiryTimer, NotifyContent, PrivacyProfile, Settings,
    };
    let mut before = p2_client("alice.state");
    let conversation = ConversationId::from_text(&before.contacts()[0].id).unwrap();
    assert_eq!(before.settings(), Settings { read_receipts: false, ..Settings::default() });
    let config = witnessed(serde_json::from_slice(&p2("client-config.json")).unwrap());
    assert!(Client::new(config, Box::new(Offline), None).unwrap().settings().read_receipts, "a new account");
    // Standard as saved while its read receipts were off by default, never
    // changed by the user: it stays off.
    let kept = p2_client_from(&before.export_state().unwrap(), "Standard, receipts off");
    assert_eq!(kept.settings(), before.settings());
    assert_eq!(before.device_settings(), DeviceSettings::default());
    assert_eq!(before.conversation_settings(conversation).unwrap(), ConversationSettings::default());

    let muted = ConversationSettings { typing: false, muted_until_ms: Some(1_761_300_000_000), ..ConversationSettings::default() };
    let blob = new_format_fixture("alice-settings.state", || {
        let mut s = before.apply_privacy_profile(PrivacyProfile::Maximum);
        s.read_receipts = true;
        before.set_settings(s);
        before
            .set_device_settings(DeviceSettings { notifications_enabled: true, media_cache_mb: 2_048, do_not_disturb_until_ms: None })
            .unwrap();
        before.set_conversation_settings(conversation, muted).unwrap();
        before.export_state().unwrap()
    });
    let mut alice = p2_client_from(&blob, "alice-settings.state");
    let settings = alice.settings();
    assert_eq!(settings.profile, PrivacyProfile::Maximum);
    assert!(settings.read_receipts, "a switch changed after the profile is kept");
    assert!(!settings.typing);
    assert_eq!(settings.default_timer, ExpiryTimer::Day1);
    assert_eq!(settings.auto_download, AutoDownload::Never);
    assert_eq!(settings.notify, NotifyContent::Off);
    assert_eq!(
        alice.device_settings(),
        DeviceSettings { notifications_enabled: true, media_cache_mb: 2_048, do_not_disturb_until_ms: None }
    );
    assert_eq!(alice.conversation_settings(conversation).unwrap(), muted);
    assert_eq!(p2_client_from(&alice.export_state().unwrap(), "re-exported").settings(), settings, "round trip");

    // Refusals change nothing.
    for mb in [0, 127, 16_385, u32::MAX] {
        let bad = DeviceSettings { media_cache_mb: mb, ..DeviceSettings::default() };
        assert!(matches!(alice.set_device_settings(bad), Err(CoreError::Invalid)), "{mb}");
    }
    assert_eq!(alice.device_settings().media_cache_mb, 2_048);
    let stranger = ConversationId::from_bytes([0xee; 16]);
    assert!(matches!(alice.conversation_settings(stranger), Err(CoreError::NotFound)));
    assert!(matches!(alice.set_conversation_settings(stranger, muted), Err(CoreError::NotFound)));
    assert_eq!(alice.state().ext.conversation_settings.len(), 1);

    // Back to the defaults: no entry left; a removed contact takes its entry.
    alice.set_conversation_settings(conversation, ConversationSettings::default()).unwrap();
    assert!(alice.state().ext.conversation_settings.is_empty());
    alice.set_conversation_settings(conversation, muted).unwrap();
    alice.remove_contact(&conversation.to_text()).unwrap();
    assert!(alice.state().ext.conversation_settings.is_empty());

    assert_eq!(alice.apply_privacy_profile(PrivacyProfile::Standard), Settings::default());
}

/// Read receipts live in the JSON extension too: a blob without them has
/// none, one written with a receipt waiting keeps it.
#[test]
fn read_receipt_state_fixture_decodes() {
    use qxp_core::client::state::DueReceipt;
    use qxp_core::model::{MessageId, Seq};
    let mut before = p2_client("alice.state");
    before.import_message_store(&p2("alice.messages")).unwrap();
    assert!(before.state().ext.receipts.is_empty());
    let contact = before.contacts()[0].id.clone();
    let conversation = ConversationId::from_text(&contact).unwrap();
    let messages = before.messages(&contact);
    let last_peer = messages.iter().rfind(|m| !m.from_me()).unwrap().clone();
    let own = messages.iter().find(|m| m.from_me()).unwrap().id;

    // Receipts off (as saved before they were on by default): reading
    // schedules nothing.
    before.mark_read(conversation, last_peer.id).unwrap();
    assert!(before.state().ext.receipts.is_empty());
    assert!(matches!(before.mark_read(conversation, own), Err(CoreError::Invalid)));
    assert!(matches!(before.mark_read(conversation, MessageId::from_bytes([7; 16])), Err(CoreError::NotFound)));
    assert!(matches!(before.mark_read(ConversationId::from_bytes([7; 16]), last_peer.id), Err(CoreError::NotFound)));

    let blob = new_format_fixture("alice-receipts.state", || {
        let mut s = before.settings();
        s.read_receipts = true;
        before.set_settings(s);
        before.mark_read(conversation, last_peer.id).unwrap();
        before.export_state().unwrap()
    });
    let mut alice = p2_client_from(&blob, "alice-receipts.state");
    alice.import_message_store(&p2("alice.messages")).unwrap();
    assert!(alice.settings().read_receipts);
    let entry = &alice.state().ext.receipts[0];
    assert_eq!((entry.conversation, entry.peer_read, entry.sent), (conversation, None, None));
    let due: DueReceipt = entry.due.unwrap();
    assert_eq!((due.up_to, due.seq), (last_peer.id, last_peer.seq.unwrap()));
    let now = 1_761_264_000_000;
    assert!((now + 1_000..=now + 5_000).contains(&due.at_ms), "{}", due.at_ms);

    // Reading an older message again changes nothing; turning receipts
    // off drops the waiting one.
    let older = messages.iter().find(|m| !m.from_me()).unwrap().id;
    alice.mark_read(conversation, older).unwrap();
    assert_eq!(alice.state().ext.receipts[0].due, Some(due));
    assert!(due.seq > Seq(0));
    let mut s = alice.settings();
    s.read_receipts = false;
    alice.set_settings(s);
    assert_eq!(alice.state().ext.receipts[0].due, None);
    assert!(alice.message_views(&alice.messages(&contact)).iter().all(|v| v.status != qxp_core::model::MessageState::Read));
}

/// Notification settings and the unread position live in the JSON
/// extension: a blob without them loads with the defaults and nothing
/// unread; one written with them keeps them.
#[test]
fn notification_state_fixture_decodes() {
    use qxp_core::model::{ConversationSettings, DeviceSettings, NotifyDetail, UnreadCount};
    let mut before = p2_client("alice.state");
    before.import_message_store(&p2("alice.messages")).unwrap();
    let contact = before.contacts()[0].id.clone();
    let conversation = ConversationId::from_text(&contact).unwrap();
    let messages = before.messages(&contact);
    let peer: Vec<_> = messages.iter().filter(|m| !m.from_me()).collect();
    assert!(peer.len() > 3);
    assert_eq!(before.conversation_settings(conversation).unwrap().notify_detail, NotifyDetail::Hidden);
    assert_eq!(before.device_settings().do_not_disturb_until_ms, None);
    // No unread position yet: nothing counts as unread.
    assert_eq!(before.unread_counts(), [UnreadCount { conversation, unread: 0 }]);
    assert!(before.state().ext.seen.is_empty());

    let detail = ConversationSettings { notify_detail: NotifyDetail::SenderAndText, ..ConversationSettings::default() };
    let quiet = DeviceSettings { notifications_enabled: true, do_not_disturb_until_ms: Some(1_761_350_000_000), ..DeviceSettings::default() };
    let read_to = peer[peer.len() - 3];
    let blob = new_format_fixture("alice-notify.state", || {
        before.set_conversation_settings(conversation, detail).unwrap();
        before.set_device_settings(quiet).unwrap();
        before.mark_read(conversation, read_to.id).unwrap();
        before.export_state().unwrap()
    });
    let mut alice = p2_client_from(&blob, "alice-notify.state");
    alice.import_message_store(&p2("alice.messages")).unwrap();
    assert_eq!(alice.conversation_settings(conversation).unwrap(), detail);
    assert_eq!(alice.device_settings(), quiet);
    assert_eq!(alice.state().ext.seen, [(conversation, read_to.seq.unwrap())]);
    assert_eq!(alice.unread_count(conversation).unwrap(), 2, "the two after the one read");

    // Reading an older message changes nothing; the newest clears it.
    alice.mark_read(conversation, peer[0].id).unwrap();
    assert_eq!(alice.unread_count(conversation).unwrap(), 2);
    alice.mark_read(conversation, peer[peer.len() - 1].id).unwrap();
    assert_eq!(alice.unread_counts(), [UnreadCount { conversation, unread: 0 }]);
    assert!(matches!(alice.unread_count(ConversationId::from_bytes([0xee; 16])), Err(CoreError::NotFound)));
    alice.remove_contact(&contact).unwrap();
    assert!(alice.state().ext.seen.is_empty() && alice.unread_counts().is_empty());
}

/// `AppMessage` schema 2: a text, and a content type no client knows yet.
#[test]
fn app_message_fixtures_decode() {
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, MessageId};
    use qxp_core::proto::{self, AppMessage};
    let greeting = qxp_core::model::Text {
        body: "Bonjour, ça va ? \u{1f44b}".into(),
        format: qxp_core::model::TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: Vec::new(),
        everyone: false,
        flags: Default::default(),
    };
    let text = new_format_fixture("app-text.bin", || {
        let app = content::app_message(
            ContentType::Text,
            content::TEXT_SCHEMA_RICH,
            content::text_body(&greeting),
            &MessageId::from_bytes([0x21; 16]),
            1_761_264_000_000,
            Some(proto::FeedHead { feed_id: 1, epoch: 20_390, tree_size: 1_234, root: vec![0x22; 32] }),
            Some(proto::LogHeadMsg { tree_size: 57, root: vec![0x33; 32] }),
        );
        proto::encode(&app)
    });
    let unknown = new_format_fixture("app-unknown.bin", || {
        proto::encode(&AppMessage {
            schema: proto::APP_SCHEMA,
            msg_id: vec![0x23; 16],
            sent_at_ms: 1_761_264_000_001,
            body: vec![0x99; 40],
            content_code: 99,
            content_schema: 3,
            ..AppMessage::default()
        })
    });
    let decoded = content::decode_unnamed(&text).unwrap();
    assert_eq!(decoded.msg_id, qxp_core::model::SentId::from_bytes([0x21; 16]));
    assert_eq!(decoded.sent_at_ms, 1_761_264_000_000);
    assert_eq!(decoded.feed_head.unwrap().tree_size, 1_234);
    assert_eq!(decoded.body, Body::Content(AppContent::Text(greeting)));
    let app: AppMessage = proto::decode(&text).unwrap();
    assert_eq!((app.schema, app.content_code, app.content_schema), (1, 1, 1));
    assert_eq!(
        content::decode_unnamed(&unknown).unwrap().body,
        Body::Content(AppContent::Unsupported { content_type: 99, schema: 3 })
    );
}

/// Replies: a text body of schema 1 inside an `AppMessage`, and message
/// store records that answer a message (the page layout of store version
/// 1 already had the fields; this pins their bytes).
#[test]
fn reply_fixtures_decode() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, MessageId, MessageRecord, StoredContent, Text, TextFormat};
    use qxp_core::proto;
    let root = MessageId::from_bytes([0x31; 16]);
    let answered = MessageId::from_bytes([0x32; 16]);
    let reply = Text { body: "Oui, à 18 h.".into(), format: TextFormat::Plain, reply_to: Some(answered), thread_root: Some(root), mentions: Vec::new(), everyone: false, flags: Default::default() };
    let wire = new_format_fixture("app-reply.bin", || {
        proto::encode(&content::app_message(
            ContentType::Text,
            content::TEXT_SCHEMA_RICH,
            content::text_body(&reply),
            &MessageId::from_bytes([0x33; 16]),
            1_761_264_000_003,
            None,
            None,
        ))
    });
    let app: proto::AppMessage = proto::decode(&wire).unwrap();
    assert_eq!((app.schema, app.content_code, app.content_schema), (1, 1, 1));
    assert_eq!(content::decode_unnamed(&wire).unwrap().body, Body::Content(AppContent::Text(reply.clone())));

    let conversation = ConversationId::from_bytes([0x34; 16]);
    let record = |id: u8, author: Author, body: &str, reply_to: Option<MessageId>, thread_root: Option<MessageId>| MessageRecord {
        id: MessageId::from_bytes([id; 16]),
        conversation,
        author,
        content: StoredContent::Text { body: body.into(), format: TextFormat::Plain, reply_to, thread_root, mentions: Vec::new(), everyone: false },
        sent_at_ms: 1_761_264_000_000 + u64::from(id),
        seq: Some(qxp_core::model::Seq(u64::from(id))),
        status: MessageStatus::Received,
        committed_at_ms: None,
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras: qxp_core::model::RecordExtras::default(),
    };
    let peer = Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([0x35; 32]) };
    let pages = vec![MessagePage {
        conversation,
        index: 0,
        records: vec![
            record(0x31, Author::Me, "On se voit ?", None, None),
            record(0x32, peer, "Quand ?", Some(root), Some(root)),
            record(0x33, Author::Me, "Oui, à 18 h.", Some(answered), Some(root)),
        ],
    }];
    let store = new_format_fixture("replies.messages", || encode_pages(&pages).unwrap());
    assert_eq!(decode_pages(&store).unwrap(), pages);
    let thread: Vec<MessageId> = pages[0].records.iter().map(MessageRecord::thread).collect();
    assert_eq!(thread, [root, root, root]);
}

/// Edits and reactions: their bodies inside an `AppMessage`, and a message
/// store page carrying them with the checkpoint times. The store
/// fixtures without them load as records without edits, reactions or
/// checkpoint time, and are written back to the same bytes.
#[test]
fn edit_reaction_and_message_store_fixtures_decode() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage, STORE_VERSION};
    use qxp_core::content::{self, Body};
    use qxp_core::model::{
        AppContent, ContentType, Edit, EditRecord, Emoji, MessageId, MessageRecord, Reaction, ReactionRecord, Seq,
        StoredContent, TextFormat,
    };
    use qxp_core::proto;
    let target = MessageId::from_bytes([0x41; 16]);
    let edit = Edit { target, body: "On se voit à 19 h, pas 18 h.".into() };
    let thumbs = Emoji::parse("\u{1f44d}\u{1f3fd}").unwrap();
    let reaction = Reaction { target, emoji: thumbs.clone(), add: true };
    let edit_wire = new_format_fixture("app-edit.bin", || {
        proto::encode(&content::app_message(ContentType::Edit, 1, content::edit_body(&edit), &MessageId::from_bytes([0x42; 16]), 1_761_264_000_004, None, None))
    });
    let reaction_wire = new_format_fixture("app-reaction.bin", || {
        proto::encode(&content::app_message(ContentType::Reaction, 1, content::reaction_body(&reaction), &MessageId::from_bytes([0x43; 16]), 1_761_264_000_005, None, None))
    });
    for (wire, code, expected) in [(&edit_wire, 2, AppContent::Edit(edit.clone())), (&reaction_wire, 4, AppContent::Reaction(reaction.clone()))] {
        let app: proto::AppMessage = proto::decode(wire).unwrap();
        assert_eq!((app.schema, app.content_code, app.content_schema), (1, code, 1));
        assert_eq!(content::decode_unnamed(wire).unwrap().body, Body::Content(expected));
    }

    let conversation = ConversationId::from_bytes([0x44; 16]);
    let peer = Author::Peer { leaf: 1, contact_key: ContactKeyId::from_bytes([0x45; 32]) };
    let t0 = 1_761_264_000_000;
    let text = |body: &str| StoredContent::Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false };
    let pages = vec![MessagePage {
        conversation,
        index: 0,
        records: vec![
            MessageRecord {
                id: target,
                conversation,
                author: Author::Me,
                content: text("On se voit à 18 h."),
                sent_at_ms: t0,
                seq: Some(Seq(10)),
                status: MessageStatus::Included,
                committed_at_ms: Some(t0 + 2_000),
                edits: vec![EditRecord {
                    id: MessageId::from_bytes([0x42; 16]),
                    body: edit.body.clone(),
                    sent_at_ms: t0 + 60_000,
                    seq: Some(Seq(12)),
                    committed_at_ms: Some(t0 + 62_000),
                }],
                reactions: vec![
                    ReactionRecord { author: peer, emoji: thumbs.clone() },
                    ReactionRecord { author: Author::Me, emoji: thumbs },
                ],
                expires_at_ms: None,
                extras: qxp_core::model::RecordExtras::default(),
            },
            MessageRecord {
                id: MessageId::from_bytes([0x46; 16]),
                conversation,
                author: peer,
                content: text("Parfait"),
                sent_at_ms: t0 + 70_000,
                seq: Some(Seq(13)),
                status: MessageStatus::Received,
                committed_at_ms: Some(t0 + 71_000),
                edits: Vec::new(),
                reactions: vec![ReactionRecord { author: Author::Me, emoji: Emoji::parse("\u{2764}\u{fe0f}").unwrap() }],
                expires_at_ms: None,
                extras: qxp_core::model::RecordExtras::default(),
            },
        ],
    }];
    let store = new_format_fixture("edits-reactions.messages", || encode_pages(&pages).unwrap());
    assert_eq!((&store[..4], u16::from_be_bytes([store[4], store[5]])), (STORE_MAGIC.as_slice(), STORE_VERSION));
    assert_eq!(encode_pages(&pages).unwrap(), store);
    assert_eq!(decode_pages(&store).unwrap(), pages);
    assert_eq!(pages[0].records[0].text(), Some(edit.body.as_str()));

    // Pages without edits or reactions read whole, nothing invented, and
    // are written back to the same bytes.
    for name in ["alice.messages", "replies.messages"] {
        let old = p2(name);
        let pages = decode_pages(&old).unwrap();
        assert!(pages.iter().flat_map(|p| &p.records).all(|r| r.committed_at_ms.is_none() && r.edits.is_empty() && r.reactions.is_empty()));
        assert_eq!(encode_pages(&pages).unwrap(), old, "{name}");
    }
}

/// Receipts of body schema 2 (delivered, read, both); body schema 1
/// is refused.
#[test]
fn receipt_fixtures_decode() {
    use qxp_core::content::{self, Body, RECEIPT_SCHEMA};
    use qxp_core::model::{AppContent, ContentType, MessageId, Receipt};
    use qxp_core::proto;
    let up_to = MessageId::from_bytes([0x61; 16]);

    let delivered = MessageId::from_bytes([0x63; 16]);
    for (name, receipt, len) in [
        ("app-receipt-delivered.bin", Receipt { delivered: Some(delivered), read: None }, 18),
        ("app-receipt-read.bin", Receipt { delivered: None, read: Some(up_to) }, 18),
        ("app-receipt-both.bin", Receipt { delivered: Some(delivered), read: Some(up_to) }, 36),
    ] {
        let wire = new_format_fixture(name, || {
            proto::encode(&content::app_message(ContentType::ReadReceipt, RECEIPT_SCHEMA, content::receipt_body(&receipt), &MessageId::from_bytes([0x64; 16]), 1_762_560_000_000, None, None))
        });
        let app: proto::AppMessage = proto::decode(&wire).unwrap();
        assert_eq!((app.schema, app.content_code, app.content_schema, app.body.len()), (1, 8, 1, len), "{name}");
        assert_eq!(content::decode_unnamed(&wire).unwrap().body, Body::Content(AppContent::Receipt(receipt)), "{name}");
        assert_eq!(app.body, content::receipt_body(&receipt), "{name}: one encoding");
    }

    // Message schema 2: a text carrying a receipt.
    let receipt = Receipt { delivered: Some(delivered), read: Some(up_to) };
    let text = qxp_core::model::Text {
        body: "On arrive.".into(),
        format: qxp_core::model::TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: Vec::new(),
        everyone: false,
        flags: Default::default(),
    };
    let wire = new_format_fixture("app-text-receipt.bin", || {
        let app = content::app_message(ContentType::Text, content::TEXT_SCHEMA_RICH, content::text_body(&text), &MessageId::from_bytes([0x65; 16]), 1_762_560_000_001, None, None);
        proto::encode(&content::with_receipt(app, &receipt))
    });
    let app: proto::AppMessage = proto::decode(&wire).unwrap();
    assert_eq!((app.schema, app.content_code, app.content_schema), (2, 1, 1));
    let incoming = content::decode_unnamed(&wire).unwrap();
    assert_eq!((incoming.receipt, incoming.body), (Some(receipt), Body::Content(AppContent::Text(text))));
}

/// `accepts` (tag 12) in message schemas 1 and 2, and with bits this
/// version does not know: they change nothing.
#[test]
fn accepts_fixtures_decode() {
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, MessageId, Receipt, Text, TextFormat};
    use qxp_core::proto::{self, ACCEPTS_SEEN, ACCEPTS_TYPING, ACCEPTS_WRITTEN};
    let text = Text { body: "On arrive.".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() };
    let receipt = Receipt { delivered: None, read: Some(MessageId::from_bytes([0x61; 16])) };
    let all = ACCEPTS_WRITTEN | ACCEPTS_SEEN | ACCEPTS_TYPING;
    for (name, schema, accepts, known) in [
        ("app-text-accepts-none.bin", 1, ACCEPTS_WRITTEN, ACCEPTS_WRITTEN),
        ("app-text-accepts.bin", 1, all, all),
        ("app-text-receipt-accepts.bin", 2, all, all),
        ("app-text-accepts-unknown.bin", 1, u32::MAX, all),
    ] {
        let wire = new_format_fixture(name, || {
            let mut app = content::app_message(ContentType::Text, content::TEXT_SCHEMA_RICH, content::text_body(&text), &MessageId::from_bytes([0x65; 16]), 1_762_560_000_001, None, None);
            if schema == 2 {
                app = content::with_receipt(app, &receipt);
            }
            app.accepts = accepts;
            proto::encode(&app)
        });
        let app: proto::AppMessage = proto::decode(&wire).unwrap();
        assert_eq!((app.schema, app.accepts), (schema, accepts), "{name}");
        // Tag 12, a varint: the last field.
        assert!(wire.windows(2).any(|w| w == [0x60, (accepts & 0x7f) as u8 | if accepts > 0x7f { 0x80 } else { 0 }]), "{name}");
        let incoming = content::decode_unnamed(&wire).unwrap();
        assert_eq!((incoming.accepts, incoming.receipt), (Some(known), (schema == 2).then_some(receipt)), "{name}");
        assert_eq!(incoming.body, Body::Content(AppContent::Text(text.clone())), "{name}");
    }
}

/// Disappearing messages: a timer change inside an `AppMessage`, and a
/// message store page with a timer line and a text carrying its expiry.
/// Pages without timers load with no expiry.
#[test]
fn timer_change_and_message_store_fixtures_decode() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, ExpiryChange, ExpiryTimer, MessageId, MessageRecord, Seq, StoredContent, TextFormat};
    use qxp_core::proto;
    let change = ExpiryChange { timer: ExpiryTimer::Hour8 };
    let wire = new_format_fixture("app-expiry.bin", || {
        proto::encode(&content::app_message(ContentType::ExpiryChange, 1, content::expiry_change_body(&change), &MessageId::from_bytes([0x51; 16]), 1_761_264_000_006, None, None))
    });
    let app: proto::AppMessage = proto::decode(&wire).unwrap();
    assert_eq!((app.schema, app.content_code, app.content_schema, app.body.as_slice()), (1, 9, 1, [0x08, 0x04].as_slice()));
    assert_eq!(content::decode_unnamed(&wire).unwrap().body, Body::Content(AppContent::ExpiryChange(change)));

    let conversation = ConversationId::from_bytes([0x52; 16]);
    let peer = Author::Peer { leaf: 0, contact_key: ContactKeyId::from_bytes([0x53; 32]) };
    let t0 = 1_761_264_000_000;
    let pages = vec![MessagePage {
        conversation,
        index: 0,
        records: vec![
            MessageRecord {
                id: MessageId::from_bytes([0x51; 16]),
                conversation,
                author: peer,
                content: StoredContent::ExpiryChange { timer: ExpiryTimer::Hour8 },
                sent_at_ms: t0 + 6,
                seq: Some(Seq(20)),
                status: MessageStatus::Received,
                committed_at_ms: Some(t0 + 1_000),
                edits: Vec::new(),
                reactions: Vec::new(),
                expires_at_ms: None,
                extras: qxp_core::model::RecordExtras::default(),
            },
            MessageRecord {
                id: MessageId::from_bytes([0x54; 16]),
                conversation,
                author: Author::Me,
                content: StoredContent::Text {
                    body: "Efface-toi dans huit heures.".into(),
                    format: TextFormat::Plain,
                    reply_to: None,
                    thread_root: None,
                    mentions: Vec::new(),
                    everyone: false,
                },
                sent_at_ms: t0 + 5_000,
                seq: Some(Seq(21)),
                status: MessageStatus::Included,
                committed_at_ms: Some(t0 + 6_000),
                edits: Vec::new(),
                reactions: Vec::new(),
                expires_at_ms: Some(t0 + 5_000 + 8 * 3_600_000),
                extras: qxp_core::model::RecordExtras::default(),
            },
        ],
    }];
    let store = new_format_fixture("expiry.messages", || encode_pages(&pages).unwrap());
    assert_eq!((&store[..4], u16::from_be_bytes([store[4], store[5]])), (STORE_MAGIC.as_slice(), 1));
    assert_eq!(decode_pages(&store).unwrap(), pages);

    // Loaded into a client: the text is erased once its time has passed
    // (the fixture's platform clock is t0, before it), the line stays.
    let state = p2("alice.state");
    let mut alice = p2_client_from(&state, "alice.state");
    let mut moved = pages[0].clone();
    moved.conversation = ConversationId::from_text(&alice.contacts()[0].id).unwrap();
    for r in &mut moved.records {
        r.conversation = moved.conversation;
    }
    alice.import_message_store(&encode_pages(&[moved.clone()]).unwrap()).unwrap();
    assert_eq!(alice.messages(&moved.conversation.to_text()).len(), 2, "not yet expired at t0");
    moved.records[1].expires_at_ms = Some(t0 - 1);
    let mut fresh = p2_client_from(&state, "alice.state");
    fresh.import_message_store(&encode_pages(&[moved.clone()]).unwrap()).unwrap();
    let left = fresh.messages(&moved.conversation.to_text());
    assert_eq!(left.len(), 1, "expired while the device was off: erased on load");
    assert!(matches!(left[0].content, StoredContent::ExpiryChange { timer: ExpiryTimer::Hour8 }));
    let rewritten = fresh.export_message_pages().unwrap();
    assert_eq!(rewritten.len(), 1);
    assert!(!rewritten[0].bytes.as_ref().unwrap().windows(9).any(|w| w == b"Efface-to"));

    // Pages without timers have no expiry.
    let other = decode_pages(&p2("edits-reactions.messages")).unwrap();
    assert!(other.iter().flat_map(|p| &p.records).all(|r| r.expires_at_ms.is_none()));
}

/// Profile body schema 2 inside an `AppMessage`: every field a contact
/// may be shown.
#[test]
fn profile_message_fixture_decodes() {
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, MessageId, ProfileContent, SeedColor, StatusContent, StatusKind};
    use qxp_core::proto;
    let profile = ProfileContent {
        display_name: "Zoë Martin".into(),
        bio: Some("Photographe à Lyon.\nRéponds le soir.".into()),
        pronouns: Some("elle".into()),
        accent: SeedColor::new(0x6750a4),
        status: Some(StatusContent { kind: StatusKind::DoNotDisturb, text: Some("En réunion".into()), lifetime_ms: Some(3_600_000) }),
        avatar: None,
        badges: Vec::new(),
    };
    let wire = new_format_fixture("app-profile.bin", || {
        proto::encode(&content::app_message(ContentType::Profile, 1, content::profile_body(&profile), &MessageId::from_bytes([0x51; 16]), 1_761_264_000_006, None, None))
    });
    let app: proto::AppMessage = proto::decode(&wire).unwrap();
    assert_eq!((app.schema, app.content_code, app.content_schema), (1, 10, 1));
    assert_eq!(content::decode_unnamed(&wire).unwrap().body, Body::Content(AppContent::Profile(profile)));
}

/// Our profile beyond the name, the sharing of each conversation and the
/// planned profile messages live in the JSON extension: a blob without
/// them has none, one written with them keeps them.
#[test]
fn profile_fixture_decodes_and_states_without_one_have_none() {
    use qxp_core::model::{ConversationSettings, Profile, ProfileSharing, SeedColor, Status, StatusKind};
    let mut before = p2_client("alice.state");
    let conversation = ConversationId::from_text(&before.contacts()[0].id).unwrap();
    let name = before.profile().display_name;
    assert_eq!(before.profile(), Profile { display_name: name.clone(), ..Profile::default() });
    assert_eq!(before.conversation_settings(conversation).unwrap().profile, ProfileSharing::Full);
    let expected = Profile {
        display_name: "Alice Martin".into(),
        bio: Some("Grimpe le week-end.".into()),
        pronouns: Some("elle".into()),
        accent: SeedColor::new(0x006a6a),
        status: Some(Status { kind: StatusKind::Idle, text: Some("de retour à 14 h".into()), expires_at_ms: Some(1_761_267_600_000) }),
        ..Profile::default()
    };
    let blob = new_format_fixture("alice-profile.state", || {
        before.set_profile(expected.clone()).unwrap();
        let name_only = ConversationSettings { profile: ProfileSharing::NameOnly, ..ConversationSettings::default() };
        before.set_conversation_settings(conversation, name_only).unwrap();
        before.export_state().unwrap()
    });
    let mut alice = p2_client_from(&blob, "alice-profile.state");
    assert_eq!(alice.profile(), expected);
    assert_eq!(alice.conversation_settings(conversation).unwrap().profile, ProfileSharing::NameOnly);
    assert_eq!(alice.state().ext.profile_due.len(), 1, "the planned message survives a reload");
    assert_eq!(alice.contact_profile(conversation).unwrap().bio, None);
    assert_eq!(p2_client_from(&alice.export_state().unwrap(), "re-exported").profile(), expected, "round trip");
}

/// Search runs on the pages of a stored message store: the index is built
/// when they load, never written with them.
#[test]
fn search_finds_messages_of_stored_pages() {
    use qxp_core::model::SearchQuery;
    let state = p2("alice.state");
    let store = p2("alice.messages");
    let mut alice = p2_client_from(&state, "alice.state");
    let contact = alice.contacts()[0].id.clone();
    let conversation = ConversationId::from_text(&contact).unwrap();
    let query = |text: &str| SearchQuery { text: text.into(), conversation: None, limit: 200, offset: 0 };
    assert!(alice.search(&query("bob")).unwrap().messages.is_empty());
    alice.import_message_store(&store).unwrap();
    let texts = |client: &Client, q: SearchQuery| -> Vec<String> {
        client.search(&q).unwrap().messages.iter().map(|m| match &m.content {
            qxp_core::model::AppContent::Text(t) => t.body.clone(),
            other => panic!("{other:?}"),
        }).collect()
    };
    let bobs = texts(&alice, query("BOB"));
    assert_eq!(bobs.len(), 10);
    assert!(bobs.iter().all(|t| t.starts_with("bob ")));
    assert_eq!(texts(&alice, query("bob 10")), ["bob 10"]);
    assert_eq!(texts(&alice, query("gap aft")), ["after the gap"]);
    assert_eq!(texts(&alice, SearchQuery { limit: 3, ..query("alice") }).len(), 3);
    assert!(texts(&alice, query("carol")).is_empty());
    assert_eq!(texts(&alice, SearchQuery { conversation: Some(conversation), ..query("shaping") }), ["held by send shaping"]);
    let names = alice.search(&query(&alice.contacts()[0].display_name.clone())).unwrap().conversations;
    assert_eq!(names, [conversation]);

    // Refusals: a query over 256 bytes, a limit outside 1..=200, an
    // unknown conversation.
    assert_eq!(alice.search(&query(&"x".repeat(257))).unwrap_err(), CoreError::TooLarge);
    assert_eq!(alice.search(&SearchQuery { limit: 0, ..query("bob") }).unwrap_err(), CoreError::Invalid);
    assert_eq!(alice.search(&SearchQuery { limit: 201, ..query("bob") }).unwrap_err(), CoreError::Invalid);
    let stranger = ConversationId::from_bytes([0xee; 16]);
    assert_eq!(alice.search(&SearchQuery { conversation: Some(stranger), ..query("bob") }).unwrap_err(), CoreError::NotFound);

    // The exported store is the same with or without searching: no index
    // in it, so nothing searchable is written beside the pages.
    let exported = alice.export_message_store().unwrap();
    let again = p2_client_from(&state, "alice.state");
    let mut fresh = again;
    fresh.import_message_store(&exported).unwrap();
    assert_eq!(fresh.export_message_store().unwrap(), exported);

    // A tampered page is refused whole and adds nothing to the index; a
    // removed conversation leaves it.
    let mut tampered = store.clone();
    let at = tampered.windows(6).position(|w| w == b"bob 10").unwrap();
    tampered[at..at + 6].copy_from_slice(b"bob 1\xff");
    let mut victim = p2_client_from(&state, "alice.state");
    for bad in [tampered, [store.as_slice(), b"bob 99"].concat(), store[..store.len() - 3].to_vec()] {
        assert!(victim.import_message_store(&bad).is_err());
        assert!(victim.search(&query("bob")).unwrap().messages.is_empty());
    }
    alice.remove_contact(&contact).unwrap();
    assert!(alice.search(&query("bob")).unwrap().messages.is_empty());
}

/// Account backup chunks of content format 1, version 7 of the backup,
/// sealed with the recovery words of `format-1.json`: a household
/// conversation accepted under a capability, one started by an authority
/// device and an older contact, two blocked keys and a profile with a
/// status. Read from the backups the code of 6cd76ab, 40ff930 and 52d2b89
/// wrote, and sealed again in the current layout.
#[test]
fn backup_content_format_1_fixture_opens() {
    use qxp_core::backup::{BackupContact, BackupKeys, BackupProfile, BackupStatus, CONTENT_FORMAT};
    use qxp_core::household::delegate::CapabilityId;
    use qxp_core::household::enrol::GroupId;
    use qxp_core::model::SeedColor;
    use qxp_core::recovery::RecoveryPhrase;
    use sha2::{Digest, Sha256};

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/backup");
    let bytes = std::fs::read(dir.join("format-1.chunks")).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), "778802221bad735fcfe7077a7d0af024f5f45e662c118b814e21e511901846e3", "fixture was rewritten");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("format-1.json")).unwrap()).unwrap();
    let phrase = RecoveryPhrase::parse(v["words"].as_str().unwrap()).unwrap();
    let keys = BackupKeys::derive(&phrase.vault_key().unwrap()).unwrap();
    let version = v["version"].as_u64().unwrap();
    let parts = u8::try_from(v["parts"].as_u64().unwrap()).unwrap();
    let chunks: Vec<Vec<u8>> = bytes.chunks(qxp_wire::body::BACKUP_CHUNK_LEN).map(<[u8]>::to_vec).collect();
    assert_eq!((version, parts, chunks.len()), (7, 1, 1));

    let content = keys.open(version, parts, &chunks).unwrap();
    assert_eq!((content.format, CONTENT_FORMAT), (1, 1));
    assert_eq!((content.written_day, content.display_name.as_str()), (20_400, "Inès 🌍"));
    assert_eq!(content.identity_secret, hexs(&v["identitySecret"]));
    assert_eq!(content.identity_public.to_vec(), hexs(&v["identityPublic"]));
    let ik = qxp_core::sig::IdentityKey::from_bytes(&content.identity_secret).unwrap();
    assert_eq!(ik.public(), content.identity_public);
    let contacts = vec![
        BackupContact {
            display_name: "Zoë".into(),
            peer_key: [0x11; 32],
            verified: true,
            conversation: Some(GroupId::from_bytes([0x55; 32])),
            delegated: Some((CapabilityId::from_bytes([0x66; 16]), 7)),
            kt: None,
        },
        BackupContact {
            display_name: "Bob".into(),
            peer_key: [0x22; 32],
            verified: false,
            conversation: Some(GroupId::from_bytes([0x77; 32])),
            delegated: None,
            kt: None,
        },
        BackupContact { display_name: "Ana".into(), peer_key: [0x88; 32], verified: false, conversation: None, delegated: None, kt: None },
    ];
    assert_eq!(content.contacts, contacts);
    assert_eq!(content.blocked, [[0x33; 32], [0x44; 32]]);
    let profile = BackupProfile {
        bio: Some("Sur le pont".into()),
        pronouns: Some("elle".into()),
        accent: SeedColor::new(0x00_6a_4c),
        status: Some(BackupStatus { kind: 0, text: Some("ici".into()), expires_at_ms: Some(1_762_646_400_000) }),
        links: Vec::new(),
    };
    assert_eq!(content.profile, profile);

    // Bound to its version; sealed again, it opens to the same content.
    assert_eq!(keys.open(version + 1, parts, &chunks).unwrap_err(), CoreError::AuthFailed);
    let (parts, resealed) = keys.seal(version + 1, &content).unwrap();
    assert!(keys.open(version + 1, parts, &resealed).unwrap() == content);
}

/// A 60 000-byte text file in two replicas (leaves 3 and 7), sealed at
/// 2025-10-24T00:00Z with the default 48 h: its manifest, the two chunks
/// of replica 1 and the upload record with chunk 0 of replica 1
/// acknowledged, written together by this test when
/// `QXP_WRITE_P2_FIXTURES` is set and the manifest is missing. The upload
/// and leaf 7's download resume from them.
#[test]
fn attachment_and_transfer_fixtures_open_and_resume() {
    use qxp_core::attachment::{
        open_file, ChunkIndex, ClaimedMime, Download, ExpiryHour, FileKind, FileName, Manifest, ManifestVersion, ReplicaCount,
        ReplicaIndex, SizeClass, Upload,
    };
    let data: Vec<u8> = (0..60_000u32).map(|i| (i % 253) as u8).collect();
    let names = ["attachment-manifest.bin", "attachment-chunk-r1-0.bin", "attachment-chunk-r1-1.bin", "transfer-upload.bin"];
    if !Path::new(P2).join(names[0]).exists() && std::env::var_os("QXP_WRITE_P2_FIXTURES").is_some() {
        let expiry = ExpiryHour::from_hours(1_761_264_000 / 3_600 + 48);
        let mime = ClaimedMime::parse("text/plain").unwrap();
        let name = Some(FileName::parse("report.txt").unwrap());
        let mut up = Upload::prepare(&data, FileKind::File, mime, name, &[3, 7], ReplicaCount::new(4).unwrap(), expiry).unwrap();
        let links = up.take_links().unwrap();
        let r1 = ReplicaIndex::new(1);
        let c0 = up.seal(&data, &links, r1, ChunkIndex::new(0)).unwrap().content;
        let c1 = up.seal(&data, &links, r1, ChunkIndex::new(1)).unwrap().content;
        up.mark_done(r1, ChunkIndex::new(0));
        for (name, bytes) in names.iter().zip([up.manifest().encode().to_vec(), c0, c1, up.encode().to_vec()]) {
            std::fs::write(Path::new(P2).join(name), bytes).unwrap();
        }
    }
    let bytes = p2(names[0]);
    let manifest = Manifest::decode(&bytes).unwrap();
    assert_eq!((bytes[0], manifest.version()), (1, ManifestVersion::V1));
    assert_eq!(manifest.size_class(), SizeClass::Large);
    assert_eq!(manifest.kind(), FileKind::File);
    assert_eq!((manifest.len(), manifest.chunk_count().get()), (60_000, 2));
    assert_eq!(manifest.replicas().get(), 2);
    assert_eq!(manifest.claimed_mime().as_str(), "text/plain");
    assert_eq!(manifest.name().unwrap().as_str(), "report.txt");
    assert_eq!(manifest.expiry().hours(), 1_761_264_000 / 3_600 + 48);
    assert_eq!(manifest.encode().as_slice(), bytes.as_slice());
    let chunks = [p2(names[1]), p2(names[2])];
    let plain = open_file(&manifest, ReplicaIndex::new(1), &[&chunks[0], &chunks[1]]).unwrap();
    assert_eq!(plain.as_slice(), data.as_slice());
    assert!(open_file(&manifest, ReplicaIndex::new(1), &[&chunks[1], &chunks[0]]).is_err());

    let up_bytes = p2(names[3]);
    let up = Upload::decode(&up_bytes).unwrap();
    assert_eq!((up_bytes[4], up.encode().as_slice()), (1, up_bytes.as_slice()));
    assert_eq!(up.manifest().encode().as_slice(), bytes.as_slice());
    assert_eq!((up.reads(ReplicaIndex::new(0)), up.reads(ReplicaIndex::new(1))), (2, 2));
    assert_eq!((up.done().len(), up.done().count()), (4, 1));
    let mut pending = up.pending().unwrap();
    pending.sort_unstable();
    let expected: Vec<_> = [(0, 0), (0, 1), (1, 1)].iter().map(|&(r, i)| (ReplicaIndex::new(r), ChunkIndex::new(i))).collect();
    assert_eq!(pending, expected);
    let mut other = up_bytes.clone();
    other[4] = 2;
    assert!(Upload::decode(&other).is_err());

    // Leaf 7's download of replica 1, chunk by chunk, saved in between.
    let replica = Download::replica_of(&manifest, 7, &[3, 7]).unwrap();
    assert_eq!(replica, ReplicaIndex::new(1));
    let mut down = Download::new(manifest, replica).unwrap();
    down.open(ChunkIndex::new(0), &chunks[0]).unwrap();
    let mut down = Download::decode(&down.encode()).unwrap();
    assert_eq!(down.next_missing(), Some(ChunkIndex::new(1)));
    // What the resumed upload puts, the resumed download opens.
    let links = up.links(&data).unwrap();
    let chunk = up.seal(&data, &links, ReplicaIndex::new(1), ChunkIndex::new(1)).unwrap();
    assert_eq!(down.open(ChunkIndex::new(1), &chunk.content).unwrap().as_slice(), &data[59_344..]);
    assert!(down.is_complete());
    down.finish(&data).unwrap();
}

/// A download record: replica 0 of a 120 000-byte file (three chunks, one
/// replica, leaf 5), chunk 0
/// received, so the record holds the link chunk 1 must match. After a
/// reload the download goes on at chunk 1, checked against that link.
#[test]
fn transfer_download_fixture_resumes_at_the_next_link() {
    use qxp_core::attachment::{
        links_of, seal_chunk, ChunkIndex, ClaimedMime, DeleteSeed, Download, ExpiryHour, FileKind, ManifestVersion,
        ReplicaCount, ReplicaIndex, Upload,
    };
    let data: Vec<u8> = (0..120_000u32).map(|i| (i % 241) as u8).collect();
    let bytes = new_format_fixture("transfer-download.bin", || {
        let expiry = ExpiryHour::from_hours(1_761_264_000 / 3_600 + 48);
        let mime = ClaimedMime::parse("application/octet-stream").unwrap();
        let mut up = Upload::prepare(&data, FileKind::File, mime, None, &[5], ReplicaCount::new(4).unwrap(), expiry).unwrap();
        let links = up.take_links().unwrap();
        let manifest = qxp_core::attachment::Manifest::decode(&up.manifest().encode()).unwrap();
        let mut down = Download::new(manifest, ReplicaIndex::new(0)).unwrap();
        let chunk0 = up.seal(&data, &links, ReplicaIndex::new(0), ChunkIndex::new(0)).unwrap();
        down.open(ChunkIndex::new(0), &chunk0.content).unwrap();
        down.encode().to_vec()
    });
    let mut down = Download::decode(&bytes).unwrap();
    assert_eq!(down.encode().as_slice(), bytes.as_slice());
    assert_eq!((bytes[4], bytes[24]), (1, 1), "record and manifest format");
    assert_eq!(down.manifest().version(), ManifestVersion::V1);
    assert_eq!((down.manifest().len(), down.manifest().chunk_count().get()), (120_000, 3));
    assert_eq!(down.next_missing(), Some(ChunkIndex::new(1)));
    let links = links_of(down.manifest(), &data).unwrap();
    let seed = DeleteSeed::from_bytes([0; 32]);
    let chunk = |i| seal_chunk(down.manifest(), &seed, &data, &links, ReplicaIndex::new(0), ChunkIndex::new(i)).unwrap().content;
    let (one, two) = (chunk(1), chunk(2));
    assert!(down.open(ChunkIndex::new(2), &two).is_err(), "in order only");
    assert_eq!(down.open(ChunkIndex::new(1), &one).unwrap().as_slice(), &data[59_344..118_688]);
    assert_eq!(down.open(ChunkIndex::new(2), &two).unwrap().as_slice(), &data[118_688..]);
    down.finish(&data).unwrap();
}

const BUNDLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/bundle");
const BUNDLE_CONTENT: &[u8] = b"bundle format 1: one Welcome chunk";

/// Bundle format 1 (manifest, `Carried`, one chunk), written once by this
/// test when `QXP_WRITE_BUNDLE_FIXTURES` is set and the files are missing;
/// never rewritten.
#[test]
fn bundle_format_1_fixtures_decode_and_open() {
    use qxp_core::bundle::{self, Audience, BundleKind, Carried, ContentHash, ManifestVersion, ReplicaCount, ReplicaIndex, CHUNK_CLASS};
    use sha2::{Digest, Sha256};

    let dir = Path::new(BUNDLE);
    if !dir.join("carried-v1.bin").exists() && std::env::var_os("QXP_WRITE_BUNDLE_FIXTURES").is_some() {
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 1 };
        let sealed = bundle::seal(BundleKind::Welcome, BUNDLE_CONTENT, audience, 1_793_000_000_000).unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("carried-v1.bin"), sealed.carried(ReplicaIndex::new(0)).unwrap().encode()).unwrap();
        std::fs::write(dir.join("chunk-v1.bin"), &sealed.chunks[0].content).unwrap();
    }
    let carried_bytes = std::fs::read(dir.join("carried-v1.bin")).unwrap();
    let chunk = std::fs::read(dir.join("chunk-v1.bin")).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&carried_bytes)), BUNDLE_DIGESTS[0], "carried-v1.bin was rewritten");
    assert_eq!(hex::encode(Sha256::digest(&chunk)), BUNDLE_DIGESTS[1], "chunk-v1.bin was rewritten");

    let carried = Carried::decode(&carried_bytes).unwrap();
    assert_eq!(carried.encode(), carried_bytes);
    let Carried::Chunked { replica, manifest } = carried else {
        panic!("chunked fixture expected")
    };
    assert_eq!(manifest.version, ManifestVersion::V1);
    assert_eq!(manifest.kind, BundleKind::Welcome);
    assert_eq!((replica.get(), manifest.replicas.get(), manifest.chunks.get()), (0, 1, 1));
    assert_eq!(manifest.len as usize, BUNDLE_CONTENT.len());
    assert_eq!(manifest.expiry.hours(), 498_057);
    assert_eq!(manifest.hash, ContentHash::of(BUNDLE_CONTENT));
    let plain = bundle::open_chunk(&manifest, replica, 0, CHUNK_CLASS, &chunk).unwrap();
    assert_eq!(&plain[..], BUNDLE_CONTENT);
}

const BUNDLE_DIGESTS: [&str; 2] = [
    "b821de0103e1514ec2830f60fd82c27f8e19361b81ce5c0bc513e79aad9dfdcc",
    "e5eaf7b8f3573abfd887e78e4b95678fa04a854ca52e00af7eb7fc4a50be10c2",
];

/// The app vault records of `tests/data/appvault-v1/`, written by the
/// first version of `appvault` (a real client state with its device, a
/// message page, the signed configuration the state is pinned to), open
/// with their passphrase; a rewrite keeps the field of a later version.
#[test]
fn app_vault_v1_records_open() {
    use qxp_core::appvault::{EnvelopeField, Vault, VaultError};
    use qxp_core::client::message_store::decode_pages;
    use qxp_core::model::{ConversationId, StoredContent};

    let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/appvault-v1"));
    let file = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let wrong = Vault::open_passphrase_slot(&file("slot"), b"vault fixture passphrase 2025");
    assert!(matches!(wrong, Err(VaultError::WrongPassphrase)));
    let vault = Vault::open_passphrase_slot(&file("slot"), b"vault fixture passphrase 2026").unwrap();
    let state = vault.open_state(&file("state")).unwrap();
    assert_eq!(state.saved_at_ms, Some(1_761_264_000_000));
    assert_eq!(state.label.as_deref(), Some("alice"));
    let later = EnvelopeField { tag: 77, value: b"from a later version".to_vec() };
    assert_eq!(state.extra, [later]);
    assert_eq!(&state.core_state[..4], STATE_MAGIC);
    // The configuration it was pinned to required no witness: refused now.
    // The state opens under the same configuration with one witness.
    let refused = Client::from_signed_config(&file("config.qxcf"), Box::new(Offline), Some(&state.core_state));
    assert_eq!(refused.err(), Some(CoreError::Config(qxp_core::signedconfig::ConfigFault::Invalid)));
    let signed = qxp_core::signedconfig::verify(&file("config.qxcf")).unwrap();
    let config = witnessed(serde_json::from_slice(&signed.json).unwrap());
    let client = Client::new(config, Box::new(Offline), Some(&state.core_state)).unwrap();
    assert_eq!(
        hex::encode(client.identity_public().unwrap()),
        "0f9339ef2e17d99ed74542aecfec9bcf176053b3086731d175ff1539b7b2a1f8"
    );

    let conversation = ConversationId::from_text("BwcHBwcHBwcHBwcHBwcHBw").unwrap();
    let page = vault.open_page(conversation, 0, &file("BwcHBwcHBwcHBwcHBwcHBw.0")).unwrap();
    let pages = decode_pages(&page).unwrap();
    assert!(matches!(&pages[0].records[0].content, StoredContent::Text { body, .. } if body == "bonjour"));
    assert!(matches!(vault.open_page(conversation, 1, &file("BwcHBwcHBwcHBwcHBwcHBw.0")), Err(VaultError::Tampered)));
    assert_eq!(vault.open_state(&vault.seal_state(&state).unwrap()).unwrap(), state);
}

/// Message store attachment records and the attachment body,
/// schema 1, both built from `attachment-manifest.bin`.
#[test]
fn message_store_and_attachment_message_fixtures_decode() {
    use qxp_core::attachment::Manifest;
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::content::{self, Body};
    use qxp_core::model::{AppContent, ContentType, FileKind, MessageId, MessageRecord, MessageView, Seq, StoredContent, StoredPart};
    use qxp_core::proto;

    let manifest = p2("attachment-manifest.bin");
    let conversation = ConversationId::from_bytes([3; 16]);
    let part = |replica| StoredPart { manifest: manifest.clone(), replica };
    let records = vec![
        MessageRecord {
            id: MessageId::from_bytes([1; 16]),
            conversation,
            author: Author::Peer { leaf: 7, contact_key: ContactKeyId::from_bytes([4; 32]) },
            content: StoredContent::Attachment { full: part(Some(1)), thumbnail: None },
            sent_at_ms: 1_761_264_000_000,
            seq: Some(Seq(42)),
            status: MessageStatus::Received,
            committed_at_ms: Some(1_761_264_000_500),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: qxp_core::model::RecordExtras::default(),
        },
        MessageRecord {
            id: MessageId::from_bytes([2; 16]),
            conversation,
            author: Author::Me,
            content: StoredContent::Attachment { full: part(None), thumbnail: Some(part(None)) },
            sent_at_ms: 1_761_264_000_001,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: qxp_core::model::RecordExtras::default(),
        },
    ];
    let pages = vec![MessagePage { conversation, index: 0, records }];
    let store = new_format_fixture("attachments.messages", || encode_pages(&pages).unwrap());
    assert_eq!(encode_pages(&pages).unwrap(), store);
    let body = proto::encode(&proto::AttachmentMsg { manifest: manifest.clone(), thumbnail: Vec::new(), ..Default::default() });
    let app = proto::encode(&content::app_message(
        ContentType::Attachment,
        1,
        body,
        &MessageId::from_bytes([1; 16]),
        1_761_264_000_000,
        None,
        None,
    ));
    assert_eq!((&store[..4], u16::from_be_bytes([store[4], store[5]])), (STORE_MAGIC.as_slice(), 1));
    assert_eq!(new_format_fixture("app-attachment.bin", || app.clone()), app);
    assert_eq!(decode_pages(&p2("attachments.messages")).unwrap(), pages);
    let view = MessageView::new(&pages[0].records[1], None);
    let AppContent::Attachment(view) = view.content else { panic!("{:?}", view.content) };
    assert_eq!((view.kind, view.size, view.name.as_deref(), view.has_thumbnail), (FileKind::File, 60_000, Some("report.txt"), true));
    assert_eq!(view.expires_ms, (1_761_264_000 / 3_600 + 48) * 3_600_000);
    let Body::Attachment(decoded) = content::decode_unnamed(&p2("app-attachment.bin")).unwrap().body else { panic!() };
    assert_eq!(Manifest::decode(&decoded.manifest).unwrap().encode().as_slice(), manifest.as_slice());
    assert!(decoded.thumbnail.is_none());
}

/// A tombstone of a message deleted for everyone, next to a text.
#[test]
fn message_store_tombstone_fixture_decodes() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::model::{MessageId, MessageRecord, Seq, StoredContent, TextFormat};

    let conversation = ConversationId::from_bytes([5; 16]);
    let record = |id: u8, content| MessageRecord {
        id: MessageId::from_bytes([id; 16]),
        conversation,
        author: Author::Me,
        content,
        sent_at_ms: 1_761_264_000_000 + u64::from(id),
        seq: Some(Seq(u64::from(id))),
        status: MessageStatus::Received,
        committed_at_ms: Some(1_761_264_000_500),
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras: Default::default(),
    };
    let text = StoredContent::Text { body: "kept".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false };
    let pages = vec![MessagePage { conversation, index: 0, records: vec![record(1, StoredContent::Deleted), record(2, text)] }];
    let store = new_format_fixture("tombstone.messages", || encode_pages(&pages).unwrap());
    assert_eq!((&store[..4], u16::from_be_bytes([store[4], store[5]])), (STORE_MAGIC.as_slice(), 1));
    assert_eq!(decode_pages(&store).unwrap(), pages);
    assert_eq!(encode_pages(&pages).unwrap(), store);
}

const P3: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p3");

/// A fixture, written by the test that reads it when
/// `QXP_WRITE_P3_FIXTURES` is set and the file is missing; never
/// rewritten. Its SHA-256 is pinned in [`P3_DIGESTS`].
fn p3_fixture(name: &str, bytes: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let path = Path::new(P3).join(name);
    if !path.exists() && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        std::fs::create_dir_all(P3).unwrap();
        std::fs::write(&path, bytes()).unwrap();
    }
    let read = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let pinned = P3_DIGESTS.iter().find(|(n, _)| *n == name).map(|(_, d)| *d);
    assert_eq!(Some(hex::encode(Sha256::digest(&read)).as_str()), pinned, "{name} was rewritten or is not pinned");
    read
}

/// Group content of the contract change: a poll, a mute event, a text
/// with mentions and `@everyone`, and a commit pointer of handshake schema
/// 2 (a bundle manifest).
#[test]
fn group_content_fixtures_decode() {
    use qxp_core::bundle::{BundleKind, Manifest};
    use qxp_core::content::{self, Body, HANDSHAKE_SCHEMA_BUNDLE};
    use qxp_core::model::{AppContent, ContentType, Day, GroupEvent, MemberRef, MessageId, PollCreate};
    use qxp_core::proto;

    let poll = PollCreate {
        question: "Où dîner jeudi ?".into(),
        options: vec!["Chez Paul".into(), "La Cantine".into(), "Пельменная".into()],
        multi: true,
        closes_at_day: Some(Day(20_760)),
    };
    let mute = GroupEvent::Mute { member: MemberRef(ContactKeyId::from_bytes([0x41; 32])), until_ms: 1_793_000_000_000 };
    let message = |content: &AppContent, id: u8| {
        let (t, schema, body) = content::encode_content(content, MessageId::from_bytes([id; 16])).unwrap();
        proto::encode(&content::app_message(t, schema, body, &MessageId::from_bytes([id; 16]), 1_793_000_000_000, None, None))
    };
    let poll_bytes = p3_fixture("app-pollcreate.bin", || message(&AppContent::PollCreate(poll.clone()), 0x31));
    let mute_bytes = p3_fixture("app-groupevent-mute.bin", || message(&AppContent::GroupEvent(mute.clone()), 0x32));
    let mut manifest_bytes = [0x51u8; qxp_core::bundle::MANIFEST_LEN];
    manifest_bytes[..13].copy_from_slice(&[1, 1, 4, 0, 1, 0, 0, 0x7e, 0x9c, 0, 7, 0x99, 0x29]);
    let bundle_bytes = p3_fixture("handshake-bundle.bin", || {
        proto::encode(&content::app_message(
            ContentType::HandshakeObject,
            HANDSHAKE_SCHEMA_BUNDLE,
            manifest_bytes.to_vec(),
            &MessageId::from_bytes([0x33; 16]),
            1_793_000_000_000,
            None,
            None,
        ))
    });

    let mentions = AppContent::Text(qxp_core::model::Text {
        body: "@Bob @Carol @everyone 12h30".into(),
        format: qxp_core::model::TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: vec![MemberRef(ContactKeyId::from_bytes([0x42; 32])), MemberRef(ContactKeyId::from_bytes([0x43; 32]))],
        everyone: true,
        flags: Default::default(),
    });
    let mentions_bytes = p3_fixture("app-text-mentions.bin", || message(&mentions, 0x34));

    assert_eq!(content::decode_unnamed(&mentions_bytes).unwrap().body, Body::Content(mentions));
    assert_eq!(content::decode_unnamed(&poll_bytes).unwrap().body, Body::Content(AppContent::PollCreate(poll)));
    assert_eq!(content::decode_unnamed(&mute_bytes).unwrap().body, Body::Content(AppContent::GroupEvent(mute)));
    let Body::HandshakeBundle(manifest) = content::decode_unnamed(&bundle_bytes).unwrap().body else {
        panic!("bundle pointer expected")
    };
    assert_eq!(manifest, Manifest::decode(&manifest_bytes).unwrap());
    assert_eq!((manifest.kind, manifest.replicas.get(), manifest.chunks.get(), manifest.len), (BundleKind::Commit, 4, 1, 32_412));
}

const P3_DIGESTS: &[(&str, &str)] = &[
    ("alice-group.state", "145745f6452dce027c418a1ddd87ccc40c8413da82540e12c9430ed69c6885eb"),
    ("app-groupevent-invitation.bin", "8e8bbdca2a389e543c36e2c86710bd69156af07a6abe32a387160d5fc0ef26ec"),
    ("app-groupevent-mute.bin", "4b1caf85bbdcf40b2649d2ec8e759d4cfd369c377acbda2a3608b6e805c075f6"),
    ("app-pollcreate.bin", "ae9756de36375a9172ae6eb5c6cb81041691637db76a4cde25033d312eaa0ca1"),
    ("app-text-mentions.bin", "a4f96969d7ad514dbd20f4bb3909dcfe9c33c532ab0eaa276e6658f7d1b7ddb6"),
    ("group-alice.mls", "380ba4af2b572bf4d9917f742be0bd299eb06efd4d685ea9ec6fd00c1c17fdea"),
    ("group-alice.record", "573d079db41e26ebb289721d05b434565a5022d161730d87b2faab3d00f9f7a3"),
    ("group-bob.mls", "7a67e27e45bfcfb6c11faafaff3ca879eeeb11b62464fe495661d531177b7ec2"),
    ("group-bob.record", "b35e5c1cca9484c2a8663a0bd22a8ce35b182b59a676068992e520af1690bbde"),
    ("group-invite-alice.mls", "eb25bd6746f533817cb21d414e0138c19dc02a3cb6e0cf30b139c8e718f4927e"),
    ("group-invite-alice.record", "a19974a99121252ff545dc79ce4d927b411988c5abda62d55b6b4fe6acc12453"),
    ("group-moderation-alice.mls", "ee92b8b243bd4f6b7bb6ac66ca33f92148b566267b65ecb2f466c9a3a70ae2ff"),
    ("group-moderation-alice.record", "9a81a7c167ba55a05db0bab3055ef27ad5c326b3655bfcdf5ced48e5d69f3fe4"),
    ("group-removals-bob.mls", "53c17adef2a93b4ba844aad8d9bee8f8f65c53f1ac75b7df87ff4f7f1289f3d4"),
    ("group-removals-bob.record", "f5689ba6968e9624ae9673faeabe16c08f861bd07f9c9ea75949bda6012ae4d7"),
    ("group-removals-carol.deposits", "09ac02688ad737562cde3014c79b6c9c236ecf23fa2e20b7f07ab9f290974d37"),
    ("handshake-bundle.bin", "15c1081cd4d47617714b5c927c16d0b7766d609e002614ea72c7618d6b6e4626"),
    ("invite-v1.bin", "c4960d96a392e152f14bedccda227d3e04e837fc855b3aec39052f97db4a4f09"),
    ("joinreply-v1.bin", "897a815e8049514108909a088a18d655dcc81082803fa2131dd5e17e8e486878"),
    ("joinrequest-v1.bin", "a8a1bb2231e8baa91ea8c40ba51ae3a4b9d97f844d3cbdf90b03b7adedef9282"),
    ("ker-room-policy-v1.bin", "ba74a2ed5b09a4228cf52dd2a0cdea2ed9b3958bc1b410250174f67a0550128c"),
    ("ker-state-v1.bin", "2e0b6d5af72a189f55d59669aa9f564dc9dae096f2b19dd0b301e382ee480b20"),
    ("mentions.messages", "f3b46192d7d6535070321fee787395cff6cf25c88a0977c09a4617029e20eb4f"),
    ("policy-v1.bin", "5d786a73d49fbe95a7c12e8d478f84c119ba4c172c94cb3c5099f3188cd115fa"),
    ("poll.messages", "73e8a38771cc9c1015e8593807106b397ebf493386c227ffb96011ab54ce3b8d"),
    ("report-part.bin", "2886ec6a763edeaf858d50ab49f8497e02de366f6c00ae851283d1dd97f302d1"),
    ("report-text.bin", "995a07b785996e997454cedd1cff5a273f82919986b56619219f35992bb3c6aa"),
    ("snapshot-joined.bin", "c46ea42b03fa7db17f0fef249630d3fdee2a102df0886a3e1089c04f09b26b64"),
    ("snapshot.bin", "802bf18b0e93c1fae4aabffe938c1bd49dc9ff03dcc53fecf0d3d2089f2c2af4"),
];

/// Group records with the MLS storage saved next to them, for two devices
/// of one group: both restore, and a message written after the restore is
/// read by the other one.
#[test]
fn group_record_fixtures_restore_and_exchange() {
    use qxp_core::group::{GroupDevice, Received};
    use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
    use qxp_core::household::group::LeafKey;
    use qxp_core::mls::Provider;
    use qxp_core::model::{AppContent, Text, TextFormat};
    use qxp_core::sig::IdentityKey;

    const DAY: u32 = 20_758;
    const NOW: u64 = DAY as u64 * 86_400_000;
    let text = |body: &str| AppContent::Text(Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() });
    const LARGE: usize = 32;
    let params = qxp_core::label::SlotParams::new(qxp_core::label::PROVISIONAL_SLOT_SETTINGS).unwrap();
    let at = qxp_core::group::LabelAt { params: &params, slot: NOW / params.slot_ms(), accepts: 1 };
    let names = ["group-alice.record", "group-alice.mls", "group-bob.record", "group-bob.mls"];
    // The four files come from one run: written together or not at all.
    let write = || {
        let group_id = [0x47; 32];
        let leaf = |ck: &IdentityKey| {
            let key = LeafKey::generate().unwrap();
            let cert = DeviceConvCert::issue(ck, group_id, key.public(), DeviceRole::Authority, DAY).unwrap();
            key.certify(member_credential(&ck.public(), &cert))
        };
        let (pa, pb) = (Provider::default(), Provider::default());
        let (ca, cb) = (IdentityKey::generate().unwrap(), IdentityKey::generate().unwrap());
        let (la, lb) = (leaf(&ca), leaf(&cb));
        let kp = GroupDevice::key_package(&pb, &lb, "").unwrap();
        let mut alice = GroupDevice::create(&pa, la, group_id, qxp_core::model::GroupKind::Classic, "", LARGE).unwrap();
        let out = alice.commit(&pa, &[kp], &[], DAY).unwrap();
        alice.confirm_own_commit(&pa, None, NOW).unwrap();
        let tree = alice.export_tree().unwrap();
        let mut bob = GroupDevice::join(&pb, lb, &out.welcome.unwrap(), &tree, &alice.snapshot(NOW).encode(), DAY, LARGE).unwrap();
        let first = alice.encrypt(&pa, &text("before the save"), qxp_core::model::SentId::from_bytes([0x61; 16]), NOW, at).unwrap();
        assert!(matches!(bob.receive(&pb, &first.label, &first.envelope, 1, DAY, NOW).unwrap(), Received::Content { .. }));
        vec![alice.export().unwrap(), pa.to_bytes().unwrap().to_vec(), bob.export().unwrap(), pb.to_bytes().unwrap().to_vec()]
    };
    if !Path::new(P3).join(names[0]).exists() && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        std::fs::create_dir_all(P3).unwrap();
        for (name, content) in names.iter().zip(write()) {
            std::fs::write(Path::new(P3).join(name), content).unwrap();
        }
    }
    let bytes: Vec<Vec<u8>> = names.iter().map(|name| p3_fixture(name, || unreachable!("written above"))).collect();
    assert_eq!(&bytes[0][..5], b"QXGR\x03");

    let pa = Provider::from_bytes(&bytes[1]).unwrap();
    let pb = Provider::from_bytes(&bytes[3]).unwrap();
    let mut alice = GroupDevice::restore(&pa, &bytes[0]).unwrap();
    let mut bob = GroupDevice::restore(&pb, &bytes[2]).unwrap();
    assert_eq!(alice.id(), vec![0x47; 32]);
    assert_eq!((alice.epoch(), bob.epoch(), alice.devices(), alice.members(), bob.own_leaf()), (1, 1, 2, bob.members(), 1));
    // Each record watches the keys of its current epoch, Alice's those of
    // the epoch she replaced too, with the counters it had read.
    assert_eq!((alice.watched_keys(NOW).len(), bob.watched_keys(NOW).len()), (2, 1));
    let next = alice.encrypt(&pa, &text("after the restore"), qxp_core::model::SentId::from_bytes([0x62; 16]), NOW, at).unwrap();
    let Received::Content { sender, sender_leaf, content, .. } = bob.receive(&pb, &next.label, &next.envelope, 2, DAY, NOW).unwrap() else {
        panic!("content expected")
    };
    assert_eq!((sender_leaf, content), (0, text("after the restore")));
    // Bob had read alice's counter 0: her counter 1 skips nothing.
    assert_eq!(bob.drops().labels_skipped, 0);
    assert!(alice.members().contains(&sender));
    let reply = bob.encrypt(&pb, &text("reply"), qxp_core::model::SentId::from_bytes([0x63; 16]), NOW, at).unwrap();
    assert!(matches!(alice.receive(&pa, &reply.label, &reply.envelope, 3, DAY, NOW).unwrap(), Received::Content { sender_leaf: 1, .. }));
    assert_eq!(alice.policy(), bob.policy());
    assert!(alice.policy().is_ok());
}

/// The group section of the state blob: one group and one KeyPackage for
/// a group not yet joined.
#[test]
fn client_state_with_a_group_decodes() {
    use qxp_core::model::{GroupKind, GroupRole};
    let blob = p3_fixture("alice-group.state", || {
        let mut alice = client(&read("alice-log.state"));
        alice.create_group("Book club", GroupKind::Community).unwrap();
        alice.group_key_package(&[0x51; 32], "Alice").unwrap();
        alice.export_state().unwrap()
    });
    assert_eq!(&blob[..6], b"QXPS\x00\x01");
    let mut alice = client(&blob);
    let groups = alice.groups();
    assert_eq!(groups.len(), 1);
    let g = &groups[0];
    assert_eq!((g.name.as_str(), g.kind, g.members, g.devices, g.epoch.0, g.own_role, g.removed), ("Book club", GroupKind::Community, 1, 1, 0, Some(GroupRole::Owner), false));
    let members = alice.group_members(g.conversation).unwrap();
    assert_eq!((members.len(), members[0].me, members[0].role), (1, true, Some(GroupRole::Owner)));
    assert_eq!(alice.group_id(g.conversation).unwrap().len(), 32);
    assert_eq!(alice.contacts().len(), 1, "the one-to-one conversation is kept");
    // The KeyPackage made for the other group is still waiting: a second
    // one for the same group is allowed, one for our own group is not.
    assert!(alice.group_key_package(&alice.group_id(g.conversation).unwrap(), "Alice").is_err());
    // Written again: same bytes after a round trip.
    let again = alice.export_state().unwrap();
    assert_eq!(client(&again).export_state().unwrap(), again);
    // A group section that does not decode, or with trailing bytes, is
    // refused whole.
    let n = u32::from_be_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize;
    let at = 10 + n;
    let m = u32::from_be_bytes([blob[at], blob[at + 1], blob[at + 2], blob[at + 3]]) as usize;
    let mut longer = blob.clone();
    longer[at..at + 4].copy_from_slice(&((m + 1) as u32).to_be_bytes());
    longer.insert(at + 4 + m, 0);
    assert!(Client::new(config(), Box::new(Offline), Some(&longer)).is_err());
    let mut cut = blob.clone();
    cut[at..at + 4].copy_from_slice(&((m - 1) as u32).to_be_bytes());
    assert!(Client::new(config(), Box::new(Offline), Some(&cut)).is_err());
}

/// Texts keep their mentions in the message store: a pending text in the
/// group of `alice-group.state` that names its owner and everyone.
#[test]
fn message_store_with_mentions_decodes() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::model::{AppContent, MessageId, MessageRecord, StoredContent};
    let state = p3_fixture("alice-group.state", || unreachable!("written by client_state_with_a_group_decodes"));
    let alice = client(&state);
    let group = alice.groups()[0].conversation;
    let me = alice.group_members(group).unwrap()[0].member;
    let store = p3_fixture("mentions.messages", || {
        let content = StoredContent::Text { body: "@Alice @everyone".into(), format: Default::default(), reply_to: None, thread_root: None, mentions: vec![me], everyone: true };
        let record = MessageRecord {
            id: MessageId::from_bytes([0x64; 16]),
            conversation: group,
            author: Author::Me,
            content,
            sent_at_ms: 1_794_000_000_000,
            seq: None,
            status: MessageStatus::Pending,
            committed_at_ms: None,
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: Default::default(),
        };
        encode_pages(&[MessagePage { conversation: group, index: 0, records: vec![record] }]).unwrap()
    });
    assert_eq!(&store[..6], b"QXPM\x00\x01");
    let mut alice = client(&state);
    alice.import_message_store(&store).unwrap();
    let page = alice.message_page(group, None, 10).unwrap();
    assert_eq!(page.len(), 1);
    let AppContent::Text(text) = page[0].content.to_app(page[0].id) else { panic!("text expected") };
    assert_eq!((text.body.as_str(), text.mentions, text.everyone), ("@Alice @everyone", vec![me], true));
    assert_eq!(page[0].status, MessageStatus::Pending);
    // Written back: the same records, and the bytes stay the same through
    // another round trip.
    let again = alice.export_message_store().unwrap();
    assert_eq!(&again[..6], b"QXPM\x00\x01");
    assert_eq!(decode_pages(&again).unwrap(), decode_pages(&store).unwrap());
    let mut reread = client(&state);
    reread.import_message_store(&again).unwrap();
    assert_eq!(reread.message_page(group, None, 10).unwrap(), page);
    assert_eq!(reread.export_message_store().unwrap(), again, "same bytes after a round trip");
    let mut other = store.clone();
    other[5] = 2;
    assert!(client(&state).import_message_store(&other).is_err(), "an unknown version");
}

/// Group policy extension 0xF0A1 version 1: a community with an admin and
/// a moderator besides its owner, slow mode and a timer.
#[test]
fn policy_v1_fixture_decodes() {
    use qxp_core::group::policy::{JoinRule, Policy};
    use qxp_core::model::{ContactKeyId, ExpiryTimer, GroupKind, GroupRole, MemberRef};
    let member = |b: u8| MemberRef(ContactKeyId::from_bytes([b; 32]));
    let bytes = p3_fixture("policy-v1.bin", || {
        let mut p = Policy::new(GroupKind::Community, member(1)).with_role(member(2), Some(GroupRole::Admin)).unwrap();
        p = p.with_role(member(3), Some(GroupRole::Moderator)).unwrap();
        p.join = JoinRule::Open;
        p.timer = ExpiryTimer::Hour8;
        p.slow_mode_s = 30;
        p.encode()
    });
    let p = Policy::decode(&bytes).unwrap();
    assert_eq!((p.kind, p.join, p.timer, p.slow_mode_s, p.owner()), (GroupKind::Community, JoinRule::Open, ExpiryTimer::Hour8, 30, member(1)));
    assert_eq!(p.roles().iter().map(|r| (r.member, r.role)).collect::<Vec<_>>(), [(member(1), GroupRole::Owner), (member(2), GroupRole::Admin), (member(3), GroupRole::Moderator)]);
    assert_eq!(p.encode(), bytes);
}

/// Kêr state entries and room policies keep their version-1 bytes pinned.
#[test]
fn ker_state_and_room_policy_v1_fixtures_decode() {
    use qxp_core::group::policy::{KerPin, Policy};
    use qxp_core::ker::ops::{KerJoin, NONE, ROOM_TEXT};
    use qxp_core::ker::{encode_plain, decode_plain, KerInfo, KerRole, KerRoomEntry, Op, Overwrite, PLAIN_BUCKETS};
    use qxp_core::model::{KerId, Permissions};

    let ker = KerId::of_root(&[9; 32]);
    let operations = vec![
        Op::SetInfo(KerInfo { name: "Kêr".into(), description: "A place to meet.".into(), rules: "Be kind.".into(), join: KerJoin::Approval, size_bucket: 1 }),
        Op::SetEveryone(Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits())),
        Op::PutRole(KerRole { id: 2, name: "Guide".into(), colour: 0x00_11_22, perms: Permissions::PIN, flags: qxp_core::ker::ops::ROLE_MENTIONABLE }),
        Op::PutRoom(Box::new(KerRoomEntry {
            group_id: [4; 32],
            kind: ROOM_TEXT,
            category: NONE,
            position: 0,
            name: "general".into(),
            topic: "Today".into(),
            request_public: [3; qxp_core::household::pairing::XWING_PK_LEN],
            join_link: [5; 32],
            overwrites: vec![Overwrite { role: NONE, allow: Permissions::SEND, deny: Permissions::PIN }],
        })),
    ];
    let pin = KerPin { ker, log_size: 6, log_root: [7; 32], table_digest: [0; 32], table_count: 0 };
    // Written when a room's own cap was still 1 000 (250 since this change).
    let mut written = Policy::ker_room(pin);
    written.member_cap = 1_000;
    let names = ["ker-state-v1.bin", "ker-room-policy-v1.bin"];
    if names.iter().any(|name| !Path::new(P3).join(name).exists()) && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        let contents = [encode_plain(&ker, &operations).unwrap(), written.encode()];
        for (name, content) in names.iter().zip(contents) {
            let path = Path::new(P3).join(name);
            if !path.exists() {
                std::fs::write(path, content).unwrap();
            }
        }
    }
    let plain = p3_fixture(names[0], || unreachable!("written above"));
    let policy = p3_fixture(names[1], || unreachable!("written above"));
    assert_eq!(plain.len(), PLAIN_BUCKETS[0]);
    assert_eq!(decode_plain(&ker, &plain).unwrap(), operations);
    assert_eq!(encode_plain(&ker, &operations).unwrap(), plain);
    assert_eq!(Policy::decode(&policy).unwrap(), written);
    assert_eq!(written.encode(), policy);
}

/// Invite card, join request and join reply version 1 (`group::invite`),
/// and a group record holding one invite. The reply was written apart from
/// this code, from its layout.
#[test]
fn invite_fixtures_and_group_record_with_an_invite_decode() {
    use qxp_core::envelope::ObjectRef;
    use qxp_core::bundle::{BundleKey, BundleKind, Carried, ChunkCount, ContentHash, ExpiryHour, Manifest, ManifestVersion, ReplicaCount, ReplicaIndex};
    use qxp_core::group::invite::{InviteCard, JoinReply, JoinRequest};
    use qxp_core::group::GroupDevice;
    use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
    use qxp_core::household::group::LeafKey;
    use qxp_core::mls::Provider;
    use qxp_core::model::GroupKind;
    use qxp_core::sig::IdentityKey;

    let card = InviteCard {
        group_id: [0x47; 32],
        kind: GroupKind::Community,
        approval: true,
        expires_day: 20_760,
        uses: 25,
        approvers: 3,
        request_public: [0x58; 1216],
        title: "Club d'escalade".into(),
    };
    let request = JoinRequest {
        nonce: [0x4e; 32],
        key_package: ObjectRef { id: [1; 32], read_cap: [2; 32], key: [3; 32], class: 3, digest: [4; 32] },
        display_name: "Ewa".into(),
    };
    let card_bytes = p3_fixture("invite-v1.bin", || card.encode().unwrap());
    let request_bytes = p3_fixture("joinrequest-v1.bin", || request.encode().unwrap());
    assert_eq!(InviteCard::decode(&card_bytes), Ok(card));
    assert_eq!(JoinRequest::decode(&request_bytes), Ok(request));
    let carried = |replica, kind, len: u32, fill: u8| Carried::Chunked {
        replica: ReplicaIndex::new(replica),
        manifest: Manifest {
            version: ManifestVersion::V1,
            kind,
            replicas: ReplicaCount::new(2).unwrap(),
            chunks: ChunkCount::for_len(len as usize).unwrap(),
            len,
            expiry: ExpiryHour::from_hours(498_000),
            key: BundleKey::from_bytes([fill; 32]),
            hash: ContentHash::from_bytes([fill + 1; 32]),
        },
    };
    let reply = JoinReply::Accepted {
        welcome: carried(1, BundleKind::Welcome, 1_000, 0x11),
        tree: carried(0, BundleKind::RatchetTree, 2_000, 0x21),
        snapshot: Carried::Inline(b"\x03snapshot".to_vec()),
        title: "Club d'escalade".into(),
    };
    let reply_bytes = p3_fixture("joinreply-v1.bin", || unreachable!("written apart"));
    assert_eq!(reply.encode().unwrap(), reply_bytes);
    assert_eq!(JoinReply::decode(&reply_bytes), Ok(reply));

    const DAY: u32 = 20_758;
    let names = ["group-invite-alice.record", "group-invite-alice.mls"];
    if !Path::new(P3).join(names[0]).exists() && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        let group_id = [0x48; 32];
        let ck = IdentityKey::generate().unwrap();
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(&ck, group_id, key.public(), DeviceRole::Authority, DAY).unwrap();
        let provider = Provider::default();
        let mut alice = GroupDevice::create(&provider, key.certify(member_credential(&ck.public(), &cert)), group_id, GroupKind::Community, "", 32).unwrap();
        alice.create_invite("Club", 5, true, 7, DAY).unwrap();
        std::fs::create_dir_all(P3).unwrap();
        std::fs::write(Path::new(P3).join(names[0]), alice.export().unwrap()).unwrap();
        std::fs::write(Path::new(P3).join(names[1]), provider.to_bytes().unwrap()).unwrap();
    }
    let bytes: Vec<Vec<u8>> = names.iter().map(|name| p3_fixture(name, || unreachable!("written above"))).collect();
    assert_eq!(&bytes[0][..5], b"QXGR\x03");
    let provider = Provider::from_bytes(&bytes[1]).unwrap();
    let alice = GroupDevice::restore(&provider, &bytes[0]).unwrap();
    assert_eq!(alice.id(), vec![0x48; 32]);
    let invite = &alice.invites().invites()[0];
    assert_eq!((invite.uses, invite.used, invite.approval, invite.expires_day), (5, 0, true, DAY + 6));
    assert_eq!(alice.request_keys(DAY).len(), 1);
    assert_eq!(GroupDevice::restore(&provider, &alice.export().unwrap()).unwrap().export().unwrap(), alice.export().unwrap());
}

/// Message store: a closed group poll with two votes and one
/// without a close day. Versions 1 to 4 had no poll, so the same bytes
/// under any of them are refused.
#[test]
fn message_store_with_a_poll_decodes() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::model::{Day, MemberRef, MessageId, MessageRecord, PollBallot, PollCreate, Seq, StoredContent};
    let member = |b: u8| MemberRef(ContactKeyId::from_bytes([b; 32]));
    let record = MessageRecord {
        id: MessageId::from_bytes([0x71; 16]),
        conversation: ConversationId::from_bytes([0x72; 16]),
        author: Author::Peer { leaf: 2, contact_key: ContactKeyId::from_bytes([0x73; 32]) },
        content: StoredContent::Poll {
            poll: PollCreate { question: "Where?".into(), options: vec!["pizza".into(), "sushi".into()], multi: true, closes_at_day: Some(Day(20_500)) },
            votes: vec![PollBallot { member: member(1), choices: 0b11, seq: Seq(41) }, PollBallot { member: member(2), choices: 0b10, seq: Seq(43) }],
            closed_at: Some(Seq(50)),
        },
        sent_at_ms: 1_761_264_000_000,
        seq: Some(Seq(40)),
        status: MessageStatus::Received,
        committed_at_ms: Some(1_761_264_000_500),
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras: Default::default(),
    };
    let mut open = record.clone();
    open.id = MessageId::from_bytes([0x74; 16]);
    open.content = StoredContent::Poll {
        poll: PollCreate { question: "When?".into(), options: vec!["now".into(), "later".into()], multi: false, closes_at_day: None },
        votes: Vec::new(),
        closed_at: None,
    };
    let page = MessagePage { conversation: record.conversation, index: 0, records: vec![record, open] };
    let bytes = p3_fixture("poll.messages", || encode_pages(std::slice::from_ref(&page)).unwrap());
    assert_eq!(&bytes[..6], b"QXPM\x00\x01");
    assert_eq!(decode_pages(&bytes).unwrap(), [page]);
    for old in [0, 2] {
        let mut bad = bytes.clone();
        bad[5] = old;
        assert!(decode_pages(&bad).is_err(), "version {old}");
    }
}

/// A group record with a ban, a mute and the admin log, a group snapshot
/// and a direct invitation (group event field 10).
#[test]
fn group_record_moderation_snapshot_and_invitation_fixtures_decode() {
    use qxp_core::content::{self, Body};
    use qxp_core::group::bans::BanList;
    use qxp_core::group::snapshot::GroupSnapshot;
    use qxp_core::group::GroupDevice;
    use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
    use qxp_core::household::group::LeafKey;
    use qxp_core::mls::Provider;
    use qxp_core::model::{AdminAction, AppContent, GroupEvent, GroupKind, GroupLinkSecret, MemberRef, MessageId};
    use qxp_core::sig::IdentityKey;

    const DAY: u32 = 20_770;
    const NOW: u64 = DAY as u64 * 86_400_000;
    let member = |b: u8| MemberRef(ContactKeyId::from_bytes([b; 32]));
    let names = ["group-moderation-alice.record", "group-moderation-alice.mls"];
    if !Path::new(P3).join(names[0]).exists() && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        let group_id = [0x49; 32];
        let ck = IdentityKey::generate().unwrap();
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(&ck, group_id, key.public(), DeviceRole::Authority, DAY).unwrap();
        let provider = Provider::default();
        let mut alice = GroupDevice::create(&provider, key.certify(member_credential(&ck.public(), &cert)), group_id, GroupKind::Community, "", 32).unwrap();
        let out = alice.ban(&provider, &[member(9)], DAY).unwrap();
        assert!(alice.seal_commit(&provider, &out, qxp_core::model::SentId::from_bytes([1; 16]), qxp_core::bundle::ReplicaCount::ONE, NOW, qxp_core::group::LabelAt { params: &qxp_core::label::SlotParams::new(qxp_core::label::PROVISIONAL_SLOT_SETTINGS).unwrap(), slot: 0, accepts: 1 }).unwrap().is_none());
        alice.confirm_own_commit(&provider, None, NOW).unwrap();
        // Only a member can be muted, and she is the only one.
        let me = alice.members()[0];
        alice.moderate_own(&GroupEvent::Mute { member: me, until_ms: NOW + 3_600_000 }, NOW, MessageId::from_bytes([2; 16])).unwrap();
        std::fs::create_dir_all(P3).unwrap();
        std::fs::write(Path::new(P3).join(names[0]), alice.export().unwrap()).unwrap();
        std::fs::write(Path::new(P3).join(names[1]), provider.to_bytes().unwrap()).unwrap();
    }
    let bytes: Vec<Vec<u8>> = names.iter().map(|name| p3_fixture(name, || unreachable!("written above"))).collect();
    assert_eq!(&bytes[0][..5], b"QXGR\x03");
    let provider = Provider::from_bytes(&bytes[1]).unwrap();
    let alice = GroupDevice::restore(&provider, &bytes[0]).unwrap();
    assert_eq!((alice.id(), alice.epoch()), (vec![0x49; 32], 1));
    assert!(alice.bans().contains(&member(9)) && alice.bans().matches(&alice.policy().unwrap()));
    let me = alice.members()[0];
    assert_eq!(alice.muted_until(me, NOW), Some(NOW + 3_600_000));
    let actions: Vec<AdminAction> = alice.admin_log().iter().map(|l| l.action.clone()).collect();
    assert_eq!(actions, [AdminAction::Banned { member: member(9) }, AdminAction::Muted { member: me, until_ms: NOW + 3_600_000 }]);
    assert_eq!(GroupDevice::restore(&provider, &alice.export().unwrap()).unwrap().export().unwrap(), alice.export().unwrap());

    let snapshot = GroupSnapshot { bans: BanList::from_members(&[member(9), member(3)]).unwrap(), mutes: vec![(member(8), u64::MAX)], table: Default::default(), from_seq: None, info: Default::default() };
    let snapshot_bytes = p3_fixture("snapshot.bin", || snapshot.encode());
    assert_eq!(GroupSnapshot::decode(&snapshot_bytes), Ok(snapshot.clone()));
    assert_eq!(snapshot.encode(), snapshot_bytes);

    let invitation = AppContent::GroupEvent(GroupEvent::Invitation { link: GroupLinkSecret::from_bytes([0x4c; 32]), title: "Club d'escalade".into() });
    let invitation_bytes = p3_fixture("app-groupevent-invitation.bin", || {
        let (t, schema, body) = content::encode_content(&invitation, MessageId::from_bytes([0x34; 16])).unwrap();
        qxp_core::proto::encode(&content::app_message(t, schema, body, &MessageId::from_bytes([0x34; 16]), 1_793_000_000_000, None, None))
    });
    assert_eq!(content::decode_unnamed(&invitation_bytes).unwrap().body, Body::Content(invitation));
}

/// B's group record after A removed C by the commit the feed put at 101,
/// with two messages C wrote in epoch 1. Restored, B keeps the group, its
/// epochs and its removals: it reads what the feed put before the removal
/// and refuses what came after.
#[test]
fn group_record_keeps_removals_across_a_restore() {
    use qxp_core::group::{GroupDevice, GroupError, Received};
    use qxp_core::household::group::Refusal;
    use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
    use qxp_core::household::group::LeafKey;
    use qxp_core::mls::Provider;
    use qxp_core::model::{AppContent, GroupKind, Label, Text, TextFormat};
    use qxp_core::sig::IdentityKey;

    const DAY: u32 = 20_772;
    const NOW: u64 = DAY as u64 * 86_400_000;
    let text = |body: &str| AppContent::Text(Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() });
    let names = ["group-removals-bob.record", "group-removals-bob.mls", "group-removals-carol.deposits"];
    // The three files come from one run: written together or not at all.
    let write = || {
        let group_id = [0x4a; 32];
        let leaf = |ck: &IdentityKey| {
            let key = LeafKey::generate().unwrap();
            let cert = DeviceConvCert::issue(ck, group_id, key.public(), DeviceRole::Authority, DAY).unwrap();
            key.certify(member_credential(&ck.public(), &cert))
        };
        let (pa, pb, pc) = (Provider::default(), Provider::default(), Provider::default());
        let (la, lb, lc) = (leaf(&IdentityKey::generate().unwrap()), leaf(&IdentityKey::generate().unwrap()), leaf(&IdentityKey::generate().unwrap()));
        let kps = [GroupDevice::key_package(&pb, &lb, "").unwrap(), GroupDevice::key_package(&pc, &lc, "").unwrap()];
        let mut alice = GroupDevice::create(&pa, la, group_id, GroupKind::Classic, "", 32).unwrap();
        let out = alice.commit(&pa, &kps, &[], DAY).unwrap();
        alice.confirm_own_commit(&pa, None, NOW).unwrap();
        let tree = alice.export_tree().unwrap();
        let snapshot = alice.snapshot(NOW).encode();
        let welcome = out.welcome.unwrap();
        let mut bob = GroupDevice::join(&pb, lb, &welcome, &tree, &snapshot, DAY, 32).unwrap();
        let mut carol = GroupDevice::join(&pc, lc, &welcome, &tree, &snapshot, DAY, 32).unwrap();
        let mut deposits = Vec::new();
        for (n, body) in [(0x65, "before the theft"), (0x66, "from the thief")] {
            let d = carol.encrypt(&pc, &text(body), qxp_core::model::SentId::from_bytes([n; 16]), NOW, qxp_core::group::LabelAt { params: &qxp_core::label::SlotParams::new(qxp_core::label::PROVISIONAL_SLOT_SETTINGS).unwrap(), slot: 0, accepts: 1 }).unwrap();
            deposits.extend_from_slice(d.label.as_bytes());
            deposits.extend_from_slice(&u32::try_from(d.envelope.len()).unwrap().to_be_bytes());
            deposits.extend_from_slice(&d.envelope);
        }
        let removal = alice.commit(&pa, &[], &[alice.member_at(2).unwrap()], DAY).unwrap();
        bob.apply_commit(&pb, 0, &removal.commit, 101, DAY, NOW).unwrap();
        vec![bob.export().unwrap(), pb.to_bytes().unwrap().to_vec(), deposits]
    };
    if !Path::new(P3).join(names[0]).exists() && std::env::var_os("QXP_WRITE_P3_FIXTURES").is_some() {
        std::fs::create_dir_all(P3).unwrap();
        for (name, content) in names.iter().zip(write()) {
            std::fs::write(Path::new(P3).join(name), content).unwrap();
        }
    }
    let bytes: Vec<Vec<u8>> = names.iter().map(|name| p3_fixture(name, || unreachable!("written above"))).collect();
    assert_eq!(&bytes[0][..5], b"QXGR\x03");
    let provider = Provider::from_bytes(&bytes[1]).unwrap();
    let mut bob = GroupDevice::restore(&provider, &bytes[0]).unwrap();
    assert_eq!((bob.id(), bob.epoch(), bob.devices()), (vec![0x4a; 32], 2, 2));
    assert_eq!(GroupDevice::restore(&provider, &bob.export().unwrap()).unwrap().export().unwrap(), bob.export().unwrap());
    let mut rest = bytes[2].as_slice();
    let mut deposits = Vec::new();
    while let Some((label, tail)) = rest.split_first_chunk::<32>() {
        let (len, tail) = tail.split_first_chunk::<4>().unwrap();
        let (envelope, tail) = tail.split_at(u32::from_be_bytes(*len) as usize);
        deposits.push((Label::from_bytes(*label), envelope.to_vec()));
        rest = tail;
    }
    let [(honest_label, honest), (thief_label, thief)] = &deposits[..] else { panic!("two deposits") };
    assert!(matches!(bob.receive(&provider, honest_label, honest, 100, DAY, NOW), Ok(Received::Content { content, .. }) if content == text("before the theft")));
    assert_eq!(bob.receive(&provider, thief_label, thief, 102, DAY, NOW), Err(GroupError::Refused(Refusal::OlderEpoch)));
    assert_eq!(bob.watched_keys(NOW).iter().map(|k| k.epoch).collect::<Vec<_>>(), [1, 2]);
}

/// Attachment manifest with a media block: a 5 s voice memo at 16 kbit/s
/// with an 8-sample waveform, two replicas, sealed at 2025-10-24T00:00Z
/// with the default 48 h, its bytes 36..68 holding the first link.
#[test]
fn attachment_manifest_voice_fixture_decodes() {
    use qxp_core::attachment::{
        links_of, pack_voice, ClaimedMime, ExpiryHour, FileInfo, FileKind, Manifest, ManifestVersion, MediaInfo,
        ReplicaCount, SizeClass, Upload,
    };
    use qxp_core::model::VoiceBitrate;
    let memo = pack_voice(VoiceBitrate::Kbps16, &[1; 250 * 40], &[40; 250]).unwrap();
    let wave = vec![0, 32, 64, 96, 128, 160, 192, 224];
    let expiry = ExpiryHour::from_hours(1_761_264_000 / 3_600 + 48);
    let bytes = new_format_fixture("attachment-manifest-voice.bin", || {
        let info = FileInfo {
            kind: FileKind::Voice,
            mime: ClaimedMime::parse("audio/opus").unwrap(),
            name: None,
            media: Some(MediaInfo::new(FileKind::Voice, 5_000, wave.clone()).unwrap()),
        };
        Upload::prepare_file(&memo, info, &[3, 7], ReplicaCount::new(4).unwrap(), expiry).unwrap().manifest().encode().to_vec()
    });
    let manifest = Manifest::decode(&bytes).unwrap();
    assert_eq!((manifest.version(), manifest.kind(), manifest.len()), (ManifestVersion::V1, FileKind::Voice, 10_272));
    assert_eq!((manifest.size_class(), manifest.chunk_count().get()), (SizeClass::Small, 1));
    assert_eq!((manifest.replicas().get(), manifest.expiry()), (2, expiry));
    let media = manifest.media().unwrap();
    assert_eq!((media.duration_ms(), media.waveform()), (5_000, wave.as_slice()));
    assert!(links_of(&manifest, &memo).is_ok(), "the first link is the memo's");
    assert_ne!(manifest.content_hash(), qxp_core::attachment::ContentHash::of(&memo));
    assert_eq!(manifest.encode().as_slice(), bytes.as_slice());
}

/// Group snapshot with the feed position of the adding commit.
#[test]
fn snapshot_with_a_position_fixture_decodes() {
    use qxp_core::group::bans::BanList;
    use qxp_core::group::snapshot::GroupSnapshot;
    use qxp_core::model::MemberRef;
    let member = |b: u8| MemberRef(ContactKeyId::from_bytes([b; 32]));
    let snapshot = GroupSnapshot { bans: BanList::from_members(&[member(5)]).unwrap(), mutes: vec![(member(6), 1_794_000_000_000)], table: Default::default(), from_seq: Some(4_242), info: Default::default() };
    let snapshot_bytes = p3_fixture("snapshot-joined.bin", || snapshot.encode());
    assert_eq!(snapshot_bytes[0], 3);
    assert_eq!(GroupSnapshot::decode(&snapshot_bytes), Ok(snapshot.clone()));
    assert_eq!(snapshot.encode(), snapshot_bytes);
    assert!(GroupSnapshot::decode(&snapshot_bytes[..snapshot_bytes.len() - 1]).is_err());
    let mut other = snapshot_bytes.clone();
    other[0] = 4;
    assert!(GroupSnapshot::decode(&other).is_err(), "an unknown version");
}

/// A group message keeps the expiry time of the room's timer through the
/// message store; an unknown store version is refused.
#[test]
fn group_message_expiry_survives_the_message_store() {
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage};
    use qxp_core::model::{MessageId, MessageRecord, Seq, StoredContent, TextFormat};
    let record = MessageRecord {
        id: MessageId::from_bytes([0x81; 16]),
        conversation: ConversationId::from_bytes([0x82; 16]),
        author: Author::Me,
        content: StoredContent::Text { body: "gone in a minute".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false },
        sent_at_ms: 1_794_000_000_000,
        seq: Some(Seq(77)),
        status: MessageStatus::Acked,
        committed_at_ms: None,
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: Some(1_794_000_060_000),
        extras: Default::default(),
    };
    let page = MessagePage { conversation: record.conversation, index: 0, records: vec![record] };
    let bytes = encode_pages(std::slice::from_ref(&page)).unwrap();
    assert_eq!(decode_pages(&bytes).unwrap(), [page]);
    let mut other = bytes.clone();
    other[5] = 2;
    assert!(decode_pages(&other).is_err(), "an unknown version");
}
const P8: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/p8");

/// State blob (MLS storage values in CBOR) of a client holding two
/// conversations, one and two peer devices, written once by the `bench`
/// hooks with `QXP_WRITE_P8_FIXTURES` set.
#[test]
fn client_state_of_two_conversations_decodes() {
    use sha2::{Digest, Sha256};
    let path = Path::new(P8).join("bench.state");
    #[cfg(feature = "bench")]
    if !path.exists() && std::env::var_os("QXP_WRITE_P8_FIXTURES").is_some() {
        let mut client = qxp_core::client::bench::client().unwrap();
        client.bench_conversation(1).unwrap();
        client.bench_conversation(2).unwrap();
        std::fs::write(&path, client.export_state().unwrap()).unwrap();
    }
    let blob = std::fs::read(&path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&blob)), P8_STATE_DIGEST, "fixture rewritten");
    assert_eq!((&blob[..4], u16::from_be_bytes([blob[4], blob[5]])), (STATE_MAGIC.as_slice(), STATE_BLOB_VERSION));
    let mut restored = client(&blob);
    assert_eq!(restored.contacts().len(), 2);
    assert_eq!(restored.export_state().unwrap(), blob, "round trip");
}

const P8_STATE_DIGEST: &str = "776307ec0cda51c65e6a4dac8c110e24f688f5431b16b24e30b832a9c38568a0";

const W0: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/w0");

/// A fixture of the feature catalogue contract change, written by the
/// test that reads it when `QXP_WRITE_W0_FIXTURES` is set and the file is
/// missing; never rewritten. Its SHA-256 is pinned in [`W0_DIGESTS`].
fn w0_fixture(name: &str, bytes: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let path = Path::new(W0).join(name);
    if !path.exists() && std::env::var_os("QXP_WRITE_W0_FIXTURES").is_some() {
        std::fs::create_dir_all(W0).unwrap();
        std::fs::write(&path, bytes()).unwrap();
    }
    let read = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let pinned = W0_DIGESTS.iter().find(|(n, _)| *n == name).map(|(_, d)| *d);
    assert_eq!(Some(hex::encode(Sha256::digest(&read)).as_str()), pinned, "{name} was rewritten or is not pinned");
    read
}

const W0_DIGESTS: &[(&str, &str)] = &[
    ("app-attachment-extras.bin", "b24278e3dcc96be88ba7f666793b492e770e784c70eb9e429c4b49cdb29e6f49"),
    ("app-checklist.bin", "a83d7c0a745359a092d786c2be184915d48ee6926fce7953e67da441457edad5"),
    ("app-event.bin", "d238df3ba8573bb64dacef239276e082f82627ff2cf2552714b64742e066a1d0"),
    ("app-linkpreview.bin", "36b8baaaacafc47fd3dbdad843e18c66c7cdfabdd487f96fa9b235fcd814bad6"),
    ("app-note.bin", "d1064ba49cd7764e8994281517af10b6189be788f600048910a0d1eac2fb1754"),
    ("app-pin.bin", "0113d4fa316ca65befeeebdddc93b2bc53d9304b076ac2d372aebd19cb8b203c"),
    ("app-text-marked.bin", "f3c9b4ff826238c369e1fd413b1fce507429dd90afaeb5d2ca46d936e203b85b"),
    ("app-whiteboard.bin", "c6342bd3dec85998dfed8adccfd284cb963677ea50ca6aced57f5adf60296d5f"),
    ("features.messages", "99c7f7922535442526d07c64a3f318eb2bbe4f0e3da5e1b0be39098133620afa"),
    ("transfer-history.bin", "860208c35115bef57bf727bee1515e60ca120096c23a5ce3536f04df0f949c48"),
];

/// Content of the feature catalogue as application messages, and a
/// message store holding marks, metadata and feature content. Stores of
/// records without extras read with none.
#[test]
fn feature_content_and_message_store_fixtures_decode() {
    use qxp_core::attachment::Manifest;
    use qxp_core::client::message_store::{decode_pages, encode_pages, MessagePage, STORE_VERSION};
    use qxp_core::content::{self, Body};
    use qxp_core::model::{
        AlbumRef, AppContent, BoardOp, BoardOps, BoardPoint, BoardTool, ChecklistOp, ContentType, EventDetails, EventOp,
        LinkPreview, MediaMeta, MessageFlags, MessageId, MessageRecord, NoteOp, Pin, RecordExtras, Seq, Stroke,
        StoredContent, StoredPart, Text, TextFormat,
    };
    use qxp_core::proto;

    let id = |b: u8| MessageId::from_bytes([b; 16]);
    let at = 1_793_000_000_000;
    let message = |content: &AppContent, b: u8| {
        let (t, schema, body) = content::encode_content(content, id(b)).unwrap();
        proto::encode(&content::app_message(t, schema, body, &id(b), at, None, None))
    };
    let manifest = p2("attachment-manifest.bin");
    let contents: Vec<(&str, AppContent)> = vec![
        (
            "app-text-marked.bin",
            AppContent::Text(Text {
                body: "**à demain**".into(),
                format: TextFormat::Markdown,
                reply_to: None,
                thread_root: None,
                mentions: Vec::new(),
                everyone: false,
                flags: MessageFlags { silent: true, forwarded: true, view_once: false },
            }),
        ),
        ("app-pin.bin", AppContent::Pin(Pin { target: id(0x50), pinned: true })),
        (
            "app-linkpreview.bin",
            AppContent::LinkPreview(LinkPreview {
                target: id(0x51),
                url: "https://example.org/".into(),
                title: Some("Example".into()),
                description: Some("Un exemple".into()),
                image: None,
                size_bucket: None,
                count: None,
            }),
        ),
        (
            "app-checklist.bin",
            AppContent::Checklist(ChecklistOp::Create {
                title: "Courses".into(),
                items: vec!["pain".into(), "œufs".into()],
                others_add: true,
                others_mark: true,
            }),
        ),
        (
            "app-event.bin",
            AppContent::Event(EventOp::Create(EventDetails {
                title: "Dîner".into(),
                description: None,
                starts_at_ms: at + 86_400_000,
                ends_at_ms: Some(at + 90_000_000),
                all_day: false,
                place: Some("Lyon".into()),
            })),
        ),
        ("app-note.bin", AppContent::SharedNote(NoteOp::Update { note: id(0x52), update: vec![1, 2, 3, 4] })),
        (
            "app-whiteboard.bin",
            AppContent::Whiteboard(BoardOps {
                board: None,
                ops: vec![
                    BoardOp::Stroke(Stroke { id: 1, tool: BoardTool::Pen, color: 0x2090ea, width: 4, points: vec![BoardPoint(0, 0), BoardPoint(65_535, 32_768)] }),
                    BoardOp::Lock { locked: true },
                ],
            }),
        ),
    ];
    for (n, (name, content)) in contents.iter().enumerate() {
        let b = 0x40 + u8::try_from(n).unwrap();
        let bytes = w0_fixture(name, || message(content, b));
        assert_eq!(bytes, message(content, b), "{name}: the encoder moved");
        assert_eq!(content::decode_unnamed(&bytes).unwrap().body, Body::Content(content.clone()), "{name}");
    }
    let described = MediaMeta { alt_text: Some("un chat".into()), ..MediaMeta::default() };
    let flags = MessageFlags { view_once: true, ..MessageFlags::default() };
    let attachment = w0_fixture("app-attachment-extras.bin", || {
        let body = proto::encode(&proto::AttachmentMsg {
            manifest: manifest.clone(),
            thumbnail: Vec::new(),
            flags: proto::flag::SILENT | proto::flag::FORWARDED,
            alt_text: String::new(),
            album: None,
        });
        proto::encode(&content::app_message(ContentType::Attachment, 2, body, &id(0x48), at, None, None))
    });
    let Body::Attachment(read) = content::decode_unnamed(&attachment).unwrap().body else { panic!("attachment expected") };
    assert_eq!(Manifest::decode(&read.manifest).unwrap().encode().as_slice(), manifest.as_slice());
    assert_eq!((read.flags, read.meta), (MessageFlags { silent: true, forwarded: true, view_once: false }, MediaMeta::default()));

    let conversation = ConversationId::from_bytes([3; 16]);
    let record = |b: u8, content: StoredContent, extras: RecordExtras| MessageRecord {
        id: id(b),
        conversation,
        author: Author::Peer { leaf: 7, contact_key: ContactKeyId::from_bytes([4; 32]) },
        content,
        sent_at_ms: at,
        seq: Some(Seq(u64::from(b))),
        status: MessageStatus::Received,
        committed_at_ms: Some(at + 500),
        edits: Vec::new(),
        reactions: Vec::new(),
        expires_at_ms: None,
        extras,
    };
    let (t, schema, checklist) = content::encode_content(&contents[3].1, id(0x60)).unwrap();
    let records = vec![
        record(
            0x60,
            StoredContent::Feature { content_type: t.code(), schema, body: checklist },
            RecordExtras { pinned: true, ..RecordExtras::default() },
        ),
        record(
            0x61,
            StoredContent::Text {
                body: "**gras**".into(),
                format: TextFormat::Markdown,
                reply_to: None,
                thread_root: None,
                mentions: Vec::new(),
                everyone: false,
            },
            RecordExtras { flags: MessageFlags { forwarded: true, ..MessageFlags::default() }, saved: true, ..RecordExtras::default() },
        ),
        record(
            0x62,
            StoredContent::Attachment { full: StoredPart { manifest: manifest.clone(), replica: Some(1) }, thumbnail: None },
            RecordExtras { flags, meta: described, ..RecordExtras::default() },
        ),
        record(
            0x63,
            StoredContent::Attachment { full: StoredPart { manifest: manifest.clone(), replica: Some(1) }, thumbnail: None },
            RecordExtras { meta: MediaMeta { album: Some(AlbumRef { first: id(0x62), index: 1, count: 2 }), ..MediaMeta::default() }, ..RecordExtras::default() },
        ),
    ];
    let pages = vec![MessagePage { conversation, index: 0, records }];
    let store = w0_fixture("features.messages", || encode_pages(&pages).unwrap());
    assert_eq!(u16::from_be_bytes([store[4], store[5]]), STORE_VERSION);
    assert_eq!(STORE_VERSION, 1);
    assert_eq!(decode_pages(&store).unwrap(), pages);
    assert_eq!(encode_pages(&pages).unwrap(), store, "the store encoder moved");
    assert_eq!(pages[0].records[0].current_content(), contents[3].1);
    for other in [0, STORE_VERSION + 1] {
        let mut bad = store.clone();
        bad[4..6].copy_from_slice(&other.to_be_bytes());
        assert!(decode_pages(&bad).is_err(), "version {other}");
    }
    // Records written without extras keep none.
    let committed = |name: &str| p3_fixture(name, || unreachable!("{name} is committed"));
    for other in [p2("attachments.messages"), committed("mentions.messages"), committed("poll.messages"), p2("tombstone.messages")] {
        let pages = decode_pages(&other).unwrap();
        assert!(!pages.is_empty());
        assert!(pages.iter().flat_map(|p| &p.records).all(|r| r.extras == RecordExtras::default()));
    }
}

/// A household history transfer, format 1: our name and bio, one
/// contact, one blocked key and one conversation of one message without
/// extras, written before the entries the devices keep alike. It reads back
/// to the same bytes and the empty field; another format byte is refused.
#[test]
fn household_transfer_fixture_decodes() {
    use qxp_core::household::sync::{Transfer, TRANSFER_FORMAT};
    use qxp_core::model::RecordExtras;

    let bytes = w0_fixture("transfer-history.bin", || unreachable!("committed"));
    assert_eq!((bytes[0], TRANSFER_FORMAT), (1, 1));
    let t = Transfer::decode(&bytes).unwrap();
    assert_eq!((t.format, t.source.as_str(), t.contacts.len(), t.blocked.len(), t.history.len()), (TRANSFER_FORMAT, "Pixel phone", 1, 1, 1));
    assert_eq!((t.display_name.as_str(), t.profile.bio.as_deref()), ("Alice", Some("on the phone")));
    let m = &t.history[0].messages[0];
    assert_eq!((m.text(), m.committed_at_ms), (Some("kept for the laptop"), Some(1_793_000_001_000)));
    assert_eq!(m.extras, RecordExtras::default());
    // Written before the last field: read back with it empty.
    assert_eq!(t.latest.entries().unwrap(), []);
    assert_eq!(t.encode().unwrap().as_slice(), [bytes.as_slice(), &[0]].concat());
    let mut other = bytes.clone();
    other[0] = 2;
    assert!(Transfer::decode(&other).is_err());
}

/// A report to the admins as the first version wrote it: its padded text,
/// and the copy sealed for the admin device of seed `[7; 32]`.
#[test]
fn report_fixtures_decode() {
    use qxp_core::report::{list_hash, seal, ReportedMessage, ReaderKey, Report, ReportKind, ReportPlace, ReportReason};
    let report = Report {
        number: [3; 16],
        kind: ReportKind::Message,
        reason: ReportReason::Impersonation,
        place: ReportPlace::Ker,
        name: "Yann Le Bihan".into(),
        at_name: "yann.lb".into(),
        room: "Korriganed".into(),
        post: None,
        messages: vec![ReportedMessage { text: "Je suis l'équipe".into(), cut: true, edited: true, attachment: true }],
        words: "Ce n'est pas lui".into(),
        diagnostics: String::new(),
    };
    let text = p3_fixture("report-text.bin", || report.encode().unwrap().to_vec());
    assert_eq!(Report::decode(&text).unwrap(), report);
    assert_eq!(&report.encode().unwrap()[..], &text[..]);
    let reader = ReaderKey::derive(&qxp_core::sig::MlDsa65Key::from_seed(&[7; 32])).unwrap();
    let list = list_hash([&reader.public()[..]]);
    let part = p3_fixture("report-part.bin", || seal(&text, &[reader.public()], &[9; 32]).unwrap().1);
    assert_eq!(reader.open(&part, &list, &[9; 32]).unwrap(), report);
}
