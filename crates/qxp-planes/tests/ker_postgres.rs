//! Real PostgreSQL Kêr scenarios (slices ker-1d/1c): a Kêr
//! state-log channel appends entries and reads them back append-only and
//! byte-identical. A second reader verifies the witnessed channel head and
//! entries, folds the Kêr state and checks a staff-signed membership
//! certificate. PostgreSQL required (`common`, `QXP_TEST_POSTGRES_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{Options, Planes};
use qxp_core::channel::{ChannelId, ChannelText, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, Post, SignedEntry};
use qxp_core::ker::GENESIS_TEXT;
use qxp_core::sig::{IdentityKey, MlDsa44Key};
use sqlx::Row;

fn today() -> u32 {
    qxp_planes::today()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ker_state_log_appends_and_reads_on_postgres() {
    let root = IdentityKey::generate().unwrap();
    let planes = Planes::start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let id = ChannelId::of_root(&root.public());
    let hub = planes.poste.channel.as_ref().unwrap();
    let rooted = |body| SignedEntry::sign_root(body, &root).unwrap().encode();

    // A Kêr state log starts with genesis named `ker`.
    hub.append(&rooted(EntryBody::Genesis(Genesis {
        created_day: today(),
        name: DisplayName::new(GENESIS_TEXT.into()).unwrap(),
        description: ChannelText::new(GENESIS_TEXT.into()).unwrap(),
        listed: false,
    })))
    .await
    .unwrap();

    // Certify a staff moderator; read size before appending sealed ops.
    let staff = MlDsa44Key::generate().unwrap();
    hub.append(&rooted(EntryBody::ModeratorCert(Box::new(ModeratorCert {
        public: staff.public(),
        serial: 1,
        not_before_day: today(),
        not_after_day: today() + 365,
        display_name: DisplayName::new("owner".into()).unwrap(),
    }))))
    .await
    .unwrap();

    let size_before = hub.size().await;
    assert!(size_before >= 2, "genesis + cert appended");

    // Append more Kêr entries; nothing is overwritten.
    let first_len = read_leaves(&planes, &id, 0).await.len();
    append_ker_marker(&planes, &id, &staff, 1, "ker-entry-1").await;
    let mid = read_leaves(&planes, &id, 0).await.len();
    append_ker_marker(&planes, &id, &staff, 2, "ker-entry-2").await;
    let after = read_leaves(&planes, &id, 0).await;

    // Append-only, ordered, byte-identical read-back.
    assert!(mid > first_len);
    assert!(after.len() > mid);
    assert_eq!(hub.size().await, after.len() as u64);
    // idx contiguous from 0.
    let mut idxs: Vec<i64> = after.iter().map(|(i, _)| *i).collect();
    let mut sorted = idxs.clone();
    sorted.sort();
    assert_eq!(idxs, sorted);
    idxs.dedup();
    assert_eq!(idxs.len(), after.len());
    assert_eq!(after[0].0, 0);
    // Earlier leaves unchanged.
    let again = read_leaves(&planes, &id, 0).await;
    assert_eq!(after, again);
    // Read window from an offset matches the tail.
    let tail = read_leaves(&planes, &id, mid as i64).await;
    assert_eq!(tail, after[mid..]);

    planes.cleanup().await;
}

async fn append_ker_marker(planes: &Planes, id: &ChannelId, staff: &MlDsa44Key, seq: u64, text: &str) {
    let hub = planes.poste.channel.as_ref().unwrap();
    let post = Post { moderator: ModeratorId(staff.key_id()), seq, day: today(), reply_to: None, text: ChannelText::new(text.into()).unwrap() };
    let entry = SignedEntry::sign_moderator(EntryBody::Post(post), id, staff).unwrap().encode();
    hub.append(&entry).await.unwrap();
}

async fn read_leaves(planes: &Planes, id: &ChannelId, from: i64) -> Vec<(i64, Vec<u8>)> {
    let mut db = planes.poste_db().await;
    sqlx::query("SELECT idx, leaf FROM log_leaves WHERE log = $1 AND idx >= $2 ORDER BY idx")
        .bind(&id.0[..])
        .bind(from)
        .fetch_all(&mut db)
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get::<i64, _>("idx"), r.get::<Vec<u8>, _>("leaf")))
        .collect()
}

/// A verified channel read, followed by the Kêr fold and a certificate
/// check. This is a real anonymous LOG_SUBSCRIBE read of the PostgreSQL
/// Poste, not direct construction of trusted events.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_postgres_channel_folds_ker_state_and_checks_member_certificates() {
    use qxp_core::channel::{Sealed, SealedBytes};
    use qxp_core::group::member_of;
    use qxp_core::ker::cert::{cert_valid, MemberCert};
    use qxp_core::ker::ops::{KerRole, KerRoomEntry, NONE, ROOM_TEXT};
    use qxp_core::ker::{KerRule, Op, SealedAt};
    use qxp_core::model::{KerId, Permissions};

    assert!(std::env::var("QXP_TEST_POSTGRES_URL").is_ok(), "QXP_TEST_POSTGRES_URL must be set");
    let root = IdentityKey::generate().unwrap();
    let planes = Planes::start(Options { channel_root: Some(root.public()), ..Options::default() }).await;
    let id = ChannelId::of_root(&root.public());
    let ker = KerId::of_root(&root.public());
    let hub = planes.poste.channel.as_ref().unwrap();
    let staff = MlDsa44Key::generate().unwrap();
    let moderator = ModeratorId(staff.key_id());
    let persona = IdentityKey::generate().unwrap();
    let owner = member_of(&persona.public());
    let read_key = qxp_core::kdf::random::<32>().unwrap();
    let room = [0x42; 32];

    hub.append(
        &SignedEntry::sign_root(
            EntryBody::Genesis(Genesis {
                created_day: today(),
                name: DisplayName::new(GENESIS_TEXT.into()).unwrap(),
                description: ChannelText::new(GENESIS_TEXT.into()).unwrap(),
                listed: false,
            }),
            &root,
        )
        .unwrap()
        .encode(),
    )
    .await
    .unwrap();
    hub.append(
        &SignedEntry::sign_root(
            EntryBody::ModeratorCert(Box::new(ModeratorCert {
                public: staff.public(),
                serial: 1,
                not_before_day: today(),
                not_after_day: today() + 365,
                display_name: DisplayName::new("owner".into()).unwrap(),
            })),
            &root,
        )
        .unwrap()
        .encode(),
    )
    .await
    .unwrap();

    let access = Permissions::from_bits_retain(Permissions::VIEW.bits() | Permissions::SEND.bits());
    let ops = vec![
        Op::PutStaff { staff: moderator, member: owner, roles: 0 },
        Op::SetEveryone(access),
        Op::PutRole(KerRole { id: 1, name: "Team".into(), colour: 0x112233, perms: Permissions::MUTE, flags: 0 }),
        Op::PutRoom(Box::new(KerRoomEntry {
            group_id: room,
            kind: ROOM_TEXT,
            category: NONE,
            position: 0,
            name: "general".into(),
            topic: String::new(),
            request_public: [3; qxp_core::household::pairing::XWING_PK_LEN],
            join_link: [4; 32],
            overwrites: Vec::new(),
        })),
    ];
    let at = SealedAt { channel: id, staff: moderator, seq: 1, day: today() };
    let sealed = qxp_core::ker::seal(&read_key, 0, &at, &ker, &ops).unwrap();
    hub.append(
        &SignedEntry::sign_moderator(
            EntryBody::Sealed(Sealed { moderator, seq: 1, day: today(), sealed: SealedBytes::new(sealed).unwrap() }),
            &id,
            &staff,
        )
        .unwrap()
        .encode(),
    )
    .await
    .unwrap();
    // A clear post is stored by the generic channel layer but rejected by
    // every Kêr reader; it changes no Kêr state.
    append_ker_marker(&planes, &id, &staff, 2, "clear posts are not Kêr state").await;
    let size = hub.size().await;
    let tokens = subscribe_tokens(&planes, 2).await;
    let log = read_verified_ker(&planes, &id, &root, read_key, size, &tokens[0]).await;
    assert_eq!(log.size(), size);
    let state = log.head();
    assert_eq!(state.owner_member(), Some(owner));
    assert_eq!(state.everyone, access);
    assert!(state.roles.contains_key(&1));
    assert!(state.rooms.contains_key(&room));
    assert!(state.rejected.iter().any(|(_, rule)| *rule == KerRule::ClearEntry));
    assert_eq!(state.staff_key(&moderator).map(|(public, _, _)| public), Some(staff.public()));

    // The staff public key and validity days came from the verified
    // PostgreSQL channel, not from the test's trust setup.
    let member = member_of(&IdentityKey::generate().unwrap().public());
    let cert = MemberCert::issue(ker, member, 1 << 1, u64::from(today()) * 86_400_000 + 1_000, &staff).unwrap();
    assert_eq!(cert_valid(&state, &cert, member), Ok(()));
    let mut foreign = cert;
    foreign.ker = KerId::from_bytes([9; 32]);
    foreign.signature = staff.sign(&foreign.message(), qxp_core::ker::cert::MEMBER_CERT_CONTEXT).unwrap();
    assert_eq!(cert_valid(&state, &foreign, member), Err(KerRule::CertForeign));

    // An independent verified replay reaches the same roots and state.
    let replay = read_verified_ker(&planes, &id, &root, read_key, size, &tokens[1]).await;
    assert_eq!(replay.head(), state);
    for boundary in 0..=size {
        assert_eq!(replay.root_at(boundary), log.root_at(boundary), "root at {boundary}");
    }
    planes.cleanup().await;
}

const CHANNEL_FEED: u32 = 2;
const WAIT: std::time::Duration = std::time::Duration::from_secs(15);
type Record = (u8, u64, Vec<u8>);

async fn subscribe_tokens(planes: &Planes, n: u32) -> Vec<Vec<u8>> {
    use qxp_core::tokens::Context;
    let mut client = qxp_core::client::Client::new(planes.client_config(), common::NativePlatform::boxed(), None).unwrap();
    let login = format!("ker-reader-{}", hex::encode(qxp_core::kdf::random::<3>().unwrap()));
    client.register(&login, "a long enough password", "R").await.unwrap();
    client.refill_tokens(Context::Subscribe, today(), n).await.unwrap();
    let tokens: Vec<Vec<u8>> = client.state().tokens.iter().filter(|token| token.context == Context::Subscribe.code()).map(|token| token.token.clone()).collect();
    assert!(tokens.len() >= n as usize);
    tokens
}

async fn next_records(ws: &mut common::NativeWs) -> Option<Vec<Record>> {
    use futures::StreamExt;
    use qxp_wire::{decode_message, Direction};
    use tokio_tungstenite::tungstenite::Message;
    loop {
        match tokio::time::timeout(WAIT, ws.next()).await.expect("PostgreSQL Poste reader silent") {
            Some(Ok(Message::Binary(bytes))) => {
                let parsed = decode_message(&bytes, Direction::ServerToClient).unwrap();
                return Some(parsed.records().map(|record| (record.op, record.rid, record.body.to_vec())).collect());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => panic!("text frame on a binary feed"),
            None | Some(Ok(Message::Close(_)) | Err(_)) => return None,
        }
    }
}

async fn read_verified_ker(planes: &Planes, id: &ChannelId, root: &IdentityKey, read_key: [u8; 32], size: u64, token: &[u8]) -> qxp_core::ker::KerLog {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use futures::SinkExt;
    use qxp_core::channel::{
        leaf_of_envelope, ChannelCheckpoint, ChannelTrust, ChannelUpdate, ChannelVerifier, LEAF_MAX_LEN,
    };
    use qxp_core::client::rpc::hello_message;
    use qxp_core::ker::reader::append_verified;
    use qxp_core::sig::MlDsa65Public;
    use qxp_wire::body::{Checkpoint, Item, LogSubscribe, Subscribed, LOG_SUBSCRIBE_LEN};
    use qxp_wire::{op, Direction, Flags, MessageBuilder, Plane};
    use tokio_tungstenite::tungstenite::Message;

    let mut ws = common::raw_connect(&format!("{}/v2/poste/feed", planes.ws_base), None, true).await.unwrap();
    ws.send(Message::Binary(hello_message(Plane::Poste).unwrap())).await.unwrap();
    assert_eq!(next_records(&mut ws).await.unwrap()[0].0, op::WELCOME);
    let mut body = [0u8; LOG_SUBSCRIBE_LEN];
    LogSubscribe { log: &id.0, from_seq: 0, token }.encode(&mut body).unwrap();
    let mut message = MessageBuilder::new(Direction::ClientToServer);
    message.push(op::LOG_SUBSCRIBE, Flags::NONE, 1, &body).unwrap();
    ws.send(Message::Binary(message.finish().unwrap())).await.unwrap();
    let records = next_records(&mut ws).await.unwrap();
    assert_eq!(records[0].0, op::SUBSCRIBED, "{records:?}");
    assert_eq!(Subscribed::decode(&records[0].2).unwrap().head_seq, size);

    let mut leaves = Vec::new();
    let checkpoint = 'read: loop {
        for (code, _, body) in next_records(&mut ws).await.expect("channel reader closed") {
            match code {
                op::ITEM => {
                    let item = Item::decode(&body).unwrap();
                    assert_eq!(item.label, &id.0[..]);
                    let envelope: &[u8; LEAF_MAX_LEN] = item.envelope.try_into().unwrap();
                    leaves.push(leaf_of_envelope(envelope).unwrap().to_vec());
                }
                op::CHECKPOINT => {
                    let checkpoint = Checkpoint::decode(&body).unwrap();
                    assert_eq!((checkpoint.feed_id, checkpoint.epoch, checkpoint.first_seq), (CHANNEL_FEED, 0, 0));
                    if checkpoint.tree_size == size {
                        break 'read body;
                    }
                    assert!(checkpoint.tree_size < size);
                }
                other => panic!("unexpected op {other:#x} on a Kêr log connection"),
            }
        }
    };
    ws.close(None).await.unwrap();
    assert_eq!(leaves.len() as u64, size);

    let witness = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    let trust = ChannelTrust {
        root: root.public(),
        checkpoint_key: MlDsa65Public::from_bytes(&B64.decode(&planes.pinned.checkpoint_key).unwrap()).unwrap(),
        witnesses: vec![MlDsa65Public::from_bytes(&witness.public()).unwrap()],
        threshold: 1,
    };
    let mut verifier = ChannelVerifier::new(trust).unwrap();
    let cp = ChannelCheckpoint::from_wire(id, CHANNEL_FEED, &checkpoint).unwrap();
    let url = format!("{}/v2/poste/channel-cosignatures?size={size}&channel={}", planes.http_base, hex::encode(id.0));
    let list: Vec<String> = reqwest::get(url).await.unwrap().json().await.unwrap();
    let cosignatures: Vec<Vec<u8>> = list.iter().map(|cosignature| B64.decode(cosignature).unwrap()).collect();
    let events = verifier.update(&ChannelUpdate { checkpoint: &cp.encode(), cosignatures: &cosignatures, leaves: &leaves }).unwrap();
    let mut log = qxp_core::ker::KerLog::new(&root.public(), vec![read_key]);
    let appended = append_verified(&mut log, &verifier, &events, &leaves).unwrap();
    assert!(appended >= 4, "genesis, staff certificate, sealed state and clear post");
    log
}
