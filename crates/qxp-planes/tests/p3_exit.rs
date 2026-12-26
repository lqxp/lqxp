//! Groups through the real planes, PostgreSQL and five native clients.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::time::{Duration, Instant};

use common::hostile::FeedRelay;
use common::{NativePlatform, Options, Planes};
use qxp_core::bundle::{self, BundleKind, Carried, ReplicaCount};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::group::{member_of, GroupDevice, HandshakeOut};
use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use qxp_core::household::group::{group_context_extensions, DeviceGroup, DeviceLeaf, LeafKey, Roster};
use qxp_core::model::{
    AdminAction, ClientEvent, ConversationId, ExpiryTimer, GroupKind, GroupPolicyChange, GroupRole, GroupView, MemberRef, OutgoingContent, PollCreate, SentId,
};
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;
use qxp_core::{kdf, CoreError};
use sqlx::Row;

const NAMES: [&str; 5] = ["alice", "bob", "carol", "dave", "erin"];

type Member = (Client, FeedConn);

fn options() -> Options {
    Options { checkpoint_push_ms: 500, tokens_per_minute: 10_000, ..Options::default() }
}

async fn profile(planes: &Planes, login: &str) -> Member {
    profile_with(planes.client_config(), login).await
}

async fn profile_with(mut config: qxp_core::client::ClientConfig, login: &str) -> Member {
    config.join_batch_ms = 500;
    let mut c = Client::new(config, NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    // Wallets for a 200-message burst and the commits of the tests.
    for context in [Context::Deposit, Context::ObjectPut, Context::ObjectGet] {
        while c.token_count(context) < 96 {
            c.refill_tokens(context, qxp_planes::today(), 64).await.unwrap();
        }
    }
    let feed = c.connect_feed().await.unwrap();
    (c, feed)
}

async fn profiles(planes: &Planes) -> Vec<Member> {
    let mut out = Vec::new();
    for name in NAMES {
        out.push(profile(planes, name).await);
    }
    out
}

fn view(client: &Client, group: ConversationId) -> Option<GroupView> {
    client.groups().into_iter().find(|g| g.conversation == group)
}

fn epoch(client: &Client, group: ConversationId) -> u64 {
    view(client, group).unwrap().epoch.0
}

fn has(client: &Client, group: ConversationId, text: &str) -> bool {
    client.message_page(group, None, 200).is_ok_and(|page| page.iter().any(|m| m.text() == Some(text)))
}

fn me(client: &Client, group: ConversationId) -> MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

fn role_of(client: &Client, group: ConversationId, member: MemberRef) -> Option<GroupRole> {
    client.group_members(group).unwrap().into_iter().find(|m| m.member == member).and_then(|m| m.role)
}

fn say(body: &str) -> OutgoingContent {
    OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false }
}

/// Every client in `set` reads its feed and runs its maintenance, in turn,
/// until `done` holds.
async fn sync_all(clients: &mut [Member], set: &[usize], secs: u64, what: &str, done: impl Fn(&[Member]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !done(clients) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for: {what}; {:?}",
            set.iter().map(|&i| (NAMES[i], clients[i].0.groups(), clients[i].0.diagnostics().drops)).collect::<Vec<_>>()
        );
        for &i in set {
            let (client, conn) = &mut clients[i];
            // A failed run is retried by the next round.
            let _ = client.maintenance().await;
            if client.sync_feed(conn, 100).await.unwrap() == FeedStatus::Reconnect {
                // A refused reconnect (the Poste's rate guard answers
                // `Quota`) is tried again on the next round, as the
                // client's own reconnect loop does.
                match client.connect_feed().await {
                    Ok(fresh) => *conn = fresh,
                    Err(e) => {
                        eprintln!("{}: reconnect refused: {e:?}", NAMES[i]);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }
}

/// A Community room of the five profiles built by one batched add from
/// Alice (the owner).
async fn room(clients: &mut [Member]) -> ConversationId {
    let group = clients[0].0.create_group("Exit", GroupKind::Community).unwrap();
    let group_id = clients[0].0.group_id(group).unwrap();
    let kps: Vec<Vec<u8>> = clients[1..].iter_mut().zip(&NAMES[1..]).map(|((c, _), name)| c.group_key_package(&group_id, name).unwrap()).collect();
    clients[0].0.add_group_members(group, &kps).await.unwrap();
    let invitations = clients[0].0.group_invitations(group).unwrap();
    for ((c, _), invitation) in clients[1..].iter_mut().zip(&invitations) {
        assert_eq!(c.join_group(invitation, "Exit").await.unwrap(), group);
    }
    for (c, _) in clients.iter_mut() {
        c.take_events();
    }
    group
}

fn all() -> Vec<usize> {
    (0..NAMES.len()).collect()
}

/// Clients in `set` agree on the epoch, the member list and the roles.
fn agree(clients: &[Member], set: &[usize], group: ConversationId) -> bool {
    let state = |c: &Client| {
        let mut members: Vec<(MemberRef, Option<GroupRole>)> = c.group_members(group).ok()?.into_iter().map(|m| (m.member, m.role)).collect();
        members.sort_by_key(|(m, _)| *m.0.as_bytes());
        Some((epoch(c, group), members))
    };
    let first = state(&clients[set[0]].0);
    first.is_some() && set.iter().all(|&i| state(&clients[i].0) == first)
}

/// Community room with an approval link: four people ask through one
/// link, the owner accepts three and refuses one; the three are in, the
/// fourth holds nothing of the group, and everyone agrees on the members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_community_room_with_an_approval_link() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = c[0].0.create_group("Climbing", GroupKind::Community).unwrap();
    assert_eq!(view(&c[0].0, group).unwrap().kind, GroupKind::Community);
    let link = c[0].0.create_group_invite(group, 10, true, 2).await.unwrap();
    for (i, name) in NAMES.iter().enumerate().skip(1) {
        assert_eq!(c[i].0.join_group_by_link(&link, name).await.unwrap(), "Climbing");
    }
    sync_all(&mut c, &[0], 60, "four requests", |c| c[0].0.group_join_requests(group).unwrap().len() == 4).await;
    for r in c[0].0.group_join_requests(group).unwrap() {
        let accept = r.display_name != "erin";
        c[0].0.decide_join_request(group, &r.request, accept).await.unwrap();
    }
    sync_all(&mut c, &[0, 1, 2, 3], 90, "three members in", |c| {
        view(&c[0].0, group).unwrap().devices == 4 && (1..4).all(|i| view(&c[i].0, group).is_some_and(|v| !v.removed))
    })
    .await;
    sync_all(&mut c, &all(), 30, "same members everywhere", |c| agree(c, &[0, 1, 2, 3], group)).await;
    assert!(view(&c[4].0, group).is_none(), "the refused requester holds no group");
    c[0].0.send(group, say("welcome")).await.unwrap();
    sync_all(&mut c, &all(), 60, "members read", |c| (1..4).all(|i| has(&c[i].0, group, "welcome"))).await;
    assert!(!has(&c[4].0, group, "welcome"));
    planes.cleanup().await;
}

/// Roles, mute, ban, kick and chat lock, each seen by every
/// member, and the admin log of each member records them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_roles_mute_ban_kick_and_chat_lock() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();

    // Roles: Bob admin, Carol moderator, both from the owner; neither a
    // plain member nor an admin may grant one.
    assert!(matches!(c[3].0.set_group_role(group, m[4], Some(GroupRole::Moderator)).await, Err(CoreError::Conflict(_))));
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| c.iter().all(|(cl, _)| role_of(cl, group, m[1]) == Some(GroupRole::Admin))).await;
    assert!(matches!(c[1].0.set_group_role(group, m[2], Some(GroupRole::Moderator)).await, Err(CoreError::Conflict(_))));
    c[0].0.set_group_role(group, m[2], Some(GroupRole::Moderator)).await.unwrap();
    sync_all(&mut c, &all(), 60, "carol moderator", |c| c.iter().all(|(cl, _)| role_of(cl, group, m[2]) == Some(GroupRole::Moderator))).await;

    // Mute: the moderator mutes Dave; his client refuses to write, the
    // others see it; unmuted, he writes again.
    let until = qxp_planes::now_ms() + 60_000;
    c[2].0.mute_group_member(group, m[3], Some(until)).await.unwrap();
    sync_all(&mut c, &all(), 60, "dave muted", |c| {
        c.iter().all(|(cl, _)| cl.group_members(group).unwrap().iter().any(|x| x.member == m[3] && x.muted_until_ms == Some(until)))
    })
    .await;
    assert!(matches!(c[3].0.send(group, say("muted?")).await, Err(CoreError::Conflict(_))));
    c[2].0.mute_group_member(group, m[3], None).await.unwrap();
    sync_all(&mut c, &[3], 60, "dave unmuted", |c| c[3].0.group_members(group).unwrap().iter().all(|x| x.muted_until_ms.is_none())).await;
    c[3].0.send(group, say("back")).await.unwrap();
    sync_all(&mut c, &all(), 60, "dave read", |c| [0, 1, 2, 4].iter().all(|&i| has(&c[i].0, group, "back"))).await;

    // Chat lock: only members with a role write.
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sync_all(&mut c, &all(), 60, "locked", |c| c.iter().all(|(cl, _)| view(cl, group).unwrap().locked)).await;
    assert!(matches!(c[4].0.send(group, say("locked?")).await, Err(CoreError::Conflict(_))));
    c[2].0.send(group, say("moderator writes")).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(false), ..GroupPolicyChange::default() }).await.unwrap();
    sync_all(&mut c, &all(), 60, "unlocked", |c| c.iter().all(|(cl, _)| !view(cl, group).unwrap().locked && has(cl, group, "moderator writes"))).await;

    // Kick: the admin removes Erin; ban: the admin bans Dave.
    c[1].0.remove_group_member(group, m[4]).await.unwrap();
    sync_all(&mut c, &all(), 90, "erin kicked", |c| view(&c[4].0, group).unwrap().removed && (0..4).all(|i| view(&c[i].0, group).unwrap().devices == 4)).await;
    c[1].0.ban_group_members(group, &[m[3]]).await.unwrap();
    sync_all(&mut c, &[0, 1, 2, 3], 90, "dave banned", |c| {
        view(&c[3].0, group).unwrap().removed && (0..3).all(|i| c[i].0.group_bans(group).unwrap() == vec![m[3]] && view(&c[i].0, group).unwrap().devices == 3)
    })
    .await;
    for i in 0..3 {
        let log: Vec<AdminAction> = c[i].0.group_admin_log(group).unwrap().into_iter().map(|l| l.action).collect();
        for expected in [
            AdminAction::RoleChanged { member: m[1], role: Some(GroupRole::Admin) },
            AdminAction::RoleChanged { member: m[2], role: Some(GroupRole::Moderator) },
            AdminAction::Muted { member: m[3], until_ms: until },
            AdminAction::Banned { member: m[3] },
        ] {
            assert!(log.contains(&expected), "{}: {expected:?} missing from {log:?}", NAMES[i]);
        }
    }
    planes.cleanup().await;
}

/// A device that is in the group but runs a modified client: a bare group
/// device of Erin's, added by Alice like any member.
struct Forger {
    provider: qxp_core::mls::Provider,
    device: GroupDevice,
    member: MemberRef,
    signature_public: Vec<u8>,
    identity: Vec<u8>,
    group_id: [u8; 32],
}

/// The forger's key package for `group_id`.
fn forger_leaf(group_id: [u8; 32]) -> (qxp_core::mls::Provider, DeviceLeaf, MemberRef, Vec<u8>, Vec<u8>) {
    let ck = IdentityKey::generate().unwrap();
    let key = LeafKey::generate().unwrap();
    let cert = DeviceConvCert::issue(&ck, group_id, key.public(), DeviceRole::Authority, qxp_planes::today()).unwrap();
    let identity = member_credential(&ck.public(), &cert);
    let signature_public = key.public().to_vec();
    (qxp_core::mls::Provider::default(), key.certify(identity.clone()), member_of(&ck.public()), signature_public, identity)
}

/// Uploads and deposits a commit the forger built, as its client would.
async fn send_forged(writer: &mut Client, forger: &mut Forger, commit: Vec<u8>) {
    let out = HandshakeOut { proposals: Vec::new(), commit, welcome: None, joiners: 0 };
    let id = SentId::from_bytes(kdf::random().unwrap());
    let params = *writer.slot_params();
    let at = qxp_core::group::LabelAt { params: &params, slot: writer.slot_now(), accepts: 1 };
    let sealed = forger.device.seal_commit(&forger.provider, &out, id, ReplicaCount::STANDARD_MAX, qxp_planes::now_ms(), at).unwrap().unwrap();
    for chunk in &sealed.commit.chunks {
        qxp_core::seams::Poste::chunk_put(writer, chunk, sealed.commit.ttl_hours).await.unwrap();
    }
    writer.deposit_group(&sealed.pointer).await.unwrap();
}

/// A forged role change is rejected by every client: a plain member's
/// modified client commits a policy that makes it admin; every member
/// skips the commit, counts it, and keeps the epoch and roles it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_forged_role_change_rejected_by_every_client() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = c[0].0.create_group("Exit", GroupKind::Community).unwrap();
    let group_id: [u8; 32] = c[0].0.group_id(group).unwrap().try_into().unwrap();
    let (provider, leaf, member, signature_public, identity) = forger_leaf(group_id);
    let mut kps: Vec<Vec<u8>> = c[1..4].iter_mut().zip(&NAMES[1..4]).map(|((cl, _), name)| cl.group_key_package(&group_id, name).unwrap()).collect();
    kps.push(GroupDevice::key_package(&provider, &leaf, "erin").unwrap());
    c[0].0.add_group_members(group, &kps).await.unwrap();
    let invitations = c[0].0.group_invitations(group).unwrap();
    for ((cl, _), invitation) in c[1..4].iter_mut().zip(&invitations) {
        cl.join_group(invitation, "Exit").await.unwrap();
    }
    // The invitation of a bare device, read as `Client::join_group` reads
    // it: group id, then the Welcome, tree and snapshot references.
    let rest = &invitations[3][32..];
    let (welcome, rest) = rest[2..].split_at(usize::from(u16::from_be_bytes([rest[0], rest[1]])));
    let (tree, snapshot) = rest[2..].split_at(usize::from(u16::from_be_bytes([rest[0], rest[1]])));
    let reader = &mut c[4].0;
    let now = qxp_planes::now_ms();
    let welcome = bundle::receive(reader, &Carried::decode(welcome).unwrap(), BundleKind::Welcome, now).await.unwrap().to_vec();
    let tree = bundle::receive(reader, &Carried::decode(tree).unwrap(), BundleKind::RatchetTree, now).await.unwrap().to_vec();
    let snapshot = bundle::receive(reader, &Carried::decode(snapshot).unwrap(), BundleKind::GroupSnapshot, now).await.unwrap().to_vec();
    let device = GroupDevice::join(&provider, leaf, &welcome, &tree, &snapshot, qxp_planes::today(), reader.slot_params().large_class_devices()).unwrap();
    let mut forger = Forger { provider, device, member, signature_public, identity, group_id };
    let members = [0, 1, 2, 3];
    sync_all(&mut c, &members, 30, "room built", |c| agree(c, &members, group)).await;
    let before = epoch(&c[0].0, group);
    let rejected: Vec<u64> = c.iter().map(|(cl, _)| cl.diagnostics().drops.group_policy_rejected).collect();

    let next = forger.device.policy().unwrap().with_role(forger.member, Some(GroupRole::Admin)).unwrap();
    let leaf = DeviceLeaf::restore(&forger.provider, &forger.signature_public, forger.identity.clone()).unwrap();
    let mut raw = DeviceGroup::load(&forger.provider, &forger.group_id, Roster::Group, Vec::new(), Vec::new()).unwrap();
    let (forged, _) = raw.commit_by_reference(&forger.provider, &leaf, &[], Some(group_context_extensions(next.encode()).unwrap())).unwrap();
    raw.clear_pending(&forger.provider).unwrap();
    send_forged(&mut c[4].0, &mut forger, forged).await;
    sync_all(&mut c, &members, 60, "forged commit refused by every member", |c| {
        members.iter().all(|&i| c[i].0.diagnostics().drops.group_policy_rejected == rejected[i] + 1)
    })
    .await;
    for &i in &members {
        assert_eq!(epoch(&c[i].0, group), before, "{}", NAMES[i]);
        assert_eq!(role_of(&c[i].0, group, forger.member), None, "{}", NAMES[i]);
    }
    // The room goes on: the next real commit and message pass.
    let bob = me(&c[1].0, group);
    c[0].0.set_group_role(group, bob, Some(GroupRole::Moderator)).await.unwrap();
    sync_all(&mut c, &members, 60, "real commit after the forged one", |c| {
        members.iter().all(|&i| epoch(&c[i].0, group) == before + 1 && role_of(&c[i].0, group, bob) == Some(GroupRole::Moderator))
    })
    .await;
    planes.cleanup().await;
}

/// A removed member decrypts nothing and computes no new label: Erin
/// is removed; neither her client nor a copy of her state saved before the
/// removal shows any later message, and the labels her old state watches
/// match none of the later items the others deposited. The old state's own
/// deposits (a receipt it still seals in the epoch it has) are its own
/// labels, not ones it learned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_removed_member_decrypts_nothing() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    c[0].0.send(group, say("before")).await.unwrap();
    sync_all(&mut c, &all(), 60, "everyone reads before", |c| (1..5).all(|i| has(&c[i].0, group, "before"))).await;
    let saved = c[4].0.export_state().unwrap();
    let pages = c[4].0.export_message_store().unwrap();
    let erin = me(&c[4].0, group);
    c[0].0.remove_group_member(group, erin).await.unwrap();
    sync_all(&mut c, &all(), 90, "erin removed", |c| view(&c[4].0, group).unwrap().removed && (0..4).all(|i| view(&c[i].0, group).unwrap().devices == 4))
        .await;
    // Items after the removal commit (whose pointer Erin rightly read).
    let first_after = common::next_seq(&planes).await;
    for (i, text) in [(0, "after one"), (2, "after two"), (3, "after three")] {
        c[i].0.send(group, say(text)).await.unwrap();
    }
    sync_all(&mut c, &all(), 60, "members read after", |c| (0..4).all(|i| has(&c[i].0, group, "after three") && has(&c[i].0, group, "after one"))).await;
    assert!(c[4].0.group_members(group).is_err(), "no group state left");
    assert!(!["after one", "after two", "after three"].iter().any(|t| has(&c[4].0, group, t)));

    // Erin's state from before the removal, restored and run.
    let meter = common::FeedMeter::default();
    let keys = qxp_planes::keys::PosteKeys::load(&planes.key_dir, false).unwrap();
    let relay = common::hostile::RpcRelay::start(format!("{}/v2/poste/rpc", planes.ws_base), keys.noise).await;
    let mut old_config = planes.client_config();
    old_config.poste_rpc_url = relay.url.clone();
    let mut old = Client::new(old_config, NativePlatform::metered(meter.clone(), None), Some(&saved)).unwrap();
    old.import_message_store(&pages).unwrap();
    let mut old_feed = old.connect_feed().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let _ = old.maintenance().await;
        if old.sync_feed(&mut old_feed, 200).await.unwrap() == FeedStatus::Reconnect {
            old_feed = old.connect_feed().await.unwrap();
        }
    }
    assert!(!["after one", "after two", "after three"].iter().any(|t| has(&old, group, t)));
    let own: Vec<Vec<u8>> = relay
        .messages()
        .iter()
        .filter(|m| m.from_client && m.op == qxp_wire::op::DEPOSIT)
        .map(|m| qxp_wire::body::Deposit::decode(&m.body).unwrap().label.to_vec())
        .collect();
    let later: Vec<[u8; 32]> = common::item_labels_since(&planes, first_after).await.into_iter().filter(|l| !own.contains(&l.to_vec())).collect();
    assert!(later.len() >= 3);
    let m = meter.lock().unwrap().clone();
    assert!(!m.watched.is_empty(), "the old state watched nothing at all");
    assert!(!later.iter().any(|l| m.watched.iter().any(|e| e.matches(l))), "the old state computed the label of a later item");
    assert!(!later.iter().any(|l| m.item_labels.contains(l)), "the old state received a later item");
    old_feed.close().await;
    planes.cleanup().await;
}

/// Concurrent commits converge: the owner and an admin commit in
/// the same checkpoint window (a role and the chat lock); every member
/// ends in the same epoch with the same members and roles, and the loser's
/// change is applied after all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_concurrent_commits_converge() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| agree(c, &all(), group) && role_of(&c[1].0, group, m[1]) == Some(GroupRole::Admin)).await;
    let start = epoch(&c[0].0, group);
    // Both commit before reading the other's.
    c[0].0.set_group_role(group, m[2], Some(GroupRole::Moderator)).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sync_all(&mut c, &all(), 120, "one epoch for everyone", |c| agree(c, &all(), group) && epoch(&c[0].0, group) > start).await;
    // The loser's client commits its change again against the new epoch
    // (often before the first round above is even seen to end).
    sync_all(&mut c, &all(), 120, "the losing change applied too", |c| {
        agree(c, &all(), group) && c.iter().all(|(cl, _)| role_of(cl, group, m[2]) == Some(GroupRole::Moderator) && view(cl, group).unwrap().locked)
    })
    .await;
    // Two epochs, not one: the owner's commit, ordered first, won, and the
    // lock came after it on every member.
    assert!(epoch(&c[0].0, group) >= start + 2);
    for (i, (cl, _)) in c.iter().enumerate() {
        let log: Vec<AdminAction> = cl.group_admin_log(group).unwrap().into_iter().map(|l| l.action).collect();
        let role = log.iter().position(|a| *a == AdminAction::RoleChanged { member: m[2], role: Some(GroupRole::Moderator) });
        let lock = log.iter().rposition(|a| *a == AdminAction::SettingsChanged);
        assert!(role.is_some() && role < lock, "{}: {log:?}", NAMES[i]);
    }
    c[2].0.send(group, say("converged")).await.unwrap();
    sync_all(&mut c, &all(), 60, "message after", |c| [0, 1, 3, 4].iter().all(|&i| has(&c[i].0, group, "converged"))).await;
    for (i, (cl, _)) in c.iter().enumerate() {
        assert_eq!(cl.diagnostics().drops.group_policy_rejected, 0, "{}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// A commit whose bundle cannot be fetched when its pointer is read (Bob's
/// client has no object token left) is applied once it can be: MLS opens
/// the pointer only once, so the client keeps what it pointed to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_commit_fetched_after_a_failed_fetch() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    let start = epoch(&c[0].0, group);
    while c[1].0.token_count(Context::ObjectGet) > 0 {
        c[1].0.take_token(Context::ObjectGet).await.unwrap();
    }
    c[0].0.set_group_role(group, m[2], Some(GroupRole::Moderator)).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while c[1].0.diagnostics().retry_items == 0 {
        assert!(Instant::now() < deadline, "bob never read the pointer: {:?}", c[1].0.diagnostics());
        let (bob, feed) = &mut c[1];
        if bob.sync_feed(feed, 100).await.unwrap() == FeedStatus::Reconnect {
            *feed = bob.connect_feed().await.unwrap();
        }
    }
    assert_eq!(epoch(&c[1].0, group), start);
    c[1].0.refill_tokens(Context::ObjectGet, qxp_planes::today(), 64).await.unwrap();
    sync_all(&mut c, &all(), 120, "the role applied by bob", |c| {
        agree(c, &all(), group) && epoch(&c[1].0, group) == start + 1 && role_of(&c[1].0, group, m[2]) == Some(GroupRole::Moderator)
    })
    .await;
    assert_eq!(c[1].0.diagnostics().drops.group_refused, 0);
    planes.cleanup().await;
}

/// Three concurrent commits: the owner grants a role, one admin locks
/// the chat and another sets the slow mode, each before reading the
/// others'. Every losing client commits its change again on the new epoch,
/// so every change ends applied everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_lock_role_and_settings_races_all_applied() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    for admin in [1, 2] {
        c[0].0.set_group_role(group, m[admin], Some(GroupRole::Admin)).await.unwrap();
        sync_all(&mut c, &all(), 60, "admin granted", |c| agree(c, &all(), group) && role_of(&c[admin].0, group, m[admin]) == Some(GroupRole::Admin)).await;
    }
    let start = epoch(&c[0].0, group);
    c[0].0.set_group_role(group, m[3], Some(GroupRole::Moderator)).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    c[2].0.set_group_policy(group, GroupPolicyChange { slow_mode_seconds: Some(30), ..GroupPolicyChange::default() }).await.unwrap();
    sync_all(&mut c, &all(), 240, "every change applied", |c| {
        agree(c, &all(), group)
            && c.iter().all(|(cl, _)| {
                let v = view(cl, group).unwrap();
                role_of(cl, group, m[3]) == Some(GroupRole::Moderator) && v.locked && v.slow_mode_s == 30
            })
    })
    .await;
    assert!(epoch(&c[0].0, group) >= start + 3);
    for (i, (cl, _)) in c.iter().enumerate() {
        let d = cl.diagnostics().drops;
        assert_eq!((d.group_policy_rejected, d.group_changes_lost), (0, 0), "{}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// A peer commit ordered before ours that the feed has not brought when
/// it reads silent: Bob's feed path is slow (a relay holds its messages)
/// while his request channel proves his own lock commit. Alice's role
/// commit, ordered first, must still win on Bob's side: no fork, both
/// changes end applied everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_own_commit_waits_for_a_slow_feed() {
    let planes = Planes::start(options()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut c = profiles_relayed(&planes, &relay, 1).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| agree(c, &all(), group) && role_of(&c[1].0, group, m[1]) == Some(GroupRole::Admin)).await;
    let start = epoch(&c[0].0, group);
    relay.delay_server_messages(true);
    c[0].0.set_group_role(group, m[3], Some(GroupRole::Moderator)).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && epoch(&c[1].0, group) == start {
        let (bob, feed) = &mut c[1];
        let _ = bob.maintenance().await;
        if bob.sync_feed(feed, 100).await.unwrap() == FeedStatus::Reconnect {
            *feed = bob.connect_feed().await.unwrap();
        }
    }
    eprintln!("bob at epoch {} (start {start}) before his feed caught up", epoch(&c[1].0, group));
    relay.delay_server_messages(false);
    sync_all(&mut c, &all(), 120, "both changes applied", |c| {
        agree(c, &all(), group) && c.iter().all(|(cl, _)| role_of(cl, group, m[3]) == Some(GroupRole::Moderator) && view(cl, group).unwrap().locked)
    })
    .await;
    for (i, (cl, _)) in c.iter().enumerate() {
        let d = cl.diagnostics().drops;
        assert_eq!((d.group_policy_rejected, d.group_changes_lost), (0, 0), "{}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// Profiles of the five, `relayed` reading its feed through `relay`.
async fn profiles_relayed(planes: &Planes, relay: &FeedRelay, relayed: usize) -> Vec<Member> {
    let mut c = Vec::new();
    for (i, name) in NAMES.iter().enumerate() {
        let mut config = planes.client_config();
        if i == relayed {
            config.poste_feed_url = relay.url.clone();
        }
        c.push(profile_with(config, name).await);
    }
    c
}

/// Our commit's pointer never comes back (the relay withholds it, the
/// checkpoint covering it still comes). However long the feed stays
/// silent, the commit stays pending; a new connection gets the slot's
/// items again and it takes effect then, on every member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_own_commit_waits_for_its_lost_pointer() {
    let planes = Planes::start(options()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut c = profiles_relayed(&planes, &relay, 0).await;
    let group = room(&mut c).await;
    let start = epoch(&c[0].0, group);
    relay.withhold_next_item();
    c[0].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    let silent_until = Instant::now() + Duration::from_secs(8);
    while Instant::now() < silent_until {
        let (alice, feed) = &mut c[0];
        let _ = alice.maintenance().await;
        assert_eq!(alice.sync_feed(feed, 100).await.unwrap(), FeedStatus::Continue);
        assert_eq!(epoch(alice, group), start, "own commit confirmed without its pointer");
    }
    assert_eq!(relay.tampered(), 1, "the pointer was withheld");
    let (alice, feed) = &mut c[0];
    let old = std::mem::replace(feed, alice.connect_feed().await.unwrap());
    old.close().await;
    sync_all(&mut c, &all(), 120, "the lock applied", |c| agree(c, &all(), group) && c.iter().all(|(cl, _)| view(cl, group).unwrap().locked)).await;
    assert_eq!(epoch(&c[0].0, group), start + 1);
    planes.cleanup().await;
}

/// Our own vote, like our commits, counts only once the feed delivered
/// past it: Bob changes his vote after Alice closed the poll while his
/// feed is slow (and a lock commit of his waits in the same window). The
/// close, ordered first, wins on Bob's side too: his first vote stays, the
/// late one counts nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_own_poll_vote_waits_for_a_slow_feed() {
    let planes = Planes::start(options()).await;
    let relay = FeedRelay::start(format!("{}/v2/poste/feed", planes.ws_base)).await;
    let mut c = profiles_relayed(&planes, &relay, 1).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| agree(c, &all(), group) && role_of(&c[1].0, group, m[1]) == Some(GroupRole::Admin)).await;
    let draft = PollCreate { question: "Where?".into(), options: vec!["crag".into(), "gym".into()], multi: false, closes_at_day: None };
    let poll = c[0].0.create_poll(group, draft).await.unwrap();
    sync_all(&mut c, &all(), 60, "poll everywhere", |c| c.iter().all(|(cl, _)| cl.poll_view(group, poll).is_ok())).await;
    let tally = |cl: &Client| {
        let v = cl.poll_view(group, poll).unwrap();
        (v.options.into_iter().map(|o| o.voters).collect::<Vec<_>>(), v.closed)
    };
    c[1].0.vote_poll(group, poll, 0b10).await.unwrap();
    let first = (vec![vec![], vec![m[1]]], false);
    sync_all(&mut c, &all(), 60, "bob's vote everywhere", |c| c.iter().all(|(cl, _)| tally(cl) == first)).await;
    relay.delay_server_messages(true);
    c[0].0.close_poll(group, poll).await.unwrap();
    c[1].0.vote_poll(group, poll, 0b01).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    let held_until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < held_until {
        let (bob, feed) = &mut c[1];
        let _ = bob.maintenance().await;
        if bob.sync_feed(feed, 100).await.unwrap() == FeedStatus::Reconnect {
            *feed = bob.connect_feed().await.unwrap();
        }
    }
    relay.delay_server_messages(false);
    let closed = (vec![vec![], vec![m[1]]], true);
    sync_all(&mut c, &all(), 120, "the same closed tally and the lock everywhere", |c| {
        agree(c, &all(), group) && c.iter().all(|(cl, _)| tally(cl) == closed && view(cl, group).unwrap().locked)
    })
    .await;
    for (i, (cl, _)) in c.iter().enumerate() {
        assert_eq!(cl.diagnostics().drops.poll_votes_after_close, 1, "{}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// A losing change that the winning commit made impossible is not dropped
/// silently: the owner takes Bob's admin role while Bob locks the chat;
/// the owner's commit is ordered first, Bob's client cannot commit the
/// lock again and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_lost_change_without_the_right_is_reported() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| agree(c, &all(), group) && role_of(&c[1].0, group, m[1]) == Some(GroupRole::Admin)).await;
    c[1].0.take_events();
    c[0].0.set_group_role(group, m[1], None).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    sync_all(&mut c, &all(), 120, "bob's lock reported lost", |c| c[1].0.diagnostics().drops.group_changes_lost == 1).await;
    sync_all(&mut c, &all(), 30, "same state everywhere", |c| agree(c, &all(), group)).await;
    assert!(c.iter().all(|(cl, _)| !view(cl, group).unwrap().locked && role_of(cl, group, m[1]).is_none()));
    let lost = c[1].0.take_events().into_iter().filter(|e| matches!(e, ClientEvent::GroupChangeLost { conversation, .. } if *conversation == group)).count();
    assert_eq!(lost, 1);
    planes.cleanup().await;
}

/// A restart between a lost race and the next maintenance keeps the
/// change: Bob's lock loses to the owner's role change; his client
/// reads the feed, learns it lost, and restarts before any maintenance
/// ran. The restored client still locks the chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_lost_change_survives_a_restart() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    sync_all(&mut c, &all(), 60, "bob admin", |c| agree(c, &all(), group) && role_of(&c[1].0, group, m[1]) == Some(GroupRole::Admin)).await;
    let start = epoch(&c[0].0, group);
    c[0].0.set_group_role(group, m[2], Some(GroupRole::Moderator)).await.unwrap();
    c[1].0.set_group_policy(group, GroupPolicyChange { locked: Some(true), ..GroupPolicyChange::default() }).await.unwrap();
    // Bob reads his feed only, no maintenance, until the owner's commit is in.
    let deadline = Instant::now() + Duration::from_secs(60);
    while epoch(&c[1].0, group) == start {
        assert!(Instant::now() < deadline, "the owner's commit never reached bob");
        let (bob, feed) = &mut c[1];
        if bob.sync_feed(feed, 100).await.unwrap() == FeedStatus::Reconnect {
            *feed = bob.connect_feed().await.unwrap();
        }
    }
    assert!(!view(&c[1].0, group).unwrap().locked, "the lock lost the race");
    let state = c[1].0.export_state().unwrap();
    let pages = c[1].0.export_message_store().unwrap();
    let mut bob = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    bob.import_message_store(&pages).unwrap();
    let feed = bob.connect_feed().await.unwrap();
    let (old, old_feed) = std::mem::replace(&mut c[1], (bob, feed));
    old_feed.close().await;
    drop(old);
    sync_all(&mut c, &all(), 120, "the lock made again after the restart", |c| {
        agree(c, &all(), group) && c.iter().all(|(cl, _)| view(cl, group).unwrap().locked && role_of(cl, group, m[2]) == Some(GroupRole::Moderator))
    })
    .await;
    assert_eq!(c[1].0.diagnostics().drops.group_changes_lost, 0);
    planes.cleanup().await;
}

/// A joiner reads every message of its epoch from the commit that added
/// it: Bob writes in the new epoch before Erin has joined, while
/// Erin's feed connection starts after his message; Alice writes at once
/// after Erin joins. Erin shows both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_joiner_reads_its_epoch_from_the_adding_commit() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = c[0].0.create_group("Exit", GroupKind::Community).unwrap();
    let group_id = c[0].0.group_id(group).unwrap();
    let kps: Vec<Vec<u8>> = c[1..4].iter_mut().zip(&NAMES[1..4]).map(|((cl, _), name)| cl.group_key_package(&group_id, name).unwrap()).collect();
    c[0].0.add_group_members(group, &kps).await.unwrap();
    let invitations = c[0].0.group_invitations(group).unwrap();
    for ((cl, _), invitation) in c[1..4].iter_mut().zip(&invitations) {
        cl.join_group(invitation, "Exit").await.unwrap();
    }
    let members = [0, 1, 2, 3];
    sync_all(&mut c, &members, 30, "room of four", |c| agree(c, &members, group)).await;
    let kp = c[4].0.group_key_package(&group_id, "erin").unwrap();
    let before = epoch(&c[0].0, group);
    c[0].0.add_group_members(group, &[kp]).await.unwrap();
    sync_all(&mut c, &members, 60, "erin's add ordered", |c| members.iter().all(|&i| epoch(&c[i].0, group) == before + 1)).await;
    let invitation = c[0].0.group_invitations(group).unwrap().remove(0);
    c[1].0.send(group, say("before erin")).await.unwrap();
    sync_all(&mut c, &members, 60, "members read bob", |c| [0, 2, 3].iter().all(|&i| has(&c[i].0, group, "before erin"))).await;
    // Erin's connection starts after Bob's message and reads past it.
    let fresh = c[4].0.connect_feed().await.unwrap();
    std::mem::replace(&mut c[4].1, fresh).close().await;
    let past = Instant::now() + Duration::from_secs(3);
    sync_all(&mut c, &[4], 10, "erin past bob's message", |_| Instant::now() > past).await;
    assert_eq!(c[4].0.join_group(&invitation, "Exit").await.unwrap(), group);
    c[0].0.send(group, say("at once")).await.unwrap();
    sync_all(&mut c, &all(), 60, "erin reads both", |c| has(&c[4].0, group, "before erin") && has(&c[4].0, group, "at once")).await;
    planes.cleanup().await;
}

/// Poll tallies identical everywhere and the mention badge: one
/// poll voted by all five, then a mention of Carol alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_poll_tallies_and_mention_badge() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let draft = PollCreate { question: "Where?".into(), options: vec!["crag".into(), "gym".into(), "home".into()], multi: false, closes_at_day: None };
    let poll = c[0].0.create_poll(group, draft).await.unwrap();
    sync_all(&mut c, &all(), 60, "poll everywhere", |c| c.iter().all(|(cl, _)| cl.poll_view(group, poll).is_ok())).await;
    for (i, choice) in [(0, 0b001), (1, 0b010), (2, 0b001), (3, 0b100), (4, 0b001)] {
        c[i].0.vote_poll(group, poll, choice).await.unwrap();
    }
    let tally = |cl: &Client| {
        let v = cl.poll_view(group, poll).unwrap();
        (v.options.into_iter().map(|o| (o.text, o.voters.len())).collect::<Vec<_>>(), v.voters)
    };
    let expected = (vec![("crag".to_string(), 3), ("gym".to_string(), 1), ("home".to_string(), 1)], 5);
    sync_all(&mut c, &all(), 90, "same tally everywhere", |c| c.iter().all(|(cl, _)| tally(cl) == expected)).await;
    let voters: Vec<_> = c.iter().map(|(cl, _)| cl.poll_view(group, poll).unwrap().options).collect();
    assert!(voters.windows(2).all(|w| w[0].iter().map(|o| &o.voters).eq(w[1].iter().map(|o| &o.voters))));

    for (cl, _) in c.iter_mut() {
        cl.take_events();
    }
    let carol = me(&c[2].0, group);
    let id = c[1].0.send(group, OutgoingContent::Text { body: "@carol rope?".into(), format: Default::default(), reply_to: None, mentions: vec![carol], everyone: false }).await.unwrap();
    sync_all(&mut c, &all(), 60, "mention read", |c| [0, 2, 3, 4].iter().all(|&i| has(&c[i].0, group, "@carol rope?"))).await;
    for (i, (cl, _)) in c.iter_mut().enumerate() {
        let badges = cl.take_events().into_iter().filter(|e| matches!(e, ClientEvent::Mentioned { conversation, message } if *conversation == group && *message == id)).count();
        assert_eq!(badges, usize::from(i == 2), "{}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// Group timer of one minute: set by the owner, read by every
/// member; a message sent under it is gone from every member after the
/// minute, one sent before it stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_group_timer_one_minute() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    c[0].0.send(group, say("kept")).await.unwrap();
    c[0].0.set_group_timer(group, ExpiryTimer::Min1).await.unwrap();
    sync_all(&mut c, &all(), 60, "timer everywhere", |c| c.iter().all(|(cl, _)| view(cl, group).unwrap().timer == ExpiryTimer::Min1)).await;
    c[1].0.send(group, say("ephemeral")).await.unwrap();
    sync_all(&mut c, &all(), 60, "ephemeral read", |c| c.iter().all(|(cl, _)| has(cl, group, "ephemeral") && has(cl, group, "kept"))).await;
    let sent = Instant::now();
    sync_all(&mut c, &all(), 150, "ephemeral gone after a minute", |c| c.iter().all(|(cl, _)| !has(cl, group, "ephemeral"))).await;
    assert!(sent.elapsed() >= Duration::from_secs(50), "gone too early: {:?}", sent.elapsed());
    assert!(c.iter().all(|(cl, _)| has(cl, group, "kept")));
    planes.cleanup().await;
}

/// The last message of a 200-message room burst arrives, at every member,
/// with every message before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_last_message_of_a_200_message_burst_arrives() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    for n in 0..200 {
        c[n % 5].0.send(group, say(&format!("burst {n}"))).await.unwrap();
    }
    sync_all(&mut c, &all(), 240, "last of the burst everywhere", |c| c.iter().all(|(cl, _)| has(cl, group, "burst 199"))).await;
    for (i, (cl, _)) in c.iter().enumerate() {
        let mut texts = Vec::new();
        let mut before = None;
        loop {
            let page = cl.message_page(group, before, 200).unwrap();
            let Some(oldest) = page.first() else { break };
            before = Some(oldest.id);
            texts.extend(page.iter().filter_map(|m| m.text().map(str::to_owned)));
            if page.len() < 200 {
                break;
            }
        }
        let missing: Vec<usize> = (0..200).filter(|n| !texts.contains(&format!("burst {n}"))).collect();
        assert!(missing.is_empty(), "{} misses {missing:?}", NAMES[i]);
    }
    planes.cleanup().await;
}

/// No group id on any plane database: after a room
/// lived (link, requests, roles, mute, ban, poll, messages), no column
/// names a group or a member, and no row of any plane table holds the
/// group id, a member reference, or the room's invite link secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_no_group_id_on_the_server() {
    let planes = Planes::start(options()).await;
    let mut c = profiles(&planes).await;
    let group = room(&mut c).await;
    let link = c[0].0.create_group_invite(group, 3, true, 1).await.unwrap();
    let m: Vec<MemberRef> = c.iter().map(|(cl, _)| me(cl, group)).collect();
    c[0].0.set_group_role(group, m[1], Some(GroupRole::Admin)).await.unwrap();
    c[0].0.mute_group_member(group, m[3], Some(qxp_planes::now_ms() + 60_000)).await.unwrap();
    let draft = PollCreate { question: "When?".into(), options: vec!["now".into(), "later".into()], multi: false, closes_at_day: None };
    c[0].0.create_poll(group, draft).await.unwrap();
    c[2].0.send(group, say("hello")).await.unwrap();
    sync_all(&mut c, &all(), 60, "room lived", |c| c.iter().all(|(cl, _)| role_of(cl, group, m[1]) == Some(GroupRole::Admin))).await;
    c[1].0.ban_group_members(group, &[m[4]]).await.unwrap();
    sync_all(&mut c, &all(), 90, "ban ordered", |c| view(&c[4].0, group).unwrap().removed).await;

    let mut db = planes.database.admin().await;
    let columns: Vec<String> = sqlx::query(
        "SELECT table_schema || '.' || table_name || '.' || column_name AS c FROM information_schema.columns \
         WHERE table_schema IN ('guichet', 'poste', 'vitrine')",
    )
    .fetch_all(&mut db)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("c"))
    .collect();
    assert!(columns.len() > 10, "{columns:?}");
    // The Merkle leaves of the public channel logs are not group leaves;
    // their rows are still searched below.
    for col in columns.iter().filter(|c| *c != "poste.channel_leaves.leaf" && *c != "poste.log_leaves.leaf") {
        let name = col.rsplit('.').next().unwrap();
        assert!(!["group", "member", "leaf", "persona", "conversation", "role", "ban", "poll"].iter().any(|w| name.contains(w)), "column {col}");
    }
    let tables: Vec<String> = sqlx::query(
        "SELECT table_schema || '.' || table_name AS t FROM information_schema.tables \
         WHERE table_schema IN ('guichet', 'poste', 'vitrine') AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&mut db)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("t"))
    .collect();
    let mut needles: Vec<(String, String)> = vec![("group id".into(), hex::encode(c[0].0.group_id(group).unwrap()))];
    for (i, member) in m.iter().enumerate() {
        needles.push((format!("member ref of {}", NAMES[i]), hex::encode(member.0.as_bytes())));
    }
    let secret = qxp_core::client::decode_group_link(&link).unwrap();
    needles.push(("invite link secret".into(), hex::encode(secret)));
    let hexes: Vec<String> = needles.iter().map(|(_, h)| h.clone()).collect();
    let mut rows = 0i64;
    for table in &tables {
        rows += sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}"))).fetch_one(&mut db).await.unwrap().get::<i64, _>("n");
        let q = format!("SELECT n FROM (SELECT t::text AS r FROM {table} t OFFSET 0) s CROSS JOIN unnest($1::text[]) AS n WHERE strpos(s.r, n) > 0");
        let hits: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(q)).bind(&hexes).fetch_all(&mut db).await.unwrap().iter().map(|r| r.get("n")).collect();
        let found: Vec<&str> = needles.iter().filter(|(_, h)| hits.contains(h)).map(|(w, _)| w.as_str()).collect();
        assert!(found.is_empty(), "{found:?} found in {table}");
    }
    assert!(rows > 0);
    eprintln!("no group on the server: {} tables, {rows} rows, {} needles, 0 hits", tables.len(), needles.len());
    planes.cleanup().await;
}
