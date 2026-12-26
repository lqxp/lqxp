//! Groups as MLS groups of devices (one leaf per device) through the real
//! Poste: creation, adds and removals by member, commits and Welcomes as
//! chunked bundles, messages under the label of their sender leaf, a
//! removed member that reads nothing more, the 128-device limit, and the
//! server holding nothing that names a group. Run with `--nocapture` to
//! read the sizes.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;
#[path = "group_engine/mod.rs"]
mod group_engine;

use std::time::{Duration, Instant};

use common::{NativePlatform, Planes};
use qxp_core::bundle::{self, BundleKind, Carried, SEGMENT_LEN};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::feed::VerifiedItem;
use qxp_core::group::{GroupDevice, GroupError, HandshakeOut, Received, MAX_GROUP_DEVICES};
use qxp_core::household::group::{validate_key_package, DeviceGroup, DeviceLeaf, PolicyFault, Refusal, Roster};
use qxp_core::mls::Provider;
use qxp_core::model::{AppContent, GroupEvent, GroupKind, Label, MemberRef, MessageId, PollCreate, Text, TextFormat};
use qxp_core::tokens::Context;
use qxp_core::{kdf, CoreError};
use sqlx::Row;

use group_engine::*;

/// No column names a
/// group or a member, and no row of any plane table holds the group id,
/// a contact key hash or a leaf signature key.
async fn assert_no_group_on_server(planes: &Planes, group_id: &[u8], devs: &[Dev]) {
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
    for c in &columns {
        // The public channel log stores Merkle tree leaves, not MLS ones.
        if c.starts_with("poste.channel_leaves.") || c.starts_with("poste.log_leaves.") {
            continue;
        }
        let name = c.rsplit('.').next().unwrap();
        assert!(!["group", "member", "leaf", "persona", "conversation"].iter().any(|w| name.contains(w)), "column {c}");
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
    let mut needles: Vec<(String, String)> = vec![("group id".into(), hex::encode(group_id))];
    for (i, dev) in devs.iter().enumerate() {
        needles.push((format!("member of device {i}"), hex::encode(dev.member.0.as_bytes())));
        needles.push((format!("signature key of device {i}"), hex::encode(&dev.signature_public)));
        needles.push((format!("contact key of device {i}"), hex::encode(&dev.identity[..32])));
    }
    needles.sort();
    needles.dedup();
    let hexes: Vec<String> = needles.iter().map(|(_, h)| h.clone()).collect();
    let mut rows = 0i64;
    for table in &tables {
        rows += sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}"))).fetch_one(&mut db).await.unwrap().get::<i64, _>("n");
        // Each row is rendered once (OFFSET 0 keeps the subquery apart),
        // then searched for every needle.
        let q = format!(
            "SELECT n FROM (SELECT t::text AS r FROM {table} t OFFSET 0) s CROSS JOIN unnest($1::text[]) AS n WHERE strpos(s.r, n) > 0"
        );
        let hits: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(q)).bind(&hexes).fetch_all(&mut db).await.unwrap().iter().map(|r| r.get("n")).collect();
        let found: Vec<&str> = needles.iter().filter(|(_, h)| hits.contains(h)).map(|(w, _)| w.as_str()).collect();
        assert!(found.is_empty(), "{found:?} found in {table}");
    }
    assert!(rows > 0);
    eprintln!("no group on the server: {} tables, {rows} rows, {} needles, 0 hits", tables.len(), needles.len());
}

/// The removed devices read nothing after `since`: they derive none of
/// the later labels, refuse the items, and a feed connection watching
/// every label they still knew receives none of the later items.
async fn assert_removed_read_nothing(
    planes: &Planes,
    removed: &mut [Dev],
    stolen: &[(Provider, Vec<u8>)],
    observer: (&mut Client, &mut FeedConn),
    later: &[VerifiedItem],
) {
    let today = qxp_planes::today();
    for item in later {
        let label = Label::from_bytes(item.label);
        for dev in removed.iter_mut() {
            assert!(dev.g().is_removed());
            assert!(dev.g().watched_keys(now()).is_empty());
            assert_eq!(dev.group.as_mut().unwrap().receive(&dev.provider, &label, &item.envelope[..], item.seq, today, now()), Err(GroupError::Removed));
        }
        for (provider, record) in stolen {
            let mut old = GroupDevice::restore(provider, record).unwrap();
            assert!(!old.watches(&label, now()));
            assert_eq!(old.receive(provider, &label, &item.envelope[..], item.seq, today, now()), Err(GroupError::UnknownLabel));
        }
    }
    let (client, conn) = observer;
    let last = later.iter().map(|i| i.seq).max().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    // Checkpoints reach an idle connection every `checkpoint_push_ms`.
    while client.feed_state().first_seq + client.feed_state().tree_size() <= last {
        assert!(Instant::now() < deadline, "observer never caught up; {:?}", client.diagnostics());
        if client.sync_feed(conn, 200).await.unwrap() == FeedStatus::Reconnect {
            *conn = client.connect_feed().await.unwrap();
        }
    }
    let seen = client.take_group_items();
    let first_later = later.iter().map(|i| i.seq).min().unwrap();
    assert!(seen.iter().all(|i| i.seq < first_later), "a removed device's watch set matched a later item");
    let _ = planes;
}

fn sizes_line(what: &str, (devices, commit, welcome, chunks, proposals, tree, tree_chunks): Built) {
    eprintln!(
        "{what}: devices={devices} add_commit={commit} add_proposals={proposals} welcome={welcome} welcome_chunks={chunks} tree={tree} tree_chunks={tree_chunks} stored_per_replica={} (chunk content {SEGMENT_LEN})",
        (chunks + tree_chunks) * qxp_core::bundle::CHUNK_LEN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_device_group_through_the_poste() {
    let planes = Planes::start(options()).await;
    let mut net = Net::start(&planes).await;
    let group_id: [u8; 32] = kdf::random().unwrap();
    let mut devs = devices(group_id, &[1, 1, 1]);
    let built = build(&mut net, &mut devs, group_id).await;
    sizes_line("3 devices", built);
    assert_eq!(devs[0].g().members().len(), 3);

    let mention = AppContent::Text(Text {
        body: "lunch?".into(),
        format: TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: vec![devs[1].member],
        everyone: false,
        flags: Default::default(),
    });
    broadcast(&mut net, &mut devs, 0, &mention).await;
    let poll = AppContent::PollCreate(PollCreate { question: "Where?".into(), options: vec!["here".into(), "there".into()], multi: false, closes_at_day: None });
    broadcast(&mut net, &mut devs, 1, &poll).await;
    // Only a role that may delete any message pins in a group: the creator.
    broadcast(&mut net, &mut devs, 0, &AppContent::GroupEvent(GroupEvent::Pin { target: MessageId::from_bytes([7; 16]) })).await;

    // B restarts from its saved state and goes on.
    let (provider, record) = snapshot(&devs[1]);
    devs[1].provider = provider;
    devs[1].group = Some(GroupDevice::restore(&devs[1].provider, &record).unwrap());
    broadcast(&mut net, &mut devs, 1, &text("back from disk")).await;

    let stolen = vec![snapshot(&devs[2])];
    let (mut obs, mut obs_feed) = observer(&planes, "observer", &devs[2]).await;
    let c = devs[2].member;
    let (removal, _, _, _) = commit(&mut net, &mut devs, 0, &[], &[c]).await;
    eprintln!("3 devices: remove_commit={removal}");
    assert_eq!((devs[0].g().devices(), devs[1].g().epoch()), (2, 2));
    let later = vec![
        broadcast(&mut net, &mut devs, 0, &text("C is gone")).await,
        broadcast(&mut net, &mut devs, 1, &text("yes")).await,
    ];
    let mut removed: Vec<Dev> = vec![devs.remove(2)];
    assert_removed_read_nothing(&planes, &mut removed, &stolen, (&mut obs, &mut obs_feed), &later).await;
    devs.extend(removed);
    assert_no_group_on_server(&planes, &group_id, &devs).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_devices_of_four_members_and_a_forged_commit() {
    let planes = Planes::start(options()).await;
    let mut net = Net::start(&planes).await;
    let today = qxp_planes::today();
    let group_id: [u8; 32] = kdf::random().unwrap();
    // Members 0-3 have 3, 3, 2 and 2 devices; member 4 (2 devices) joins
    // later.
    let mut devs = devices(group_id, &[3, 3, 2, 2, 2]);
    let late: Vec<Dev> = devs.drain(10..).collect();
    let built = build(&mut net, &mut devs, group_id).await;
    sizes_line("10 devices", built);
    assert_eq!((devs[0].g().members().len(), devs[9].g().devices()), (4, 10));
    for from in [0, 4, 9] {
        broadcast(&mut net, &mut devs, from, &text(&format!("from device {from}"))).await;
    }

    // A forged commit: device 3 uploads its commit with one byte flipped.
    let d = &mut devs[3];
    let mut out = d.group.as_mut().unwrap().commit(&d.provider, &[], &[], today).unwrap();
    let middle = out.commit.len() / 2;
    out.commit[middle] ^= 0x40;
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), REPLICAS, now(), at()).unwrap().unwrap();
    assert!(sealed.proposals.is_none());
    let keys = d.g().watched_keys(now());
    let (_, item) = send_handshake(&mut net, &sealed, &keys).await;
    let pointer = sealed.pointer;
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == 3 {
            continue;
        }
        let Received::Commit { committer_leaf, manifest, replica } =
            dev.group.as_mut().unwrap().receive(&dev.provider, &pointer.label, &item.envelope[..], item.seq, today, now()).unwrap()
        else {
            panic!("pointer expected")
        };
        ensure(&mut net.reader, Context::ObjectGet, 1).await;
        let bytes = bundle::download(&mut net.reader, &manifest, BundleKind::Commit, replica, now()).await.unwrap();
        assert!(matches!(dev.group.as_mut().unwrap().apply_commit(&dev.provider, committer_leaf, &bytes, item.seq, today, now()), Err(GroupError::Core(_))));
        assert_eq!((dev.g().epoch(), dev.g().drops().mls_refused), (1, 1), "device {i}");
    }

    // One commit removes member 1 (3 devices) and adds member 4's two;
    // device 3's forged commit is still pending and loses.
    let removed_member = devs[3].member;
    let stolen: Vec<(Provider, Vec<u8>)> = devs[3..6].iter().map(snapshot).collect();
    let (mut obs, mut obs_feed) = observer(&planes, "observer", &devs[4]).await;
    devs.extend(late);
    let (both, welcome, proposals, _) = commit(&mut net, &mut devs, 0, &[10, 11], &[removed_member]).await;
    eprintln!("10 devices: remove 3 + add 2 commit={both} proposals={proposals} welcome={welcome}");
    let mut removed: Vec<Dev> = devs.drain(3..6).collect();
    for dev in &mut devs {
        assert_eq!((dev.g().devices(), dev.g().epoch()), (9, 2));
    }
    let later = vec![
        broadcast(&mut net, &mut devs, 0, &text("welcome")).await,
        broadcast(&mut net, &mut devs, 7, &text("thanks")).await,
    ];
    assert_removed_read_nothing(&planes, &mut removed, &stolen, (&mut obs, &mut obs_feed), &later).await;
    devs.extend(removed);
    assert_no_group_on_server(&planes, &group_id, &devs).await;
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_of_128_devices_refuses_the_129th() {
    let planes = Planes::start(options()).await;
    let mut net = Net::start(&planes).await;
    let today = qxp_planes::today();
    let group_id: [u8; 32] = kdf::random().unwrap();
    let started = Instant::now();
    // 32 members of 4 devices, then member 32 (4 devices) and a 129th.
    let mut per_member = vec![4; 33];
    per_member.push(1);
    let mut devs = devices(group_id, &per_member);
    let mut spare: Vec<Dev> = devs.drain(MAX_GROUP_DEVICES..).collect();
    eprintln!("128 devices: certificates in {:?}", started.elapsed());
    let built = build(&mut net, &mut devs, group_id).await;
    sizes_line("128 devices", built);
    eprintln!("128 devices: built in {:?}", started.elapsed());
    assert_eq!((devs[0].g().devices(), devs[0].g().members().len()), (128, 32));

    // One bucket entry per watched epoch covers every leaf of the group:
    // the current epoch and the creation epoch it replaced, kept for late
    // items.
    let watch = devs[0].g().watched_keys(now());
    let epochs: Vec<u64> = watch.iter().map(|k| k.epoch).collect();
    assert_eq!(epochs, [devs[0].g().epoch() - 1, devs[0].g().epoch()]);
    let (mut obs, mut obs_feed) = observer(&planes, "observer", &devs[0]).await;
    broadcast(&mut net, &mut devs, 0, &text("hello 128")).await;
    let reply = broadcast(&mut net, &mut devs, 127, &text("hello from the last device")).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut seen = Vec::new();
    while !seen.iter().any(|i: &VerifiedItem| i.seq == reply.seq) {
        assert!(Instant::now() < deadline, "the full watch set missed the item; {:?}", obs.diagnostics());
        if obs.sync_feed(&mut obs_feed, 200).await.unwrap() == FeedStatus::Reconnect {
            obs_feed = obs.connect_feed().await.unwrap();
        }
        seen.extend(obs.take_group_items());
    }

    // Tree repair: the removal of member 31 as the tree stands after one
    // building commit, then after the self updates the tree asks for.
    let removed_member = devs[124].member;
    let blank = removal_probe(&mut devs[0], removed_member);
    let shape = devs[0].g().tree_shape().unwrap();
    let (blank_ct, stale) = (shape.path_ciphertexts(0), shape.stale_parents());
    // Largest subtrees first, as the client's delays order them.
    let mut due: Vec<usize> = (0..devs.len()).filter(|&i| devs[i].g().update_due().unwrap()).collect();
    due.sort_by_key(|&i| std::cmp::Reverse(devs[i].g().repair_level().unwrap()));
    let mut updates = Vec::new();
    for &i in &due {
        updates.push(update(&mut net, &mut devs, i).await);
    }
    assert!((0..devs.len()).all(|i| !devs[i].g().update_due().unwrap()));
    let repaired = removal_probe(&mut devs[0], removed_member);
    let shape = devs[0].g().tree_shape().unwrap();
    eprintln!(
        "128 devices: removal of 4 before repair={blank} ({blank_ct} ciphertexts, {stale} stale parents); {} self updates at leaves {due:?} sizes={updates:?} total={}; removal after={repaired} ({} ciphertexts, {} stale parents); at {:?}",
        due.len(),
        updates.iter().sum::<usize>(),
        shape.path_ciphertexts(0),
        shape.stale_parents(),
        started.elapsed()
    );
    assert!(repaired < blank / 2, "{repaired} vs {blank}");

    // Member 31 leaves (4 devices) and member 32 joins (4) in one commit.
    let stolen: Vec<(Provider, Vec<u8>)> = devs[124..128].iter().map(snapshot).collect();
    let (mut obs_c, mut obs_c_feed) = observer(&planes, "observer-c", &devs[124]).await;
    devs.extend(spare.drain(..4));
    // The committer is the owner: in a classic group only it removes.
    let (swap, welcome, proposals, _) = commit(&mut net, &mut devs, 0, &[128, 129, 130, 131], &[removed_member]).await;
    eprintln!("128 devices: remove 4 + add 4 commit={swap} proposals={proposals} welcome={welcome}; at {:?}", started.elapsed());
    let mut removed: Vec<Dev> = devs.drain(124..128).collect();
    assert_eq!((devs[0].g().devices(), devs[127].g().devices()), (128, 128));
    let later = vec![
        broadcast(&mut net, &mut devs, 127, &text("joined")).await,
        broadcast(&mut net, &mut devs, 5, &text("hi")).await,
    ];
    assert_removed_read_nothing(&planes, &mut removed, &stolen, (&mut obs_c, &mut obs_c_feed), &later).await;

    // The 129th device: refused by the committer before any MLS work...
    let mut extra = spare.pop().unwrap();
    let kp = extra.key_package();
    let d = &mut devs[2];
    assert_eq!(
        d.group.as_mut().unwrap().commit(&d.provider, std::slice::from_ref(&kp), &[], today).err(),
        Some(GroupError::TooManyDevices { limit: MAX_GROUP_DEVICES, wanted: MAX_GROUP_DEVICES + 1 })
    );
    // ...and by every member when a modified client proposes and commits
    // it anyway: the proposal is queued, the commit refused and the
    // proposal dropped with it; the joiner refuses the Welcome too.
    let mut raw = DeviceGroup::load(&d.provider, &group_id, Roster::Group, Vec::new(), Vec::new()).unwrap();
    let leaf = DeviceLeaf::restore(&d.provider, &d.signature_public, d.identity.clone()).unwrap();
    let kp = validate_key_package(&d.provider, &kp, Roster::Group, &group_id, today).unwrap().0;
    let proposal = raw.propose_add(&d.provider, &leaf, &kp).unwrap();
    let (forced, forced_welcome) = raw.commit_by_reference(&d.provider, &leaf, &[], None).unwrap();
    let forced_welcome = forced_welcome.unwrap();
    // The tree the forced Welcome opens: merged on a copy of the storage.
    let copy = Provider::from_bytes(&d.provider.to_bytes().unwrap()).unwrap();
    let mut merged = DeviceGroup::load(&copy, &group_id, Roster::Group, Vec::new(), Vec::new()).unwrap();
    merged.merge_pending(&copy).unwrap();
    let forced_tree = merged.export_tree().unwrap();
    let out = HandshakeOut { proposals: vec![proposal], commit: forced.clone(), welcome: None, joiners: 1 };
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), REPLICAS, now(), at()).unwrap().unwrap();
    let keys = d.g().watched_keys(now());
    let (proposals_item, item) = send_handshake(&mut net, &sealed, &keys).await;
    let fetched = fetch_handshake(&mut net, &mut devs, 2, proposals_item.as_ref(), &item).await;
    let fetched = &fetched;
    let seq = item.seq;
    par_each(&mut devs, |i, dev| {
        if let Some((committer, proposals, bytes)) = &fetched[i] {
            let g = dev.group.as_mut().unwrap();
            let epoch = g.epoch();
            assert_eq!(g.apply_proposals(&dev.provider, *committer, proposals.as_ref().unwrap(), today), Ok(1), "device {i}");
            let refused = g.apply_commit(&dev.provider, *committer, bytes, seq, today, now());
            assert_eq!(refused, Err(GroupError::Refused(Refusal::Policy(PolicyFault::DeviceCap))), "device {i}");
            assert_eq!((g.epoch(), g.devices(), g.refused(Refusal::Policy(PolicyFault::DeviceCap))), (epoch, 128, 1));
            assert_eq!(g.drops().proposals_dropped, 1);
        }
    });
    let joined = GroupDevice::join(&extra.provider, extra.leaf.take().unwrap(), &forced_welcome, &forced_tree, &qxp_core::group::snapshot::GroupSnapshot::default().encode(), today, LARGE);
    assert_eq!(joined.err(), Some(GroupError::Refused(Refusal::Policy(PolicyFault::DeviceCap))));
    eprintln!("128 devices: forced 129th commit={} welcome={}; done in {:?}", forced.len(), forced_welcome.len(), started.elapsed());

    devs.extend(removed);
    assert_no_group_on_server(&planes, &group_id, &devs).await;
    planes.cleanup().await;
}

#[test]
fn group_bundles_fit_the_poste_read_limit() {
    // 127 readers of a commit over 4 replicas: 32 per replica, 64 reads,
    // the Poste's limit.
    assert_eq!(bundle::reads_per_chunk(32), u32::from(bundle::MAX_CHUNK_READS));
    assert_eq!(CoreError::from(bundle::BundleError::TooManyRecipients), CoreError::Invalid);
}

fn group_has(client: &Client, group: qxp_core::model::ConversationId, text: &str) -> bool {
    client.message_page(group, None, 200).is_ok_and(|page| page.iter().any(|m| !m.from_me() && m.text() == Some(text)))
}

fn check_no_unresolved_withheld(clients: &[&Client], group: qxp_core::model::ConversationId, alarms: &[qxp_core::model::ClientEvent]) -> Result<(), String> {
    let withheld = alarms.iter().filter(|e| matches!(e, qxp_core::model::ClientEvent::Alarm { alarm: qxp_core::model::Alarm::MessageWithheld, .. })).count();
    let pending: Vec<(usize, usize)> = clients.iter().enumerate().filter_map(|(member, client)| match client.pending_group_gaps(group) {
        Ok(0) => None,
        Ok(n) => Some((member, n)),
        Err(_) => Some((member, usize::MAX)),
    }).collect();
    if pending.is_empty() {
        Ok(())
    } else {
        Err(format!("{withheld} withheld-message alarms; unresolved counter gaps per member {pending:?}"))
    }
}

fn group_view(client: &Client, group: qxp_core::model::ConversationId) -> qxp_core::model::GroupView {
    client.groups().into_iter().find(|g| g.conversation == group).unwrap()
}

fn own_member(client: &Client, group: qxp_core::model::ConversationId) -> MemberRef {
    client.group_members(group).unwrap().into_iter().find(|m| m.me).unwrap().member
}

/// Groups held by real clients: created, joined by invitation, messages
/// and 1:1 messages on one feed connection per client, roles, a restart
/// from the saved state, and a removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_groups_and_one_to_one_share_one_feed_connection() {
    use common::{received, sync_until};
    use qxp_core::model::{ExpiryTimer, GroupRole, OutgoingContent};
    let planes = Planes::start(options()).await;
    let (mut alice, mut bob) = common::pair(&planes).await;
    let mut carol = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    carol.register("carol", "carol long password", "Carol").await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();

    let group = alice.client.create_group("Lunch", GroupKind::Community).unwrap();
    let group_id = alice.client.group_id(group).unwrap();
    let kps = vec![bob.client.group_key_package(&group_id, "").unwrap(), carol.group_key_package(&group_id, "").unwrap()];
    // Alone in the group: the commit takes effect at once.
    alice.client.add_group_members(group, &kps).await.unwrap();
    let invitations = alice.client.group_invitations(group).unwrap();
    assert_eq!(invitations.len(), 2);
    assert_eq!(bob.client.join_group(&invitations[0], "Lunch").await.unwrap(), group);
    assert_eq!(carol.join_group(&invitations[1], "Lunch").await.unwrap(), group);
    assert!(bob.client.join_group(&invitations[0], "Lunch").await.is_err(), "an invitation is used once");
    let view = group_view(&bob.client, group);
    assert_eq!((view.members, view.devices, view.epoch.0, view.own_role), (3, 3, 1, None));
    assert_eq!(group_view(&alice.client, group).own_role, Some(GroupRole::Owner));

    let say = |body: &str| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    alice.client.send(group, say("hello group")).await.unwrap();
    common::send(&mut alice.client, &alice.contact, "hello bob").await;
    // One feed connection carries both conversations.
    let bob_contact = bob.contact.clone();
    sync_until(&mut bob.client, &mut bob.feed, "group and 1:1 message", |c| {
        group_has(c, group, "hello group") && received(c, &bob_contact, "hello bob")
    })
    .await;
    sync_until(&mut carol, &mut carol_feed, "group message", |c| group_has(c, group, "hello group")).await;

    // The owner makes Bob an admin; everyone, the owner included once the
    // feed ordered the commit, is in epoch 2.
    let bob_member = own_member(&bob.client, group);
    alice.client.set_group_role(group, bob_member, Some(GroupRole::Admin)).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "own commit ordered", |c| group_view(c, group).epoch.0 == 2).await;
    sync_until(&mut bob.client, &mut bob.feed, "bob is admin", |c| group_view(c, group).own_role == Some(GroupRole::Admin)).await;
    sync_until(&mut carol, &mut carol_feed, "carol in epoch 2", |c| group_view(c, group).epoch.0 == 2).await;

    // A plain member may not set the timer; the admin does, and every
    // member reads it from the group context of epoch 3.
    assert!(matches!(carol.set_group_timer(group, ExpiryTimer::Min1).await, Err(CoreError::Conflict(_))));
    bob.client.set_group_timer(group, ExpiryTimer::Min1).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "own timer ordered", |c| group_view(c, group).timer == ExpiryTimer::Min1).await;
    sync_until(&mut alice.client, &mut alice.feed, "alice sees the timer", |c| group_view(c, group).timer == ExpiryTimer::Min1).await;
    sync_until(&mut carol, &mut carol_feed, "carol sees the timer", |c| group_view(c, group).timer == ExpiryTimer::Min1).await;
    assert_eq!(group_view(&carol, group).epoch.0, 3);

    // Bob restarts from his saved state and message pages.
    let state = bob.client.export_state().unwrap();
    let pages = bob.client.export_message_store().unwrap();
    bob.feed.close().await;
    bob.client.close_connections().await;
    let mut restored = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    restored.import_message_store(&pages).unwrap();
    assert!(group_has(&restored, group, "hello group"));
    assert_eq!(group_view(&restored, group).own_role, Some(GroupRole::Admin));
    let mut restored_feed = restored.connect_feed().await.unwrap();
    carol.send(group, say("after the restart")).await.unwrap();
    common::send(&mut alice.client, &alice.contact, "still there?").await;
    sync_until(&mut restored, &mut restored_feed, "group and 1:1 after restart", |c| {
        group_has(c, group, "after the restart") && received(c, &bob_contact, "still there?")
    })
    .await;

    // The admin removes Carol: she reads nothing more.
    let carol_member = own_member(&carol, group);
    restored.remove_group_member(group, carol_member).await.unwrap();
    sync_until(&mut restored, &mut restored_feed, "removal ordered", |c| group_view(c, group).devices == 2).await;
    sync_until(&mut carol, &mut carol_feed, "carol removed", |c| group_view(c, group).removed).await;
    sync_until(&mut alice.client, &mut alice.feed, "alice sees the removal", |c| group_view(c, group).devices == 2).await;
    alice.client.send(group, say("just us")).await.unwrap();
    sync_until(&mut restored, &mut restored_feed, "message after removal", |c| group_has(c, group, "just us")).await;
    assert!(!group_has(&carol, group, "just us"));
    for c in [&alice.client, &restored, &carol] {
        let drops = c.diagnostics().drops;
        assert_eq!((drops.group_refused, drops.group_policy_rejected), (0, 0), "{:?}", c.diagnostics());
    }
    planes.cleanup().await;
}

fn mentions_of(events: &[qxp_core::model::ClientEvent], group: qxp_core::model::ConversationId) -> usize {
    events.iter().filter(|e| matches!(e, qxp_core::model::ClientEvent::Mentioned { conversation, .. } if *conversation == group)).count()
}

fn group_text(client: &Client, group: qxp_core::model::ConversationId, body: &str) -> Option<Text> {
    let page = client.message_page(group, None, 200).ok()?;
    page.iter().find(|m| m.text() == Some(body)).and_then(|m| match m.content.to_app(m.id) {
        AppContent::Text(t) => Some(t),
        _ => None,
    })
}

/// Mentions between real clients: only the named member is notified,
/// `@everyone` notifies everyone when the owner uses it, a plain member's
/// client refuses to send it, and when a modified client sends it anyway
/// the message is shown, nobody is notified and the refusal is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mentions_notify_only_the_named_members() {
    use common::sync_until;
    use qxp_core::model::OutgoingContent;
    let planes = Planes::start(options()).await;
    let mut alice = account(&planes, "alice").await;
    let mut bob = account(&planes, "bob").await;
    let mut carol = account(&planes, "carol").await;
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();

    let group = alice.create_group("Lunch", GroupKind::Community).unwrap();
    let group_id: [u8; 32] = alice.group_id(group).unwrap().try_into().unwrap();
    // Mallory runs a modified client: a bare group device.
    let mut mallory = devices(group_id, &[1]);
    let kps = vec![bob.group_key_package(&group_id, "").unwrap(), carol.group_key_package(&group_id, "").unwrap(), mallory[0].key_package()];
    alice.add_group_members(group, &kps).await.unwrap();
    let invitations = alice.group_invitations(group).unwrap();
    bob.join_group(&invitations[0], "Lunch").await.unwrap();
    carol.join_group(&invitations[1], "Lunch").await.unwrap();
    let mut net = Net::start(&planes).await;
    let rest = &invitations[2][32..];
    let (welcome, rest) = rest[2..].split_at(usize::from(u16::from_be_bytes([rest[0], rest[1]])));
    let (tree, snapshot) = rest[2..].split_at(usize::from(u16::from_be_bytes([rest[0], rest[1]])));
    let welcome = net.receive(&Carried::decode(welcome).unwrap(), BundleKind::Welcome).await;
    let tree = net.receive(&Carried::decode(tree).unwrap(), BundleKind::RatchetTree).await;
    let snapshot = net.receive(&Carried::decode(snapshot).unwrap(), BundleKind::GroupSnapshot).await;
    let leaf = mallory[0].leaf.take().unwrap();
    mallory[0].group = Some(GroupDevice::join(&mallory[0].provider, leaf, &welcome, &tree, &snapshot, qxp_planes::today(), LARGE).unwrap());
    for c in [&mut alice, &mut bob, &mut carol] {
        c.take_events();
    }

    let bob_member = own_member(&bob, group);
    let say = |body: &str, mentions: Vec<MemberRef>, everyone: bool| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions, everyone };
    alice.send(group, say("@Bob lunch?", vec![bob_member], false)).await.unwrap();
    // Checked before anything is sent: a plain member's @everyone, a
    // mention of someone outside the group, mentions in a 1:1 conversation.
    assert_eq!(carol.send(group, say("@everyone", Vec::new(), true)).await, Err(CoreError::Conflict("refused by the group policy")));
    let stranger = MemberRef(qxp_core::model::ContactKeyId::from_bytes([7; 32]));
    assert_eq!(carol.send(group, say("@Nobody", vec![stranger], false)).await, Err(CoreError::Invalid));
    let forged = AppContent::Text(Text { everyone: true, ..match text("@everyone from mallory") { AppContent::Text(t) => t, _ => unreachable!() } });
    let deposit = mallory[0].encrypt(&forged);
    net.deposit(&deposit).await;
    alice.send(group, say("@everyone meeting at noon", Vec::new(), true)).await.unwrap();

    let all = ["@Bob lunch?", "@everyone from mallory", "@everyone meeting at noon"];
    sync_until(&mut bob, &mut bob_feed, "bob reads all", |c| all.iter().all(|t| group_has(c, group, t))).await;
    sync_until(&mut carol, &mut carol_feed, "carol reads all", |c| all.iter().all(|t| group_has(c, group, t))).await;
    let (bob_events, carol_events) = (bob.take_events(), carol.take_events());
    assert_eq!((mentions_of(&bob_events, group), mentions_of(&carol_events, group)), (2, 1));
    for c in [&bob, &carol] {
        assert_eq!(c.diagnostics().drops.mention_everyone_refused, 1);
        let shown = group_text(c, group, "@everyone from mallory").unwrap();
        assert!(!shown.everyone, "kept as a plain message");
        assert!(group_text(c, group, "@everyone meeting at noon").unwrap().everyone);
    }
    assert_eq!(group_text(&carol, group, "@Bob lunch?").unwrap().mentions, [bob_member]);
    // The mentions survive a restart (message store version 3).
    let mut restored = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&bob.export_state().unwrap())).unwrap();
    restored.import_message_store(&bob.export_message_store().unwrap()).unwrap();
    assert_eq!(group_text(&restored, group, "@Bob lunch?").unwrap().mentions, [bob_member]);
    bob_feed.close().await;
    carol_feed.close().await;
}

/// Votes and options of a poll as a client tallies it (who voted what;
/// the per-client fields `own_choices` and `can_close` left out).
fn tally(client: &Client, group: qxp_core::model::ConversationId, poll: MessageId) -> (Vec<(String, Vec<MemberRef>)>, u32, bool) {
    let view = client.poll_view(group, poll).unwrap();
    (view.options.into_iter().map(|o| (o.text, o.voters)).collect(), view.voters, view.closed)
}

/// A poll in a group of four real clients: every client shows the same
/// counts and voter lists, a second vote replaces the first, and a vote
/// ordered after the author's close counts nowhere, the voter's own client
/// included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_tallies_are_identical_on_every_member() {
    use common::sync_until;
    use qxp_core::client::feedconn::FeedConn;
    let planes = Planes::start(options()).await;
    let mut clients: Vec<(Client, FeedConn)> = Vec::new();
    for name in ["alice", "bob", "carol", "dave"] {
        let mut c = account(&planes, name).await;
        let feed = c.connect_feed().await.unwrap();
        clients.push((c, feed));
    }
    let group = clients[0].0.create_group("Dinner", GroupKind::Community).unwrap();
    let group_id = clients[0].0.group_id(group).unwrap();
    let mut kps = Vec::new();
    for (c, _) in &mut clients[1..] {
        kps.push(c.group_key_package(&group_id, "").unwrap());
    }
    clients[0].0.add_group_members(group, &kps).await.unwrap();
    let invitations = clients[0].0.group_invitations(group).unwrap();
    for ((c, _), invitation) in clients[1..].iter_mut().zip(&invitations) {
        assert_eq!(c.join_group(invitation, "Dinner").await.unwrap(), group);
    }
    let members: Vec<MemberRef> = clients.iter().map(|(c, _)| own_member(c, group)).collect();

    let draft = PollCreate { question: "Where?".into(), options: vec!["pizza".into(), "sushi".into()], multi: false, closes_at_day: None };
    let poll = clients[0].0.create_poll(group, draft.clone()).await.unwrap();
    for (c, feed) in &mut clients[1..] {
        sync_until(c, feed, "poll received", |c| c.poll_view(group, poll).is_ok()).await;
        let page = c.message_page(group, None, 10).unwrap();
        assert!(page.iter().any(|m| m.id == poll && m.content.to_app(m.id) == AppContent::PollCreate(draft.clone())));
    }

    // Bob changes his mind: only his second vote counts, and it lists him
    // after Dave (voters come in the feed order of their counted vote).
    for (i, choices) in [(0, 0b01), (1, 0b01), (2, 0b01), (3, 0b10), (1, 0b10)] {
        let (c, _) = &mut clients[i];
        c.vote_poll(group, poll, choices).await.unwrap();
        assert_eq!(c.poll_view(group, poll).unwrap().own_choices, choices, "own vote shown at once");
    }
    let expected = (
        vec![("pizza".to_string(), vec![members[0], members[2]]), ("sushi".to_string(), vec![members[3], members[1]])],
        4,
        false,
    );
    for (c, feed) in &mut clients {
        sync_until(c, feed, "all votes", |c| tally(c, group, poll) == expected).await;
    }
    // A choice the poll does not offer, or two in a single-choice poll,
    // never leaves the client.
    assert!(clients[2].0.vote_poll(group, poll, 0b100).await.is_err());
    assert!(clients[2].0.vote_poll(group, poll, 0b11).await.is_err());
    assert!(clients[1].0.close_poll(group, poll).await.is_err(), "only the author closes");

    // Alice closes; Dave votes before his client has read the close, so
    // the feed orders his vote after it.
    clients[0].0.close_poll(group, poll).await.unwrap();
    assert!(!clients[0].0.poll_view(group, poll).unwrap().can_close);
    clients[3].0.vote_poll(group, poll, 0b01).await.unwrap();
    let closed = (expected.0.clone(), 4, true);
    for (c, feed) in &mut clients {
        sync_until(c, feed, "poll closed", |c| tally(c, group, poll) == closed && c.diagnostics().drops.poll_votes_after_close == 1).await;
    }
    assert_eq!(clients[3].0.poll_view(group, poll).unwrap().own_choices, 0b10, "dave's late vote does not count for him either");
    assert!(clients[3].0.vote_poll(group, poll, 0b01).await.is_err(), "closed polls take no vote");
    for (c, _) in &clients {
        let drops = c.diagnostics().drops;
        assert_eq!((drops.poll_refused, drops.group_refused), (0, 0), "{:?}", c.diagnostics());
    }

    // The tally survives a restart from the saved state and pages.
    let (mut carol, carol_feed) = clients.remove(2);
    let state = carol.export_state().unwrap();
    let pages = carol.export_message_store().unwrap();
    carol_feed.close().await;
    carol.close_connections().await;
    let mut restored = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    restored.import_message_store(&pages).unwrap();
    assert_eq!(tally(&restored, group, poll), closed);
    assert_eq!(restored.poll_view(group, poll).unwrap().own_choices, 0b01);
    planes.cleanup().await;
}

/// Percentile `p` (0-100) of sorted `v`, nearest rank.
fn pct<T: Copy>(v: &[T], p: f64) -> T {
    let rank = ((p / 100.0) * v.len() as f64).ceil() as usize;
    v[rank.clamp(1, v.len()) - 1]
}

/// A self update of `from` sent through the Poste; every other device
/// applies it one after the other and the time each takes is returned with
/// the commit size and its chunk count.
async fn timed_update(net: &mut Net, devs: &mut [Dev], from: usize) -> (usize, usize, Vec<Duration>) {
    let today = qxp_planes::today();
    let d = &mut devs[from];
    let out = d.group.as_mut().unwrap().self_update(&d.provider).unwrap();
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), REPLICAS, now(), at()).unwrap().unwrap();
    let chunks = usize::from(sealed.commit.manifest.chunks.get());
    let keys = d.g().watched_keys(now());
    let (proposals, item) = send_handshake(net, &sealed, &keys).await;
    devs[from].group.as_mut().unwrap().confirm_own_commit(&devs[from].provider, Some(item.seq), now()).unwrap();
    let fetched = fetch_handshake(net, devs, from, proposals.as_ref(), &item).await;
    let mut times = Vec::new();
    tokio::task::block_in_place(|| {
        for (dev, f) in devs.iter_mut().zip(&fetched) {
            if let Some((committer, _, bytes)) = f {
                let started = Instant::now();
                dev.group.as_mut().unwrap().apply_commit(&dev.provider, *committer, bytes, item.seq, today, now()).unwrap();
                times.push(started.elapsed());
            }
        }
    });
    times.sort();
    (out.commit.len(), chunks, times)
}

/// Room benchmark below the 128-device cap (under the gate):
/// commit, Welcome and tree sizes with their chunk counts, the native CPU
/// time of one commit on every receiving device, and the server egress
/// they imply, for 3, 30 and 128 leaves and for 128 leaves held by members
/// with 2 or 3 devices. Each size line is printed for the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_sizes_and_commit_cost_up_to_the_cap() {
    let planes = Planes::start(options()).await;
    let mut net = Net::start(&planes).await;
    let mut three = vec![3; 42];
    three.extend([1, 1]);
    for (what, per_member) in [("3x1", vec![1; 3]), ("30x1", vec![1; 30]), ("128x1", vec![1; 128]), ("64x2", vec![2; 64]), ("42x3+2", three)] {
        let group_id: [u8; 32] = kdf::random().unwrap();
        let mut devs = devices(group_id, &per_member);
        let n = devs.len();
        assert!(n <= MAX_GROUP_DEVICES);
        let started = Instant::now();
        let built = build(&mut net, &mut devs, group_id).await;
        let build_time = started.elapsed();
        sizes_line(what, built);
        let (commit, chunks, times) = timed_update(&mut net, &mut devs, n - 1).await;
        assert_eq!(times.len(), n - 1);
        // Each receiver reads one pointer item (the 4 608-byte tier) and
        // its replica's chunks (one 61 440-byte frame each).
        let item = qxp_wire::TIERS[1];
        let egress_commit = (n - 1) * (item + chunks * qxp_wire::MAX_TIER);
        let egress_message = (n - 1) * item;
        eprintln!(
            "room {what}: leaves={n} built_in={build_time:?} update_commit={commit} commit_chunks={chunks} apply_commit p50={:?} p99={:?} max={:?} \
             egress_per_commit={egress_commit} egress_per_message={egress_message}",
            pct(&times, 50.0),
            pct(&times, 99.0),
            times[times.len() - 1],
        );
        // A message still reaches every device after the update.
        broadcast(&mut net, &mut devs, 0, &text(what)).await;
        // The room cap needs a commit processed within a second.
        assert!(times[times.len() - 1] < Duration::from_secs(1), "{what}: {times:?}");
    }
    planes.cleanup().await;
}

/// A burst of 200 group texts from one member, each send awaited (the
/// queue sends it and waits for its acknowledgement before returning):
/// every one is acknowledged and read by the other member. Prints the
/// time of a send, the cost the deposit queue adds being measured here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_group_sends_is_acknowledged_and_read() {
    use common::sync_until;
    use qxp_core::client::MessageStatus;
    use qxp_core::model::OutgoingContent;
    const N: usize = 200;
    let planes = Planes::start(options()).await;
    let mut alice = account(&planes, "alice").await;
    let mut bob = account(&planes, "bob").await;
    let mut bob_feed = bob.connect_feed().await.unwrap();
    ensure(&mut alice, Context::Deposit, N + 10).await;
    let group = alice.create_group("Burst", GroupKind::Community).unwrap();
    let group_id = alice.group_id(group).unwrap();
    let kps = vec![bob.group_key_package(&group_id, "").unwrap()];
    alice.add_group_members(group, &kps).await.unwrap();
    let invitations = alice.group_invitations(group).unwrap();
    bob.join_group(&invitations[0], "Burst").await.unwrap();

    let say = |body: String| OutgoingContent::Text { body, format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    let mut times = Vec::with_capacity(N);
    let started = Instant::now();
    for i in 0..N {
        let t = Instant::now();
        alice.send(group, say(format!("burst {i}"))).await.unwrap();
        times.push(t.elapsed());
    }
    let total = started.elapsed();
    times.sort();
    eprintln!("group send: {N} sends in {total:?}, p50={:?} p90={:?} p99={:?} max={:?}", pct(&times, 50.0), pct(&times, 90.0), pct(&times, 99.0), times[N - 1]);
    let acked = alice.messages(&group.to_text()).iter().filter(|r| r.from_me() && r.status != MessageStatus::Pending).count();
    assert_eq!(acked, N, "every send acknowledged");
    sync_until(&mut bob, &mut bob_feed, "bob reads the burst", |c| (0..N).all(|i| group_has(c, group, &format!("burst {i}")))).await;
    bob_feed.close().await;
    planes.cleanup().await;
}

/// A receiver reads a later slot before its delayed catch-up. The skipped
/// counter raises an alarm while the network is cut, then arrives on the
/// catch-up and leaves no gap behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delayed_catch_up_resolves_its_withheld_alarm() {
    use qxp_core::model::{Alarm, ClientEvent, OutgoingContent};
    const SLOT_MS: u64 = 3_000;
    let planes = Planes::start(common::Options { slot_ms: SLOT_MS, rotation_window_ms: 750, ..options() }).await;
    let mut config = planes.client_config();
    config.gap_alarm_ms = 3_000;
    let mut alice = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
    alice.register("alice", "a long enough password", "alice").await.unwrap();
    let alice_feed = alice.connect_feed().await.unwrap();
    let mut bob = Client::new(config, NativePlatform::boxed(), None).unwrap();
    bob.register("bob", "a long enough password", "bob").await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let group = alice.create_group("Delayed catch-up", GroupKind::Community).unwrap();
    let group_id = alice.group_id(group).unwrap();
    let kp = bob.group_key_package(&group_id, "").unwrap();
    alice.add_group_members(group, &[kp]).await.unwrap();
    let invitations = alice.group_invitations(group).unwrap();
    bob.join_group(&invitations[0], "Delayed catch-up").await.unwrap();
    alice.take_events();
    bob.take_events();
    let say = |body: &str| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    async fn round(client: &mut Client, feed: &mut FeedConn, alarms: &mut Vec<ClientEvent>) {
        let _ = client.maintenance().await;
        if client.sync_feed(feed, 20).await.unwrap() == FeedStatus::Reconnect {
            if let Ok(fresh) = client.connect_feed().await {
                *feed = fresh;
            }
        }
        alarms.extend(client.take_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })));
    }

    // Close Bob's connection early enough to seal the first message in this
    // slot, then return just after the boundary: the new live connection
    // cannot carry the old slot, whose catch-up is not due yet.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = qxp_planes::now_ms();
        if now % SLOT_MS < 1_000 {
            break;
        }
        assert!(Instant::now() < deadline, "no early slot for the controlled cut");
        round(&mut bob, &mut bob_feed, &mut Vec::new()).await;
    }
    bob_feed.close().await;
    let offline = bob.slot_now();
    alice.send(group, say("first in the old slot")).await.unwrap();
    loop {
        let now = qxp_planes::now_ms();
        if now / SLOT_MS == offline + 1 && (100..600).contains(&(now % SLOT_MS)) {
            break;
        }
        assert!(now / SLOT_MS <= offline + 1 && Instant::now() < deadline + Duration::from_secs(30), "missed the return window");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    bob_feed = bob.connect_feed().await.unwrap();
    assert_eq!(bob_feed.slot(), offline + 1);
    alice.send(group, say("second in the new slot")).await.unwrap();
    let mut alarms = Vec::new();
    while !group_has(&bob, group, "second in the new slot") {
        assert!(Instant::now() < deadline + Duration::from_secs(60), "the new live message never arrived");
        round(&mut bob, &mut bob_feed, &mut alarms).await;
    }
    assert!(!group_has(&bob, group, "first in the old slot"), "the catch-up arrived before the controlled cut");

    // The later counter is visible. Hold every connection long enough for
    // its gap to raise the typed alarm, without allowing the old item back.
    planes.proxy.refuse(true);
    planes.proxy.kill("/v2/");
    let until = Instant::now() + Duration::from_millis(3_500);
    while Instant::now() < until {
        round(&mut bob, &mut bob_feed, &mut alarms).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(alarms.iter().any(|e| matches!(e, ClientEvent::Alarm { alarm: Alarm::MessageWithheld, .. })), "no alarm for the visible skipped counter");
    assert!(!group_has(&bob, group, "first in the old slot"));
    assert!(check_no_unresolved_withheld(&[&bob], group, &alarms).is_err(), "a genuinely missing counter was accepted");
    planes.proxy.refuse(false);
    while !group_has(&bob, group, "first in the old slot") || bob.pending_group_gaps(group).unwrap() != 0 {
        assert!(Instant::now() < deadline + Duration::from_secs(90), "the old slot never caught up: {:?}", bob.diagnostics());
        round(&mut bob, &mut bob_feed, &mut alarms).await;
    }
    check_no_unresolved_withheld(&[&bob], group, &alarms).unwrap();
    bob_feed.close().await;
    alice_feed.close().await;
    planes.cleanup().await;
}

/// Group sends made while the network is down (every connection cut, new
/// ones refused), in slots of three seconds so that held deposits cross
/// slot boundaries, from wallets refilled by the maintenance only: texts,
/// the delivered receipts that leave alone, a poll, its votes and its
/// close all reach every member once the network is back, and no skipped
/// counter stays missing after the catch-up. A group deposit that failed
/// used to be lost (shown as sent, never received, its MLS generation spent), and a
/// receipt sent again took a new counter, which members reported as a
/// withheld message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_sends_through_network_cuts_reach_every_member() {
    use qxp_core::model::{ClientEvent, MessageState, OutgoingContent};
    const N: usize = 4;
    const MESSAGES: usize = 48;
    type Members = [(Client, FeedConn)];
    // One step of every live client, keeping the alarms they raise. The
    // calls fail while the network is down; the next step tries again.
    async fn round(clients: &mut Members, alarms: &mut Vec<ClientEvent>) {
        for (c, feed) in clients.iter_mut() {
            let _ = c.maintenance().await;
            if c.sync_feed(feed, 20).await.unwrap() == FeedStatus::Reconnect {
                if let Ok(fresh) = c.connect_feed().await {
                    *feed = fresh;
                }
            }
            alarms.extend(c.take_events().into_iter().filter(|e| matches!(e, ClientEvent::Alarm { .. })));
        }
    }
    async fn settle(clients: &mut Members, alarms: &mut Vec<ClientEvent>, done: impl Fn(&Members) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !done(clients) {
            if Instant::now() >= deadline {
                return false;
            }
            round(clients, alarms).await;
        }
        true
    }
    // Rounds for `ms` with the network down, then back.
    async fn cut_for(planes: &Planes, clients: &mut Members, alarms: &mut Vec<ClientEvent>, ms: u64) {
        planes.proxy.refuse(true);
        planes.proxy.kill("/v2/");
        let until = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < until {
            round(clients, alarms).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        planes.proxy.refuse(false);
    }
    let planes = Planes::start(common::Options { slot_ms: 3_000, rotation_window_ms: 750, ..options() }).await;
    // A counter still missing 3 s after a later one is reported.
    let mut config = planes.client_config();
    config.gap_alarm_ms = 3_000;
    let mut clients: Vec<(Client, FeedConn)> = Vec::new();
    for i in 0..N {
        let mut c = Client::new(config.clone(), NativePlatform::boxed(), None).unwrap();
        c.register(&format!("member{i}"), "a long enough password", &format!("member{i}")).await.unwrap();
        let feed = c.connect_feed().await.unwrap();
        clients.push((c, feed));
    }
    let group = clients[0].0.create_group("Cuts", GroupKind::Community).unwrap();
    let group_id = clients[0].0.group_id(group).unwrap();
    let mut kps = Vec::new();
    for (c, _) in &mut clients[1..] {
        kps.push(c.group_key_package(&group_id, "").unwrap());
    }
    clients[0].0.add_group_members(group, &kps).await.unwrap();
    let invitations = clients[0].0.group_invitations(group).unwrap();
    for ((c, _), invitation) in clients[1..].iter_mut().zip(&invitations) {
        assert_eq!(c.join_group(invitation, "Cuts").await.unwrap(), group);
    }
    for (c, _) in &mut clients {
        c.take_events();
    }
    let mut alarms = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    let say = |body: String| OutgoingContent::Text { body, format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    for i in 0..MESSAGES {
        // Four messages of every twelve are sent into a cut.
        let cut = i % 12 < 4;
        planes.proxy.refuse(cut);
        if cut {
            planes.proxy.kill("/v2/");
        }
        if let Err(e) = clients[i % N].0.send(group, say(format!("cut message {i}"))).await {
            failures.push(format!("message {i} refused: {e:?}"));
        }
        round(&mut clients, &mut alarms).await;
        if cut {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    planes.proxy.refuse(false);
    let missing = |clients: &Members| -> Vec<(usize, usize)> {
        (0..MESSAGES)
            .flat_map(|i| (0..N).filter(move |m| *m != i % N).map(move |m| (i, m)))
            .filter(|&(i, m)| !group_has(&clients[m].0, group, &format!("cut message {i}")))
            .collect()
    };
    if !settle(&mut clients, &mut alarms, |c| missing(c).is_empty()).await {
        let lost = missing(&clients);
        failures.push(format!("{} of {} deliveries missing {lost:?}", lost.len(), MESSAGES * (N - 1)));
    }

    // Delivered receipts leave alone 1 to 4 s after the message is read:
    // all three into a cut.
    clients[0].0.send(group, say("receipts please".into())).await.unwrap();
    settle(&mut clients, &mut alarms, |c| (1..N).all(|m| group_has(&c[m].0, group, "receipts please"))).await;
    cut_for(&planes, &mut clients, &mut alarms, 5_000).await;
    let delivered = |c: &Members| {
        let page = c[0].0.message_page(group, None, 200).unwrap();
        page.iter().find(|r| r.text() == Some("receipts please")).is_some_and(|r| {
            c[0].0.message_views(std::slice::from_ref(r)).pop().is_some_and(|v| v.status == MessageState::Delivered)
        })
    };
    if !settle(&mut clients, &mut alarms, delivered).await {
        failures.push("the receipts sent into a cut never arrived".into());
    }

    // A poll, three votes and the close, each made into a cut.
    planes.proxy.refuse(true);
    planes.proxy.kill("/v2/");
    let draft = PollCreate { question: "Where?".into(), options: vec!["pizza".into(), "sushi".into()], multi: false, closes_at_day: None };
    let created = clients[0].0.create_poll(group, draft).await;
    cut_for(&planes, &mut clients, &mut alarms, 1_500).await;
    match created {
        Err(e) => failures.push(format!("poll refused: {e:?}")),
        Ok(poll) => {
            if !settle(&mut clients, &mut alarms, |c| c.iter().all(|(c, _)| c.poll_view(group, poll).is_ok())).await {
                failures.push("the poll never reached every member".into());
            }
            planes.proxy.refuse(true);
            planes.proxy.kill("/v2/");
            for (m, (c, _)) in clients.iter_mut().enumerate().skip(1) {
                let choices = if m == 1 { 0b10 } else { 0b01 };
                match c.vote_poll(group, poll, choices).await {
                    Ok(()) => assert_eq!(c.poll_view(group, poll).unwrap().own_choices, choices, "own vote shown at once"),
                    Err(e) => failures.push(format!("vote of member {m} refused: {e:?}")),
                }
            }
            cut_for(&planes, &mut clients, &mut alarms, 1_500).await;
            let counted = |c: &Members| c.iter().all(|(c, _)| c.poll_view(group, poll).is_ok_and(|v| v.voters == 3));
            if !settle(&mut clients, &mut alarms, counted).await {
                failures.push("the votes made into a cut were not all counted".into());
            }
            planes.proxy.refuse(true);
            planes.proxy.kill("/v2/");
            if let Err(e) = clients[0].0.close_poll(group, poll).await {
                failures.push(format!("close refused: {e:?}"));
            }
            cut_for(&planes, &mut clients, &mut alarms, 1_500).await;
            if !settle(&mut clients, &mut alarms, |c| c.iter().all(|(c, _)| c.poll_view(group, poll).is_ok_and(|v| v.closed))).await {
                failures.push("the close made into a cut did not reach every member".into());
            }
            let tallies: Vec<_> = clients.iter().map(|(c, _)| tally(c, group, poll)).collect();
            if tallies.iter().any(|t| *t != tallies[0]) {
                failures.push(format!("tallies differ: {tallies:?}"));
            }
        }
    }

    // Past the gap delay, a counter spent on an envelope that never left
    // would be reported now.
    let quiet = Instant::now() + Duration::from_secs(5);
    while Instant::now() < quiet {
        round(&mut clients, &mut alarms).await;
    }
    let refs: Vec<_> = clients.iter().map(|(client, _)| client).collect();
    if let Err(e) = check_no_unresolved_withheld(&refs, group, &alarms) {
        failures.push(e);
    }
    let senders: Vec<_> = clients.iter().map(|(c, _)| (c.diagnostics().pending_deposits, c.diagnostics().last_error)).collect();
    let diagnostics: Vec<_> = clients.iter().map(|(c, _)| c.diagnostics()).collect();
    assert!(failures.is_empty(), "{failures:#?}; pending deposits and last error per member {senders:?}; alarms {alarms:?}; diagnostics {diagnostics:#?}");
    for (c, feed) in clients {
        let drops = c.diagnostics().drops;
        assert_eq!((drops.group_refused, drops.mls_refused, drops.wrong_key, drops.poll_refused), (0, 0, 0, 0), "{:?}", c.diagnostics());
        feed.close().await;
    }
    planes.cleanup().await;
}

/// Delivery tails in a room of 128 real clients (under the
/// gate), each with its own metered feed connection, built by one batched
/// add. Six hours of the room's traffic (50 items per user and day, 10 %
/// of them in the room: 160 messages) are sent one every 1.5 s instead of
/// over six hours, with one commit half way (the cadence asks less
/// than one in six hours at this size). Delivery runs from the send call
/// to the message shown by a member; checkpoints are signed every 2 s as
/// in production and send shaping is off, so the tails are the Poste's
/// and the clients' share only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn room_delivery_tails_with_real_clients() {
    use common::FeedMeter;
    use futures::future::join_all;
    use qxp_core::client::feedconn::FeedConn;
    use qxp_core::model::{GroupRole, OutgoingContent};
    const N: usize = 128;
    const MESSAGES: usize = N * 50 / 10 / 4;
    // The clients, their meters and the planes share this process: 1 324
    // descriptors at the peak. Under the 1 024 of a systemd
    // service's soft limit, a connect failed after 20 minutes; nextest and
    // the production server (deploy/production/compose.yml) raise it.
    if let Some(soft) = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|l| l.lines().find(|l| l.starts_with("Max open files")).and_then(|l| l.split_whitespace().nth(3)?.parse::<u64>().ok()))
    {
        assert!(soft >= 4_096, "open files limit {soft}: this test needs 4 096 (raise it with `ulimit -n`)");
    }
    let options = common::Options { checkpoint_interval_ms: 2_000, tokens_per_minute: 100_000, free_tokens_per_day: 100_000, ..common::Options::default() };
    let planes = Planes::start(options).await;
    let started = Instant::now();
    let mut meters: Vec<FeedMeter> = Vec::new();
    let mut clients: Vec<(Client, FeedConn)> = Vec::new();
    for i in 0..N {
        let meter = FeedMeter::default();
        let mut c = Client::new(planes.client_config(), NativePlatform::metered(meter.clone(), None), None).unwrap();
        c.register(&format!("member{i}"), "a long enough password", &format!("member{i}")).await.unwrap();
        // The owner uploads the add (proposals, Welcome and tree for 127
        // joiners); each member fetches its Welcome and tree replicas.
        let (put, get) = if i == 0 { (480, 64) } else { (16, 96) };
        ensure(&mut c, Context::ObjectPut, put).await;
        ensure(&mut c, Context::ObjectGet, get).await;
        ensure(&mut c, Context::Deposit, 24).await;
        let feed = c.connect_feed().await.unwrap();
        clients.push((c, feed));
        meters.push(meter);
    }
    eprintln!("room 128 clients: registered in {:?}", started.elapsed());
    let group = clients[0].0.create_group("Benchmark", GroupKind::Community).unwrap();
    let group_id = clients[0].0.group_id(group).unwrap();
    let kps: Vec<Vec<u8>> = clients[1..].iter_mut().enumerate().map(|(i, (c, _))| c.group_key_package(&group_id, &format!("member{}", i + 1)).unwrap()).collect();
    let add = Instant::now();
    clients[0].0.add_group_members(group, &kps).await.unwrap();
    let add = add.elapsed();
    let invitations = clients[0].0.group_invitations(group).unwrap();
    let mut joins = Vec::new();
    for ((c, _), invitation) in clients[1..].iter_mut().zip(&invitations) {
        let t = Instant::now();
        assert_eq!(c.join_group(invitation, "Benchmark").await.unwrap(), group);
        joins.push(t.elapsed());
    }
    joins.sort();
    eprintln!(
        "room 128 clients: add of 127 in {add:?}; join (Welcome and tree fetched, tree checked) p50={:?} max={:?}; built at {:?}",
        pct(&joins, 50.0),
        joins[joins.len() - 1],
        started.elapsed()
    );
    // No warm-up: the first message goes at once, before most members have
    // read their feed since they joined, and every one of them must show it.
    for (c, _) in &mut clients {
        c.take_events();
    }

    let say = |body: String| OutgoingContent::Text { body, format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    let bytes_before: u64 = meters.iter().map(|m| m.lock().unwrap().received_bytes).sum();
    // Message i: sent at, sender, and when each member showed it.
    let mut sent: Vec<(Instant, usize)> = Vec::new();
    let mut shown: Vec<Vec<Option<Instant>>> = Vec::new();
    let mut next_send = Instant::now();
    let mut commit_at: Option<(Instant, u64)> = None;
    let mut commit_done: Vec<Option<Instant>> = vec![None; N];
    let deadline = Instant::now() + Duration::from_secs(MESSAGES as u64 * 2 + 300);
    loop {
        if Instant::now() >= deadline {
            // Messages sent in the last 30 s may still be on their way:
            // counted apart from the missing ones.
            let settled = sent.iter().take_while(|(at, _)| *at + Duration::from_secs(30) <= deadline).count();
            let missing: Vec<(usize, usize)> = shown[..settled]
                .iter()
                .zip(&sent)
                .enumerate()
                .flat_map(|(i, (s, (_, from)))| s.iter().enumerate().filter(move |(m, t)| m != from && t.is_none()).map(move |(m, _)| (i, m)))
                .collect();
            let late_commit: Vec<usize> = (0..N).filter(|&m| commit_done[m].is_none()).collect();
            let worst = missing.first().map_or(1, |&(_, m)| m);
            panic!(
                "room run timed out: {} of {} deliveries missing (first {:?}), {} messages sent in the last 30 s not counted, \
                 commit not applied by {late_commit:?}; member {worst}: {:?}",
                missing.len(),
                settled * (N - 1),
                &missing[..missing.len().min(20)],
                sent.len() - settled,
                clients[worst].0.diagnostics()
            );
        }
        if sent.len() < MESSAGES && Instant::now() >= next_send {
            let from = kdf::random_below(N as u64).unwrap() as usize;
            let i = sent.len();
            sent.push((Instant::now(), from));
            shown.push(vec![None; N]);
            clients[from].0.send(group, say(format!("room message {i}"))).await.unwrap();
            next_send += Duration::from_millis(1_500);
            if i == MESSAGES / 2 {
                let epoch = group_view(&clients[0].0, group).epoch.0;
                let member = own_member(&clients[1].0, group);
                clients[0].0.set_group_role(group, member, Some(GroupRole::Moderator)).await.unwrap();
                commit_at = Some((Instant::now(), epoch + 1));
            }
        }
        join_all(clients.iter_mut().map(|(c, feed)| async move {
            // Background work between reads, as every real client does: a
            // commit whose fetch failed under load is fetched again there.
            // Its own failures are retried at the next turn.
            let _ = c.maintenance().await;
            if c.sync_feed(feed, 50).await.unwrap() == FeedStatus::Reconnect {
                *feed = c.connect_feed().await.unwrap();
            }
        }))
        .await;
        let now_i = Instant::now();
        for (m, (c, _)) in clients.iter().enumerate() {
            let page = c.message_page(group, None, qxp_core::client::message_store::PAGE_RECORDS).unwrap();
            for record in page.iter().filter(|r| !r.from_me()) {
                let Some(i) = record.text().and_then(|t| t.strip_prefix("room message ")).and_then(|n| n.parse::<usize>().ok()) else { continue };
                shown[i][m].get_or_insert(now_i);
            }
            if let Some((_, epoch)) = commit_at {
                if group_view(c, group).epoch.0 >= epoch {
                    commit_done[m].get_or_insert(now_i);
                }
            }
        }
        let all_shown = shown.iter().zip(&sent).all(|(s, (_, from))| s.iter().enumerate().all(|(m, t)| m == *from || t.is_some()));
        if sent.len() == MESSAGES && all_shown && commit_done.iter().all(Option::is_some) {
            break;
        }
    }
    let bytes = meters.iter().map(|m| m.lock().unwrap().received_bytes).sum::<u64>() - bytes_before;
    let mut delays: Vec<Duration> = Vec::new();
    for (s, (at, from)) in shown.iter().zip(&sent) {
        delays.extend(s.iter().enumerate().filter(|(m, _)| m != from).map(|(_, t)| t.unwrap() - *at));
    }
    delays.sort();
    let (commit_sent, _) = commit_at.unwrap();
    let mut commit_delays: Vec<Duration> = commit_done.iter().map(|t| t.unwrap().saturating_duration_since(commit_sent)).collect();
    commit_delays.sort();
    eprintln!(
        "room 128 clients: {} deliveries of {MESSAGES} messages p50={:?} p99={:?} p99.9={:?} max={:?}; commit applied by all p50={:?} max={:?}; \
         feed bytes received by all members {bytes} ({} per message per member, checkpoints and the commit pointer included); run {:?}",
        delays.len(),
        pct(&delays, 50.0),
        pct(&delays, 99.0),
        pct(&delays, 99.9),
        delays[delays.len() - 1],
        pct(&commit_delays, 50.0),
        commit_delays[N - 1],
        bytes / (MESSAGES as u64 * (N as u64 - 1)),
        started.elapsed()
    );
    assert_eq!(delays.len(), MESSAGES * (N - 1));
    for (c, _) in &clients {
        let drops = c.diagnostics().drops;
        assert_eq!((drops.group_refused, drops.group_policy_rejected), (0, 0), "{:?}", c.diagnostics());
    }
    for (_, feed) in clients {
        feed.close().await;
    }
    planes.cleanup().await;
}

/// A second device of the group's creator gets into the group through
/// the household (question 14): the authority device
/// offers the group with its contact key, certifies the new device's leaf
/// and commits its Add; the new device joins from the invitation, reads
/// and sends. The group's contact key never leaves the authority device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_creators_second_device_joins_the_group_through_the_household() {
    use common::sync_until;
    use qxp_core::household::enrol::Payload;
    use qxp_core::model::OutgoingContent;
    let planes = Planes::start(options()).await;
    let (mut alice, mut bob) = common::pair(&planes).await;
    let group = alice.client.create_group("Lunch", GroupKind::Community).unwrap();
    let group_id = alice.client.group_id(group).unwrap();
    alice.client.add_group_members(group, &[bob.client.group_key_package(&group_id, "").unwrap()]).await.unwrap();
    let invitation = alice.client.group_invitations(group).unwrap().remove(0);
    bob.client.join_group(&invitation, "Lunch").await.unwrap();

    let mut laptop = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    laptop.register("alice-laptop", "laptop long password", "Alice").await.unwrap();
    let mut laptop_feed = laptop.connect_feed().await.unwrap();
    let offers = alice.client.household_offer().unwrap();
    let requests = laptop.household_enrol(&offers).unwrap();
    let granted = alice.client.household_certify(b"laptop household key", &requests[0]).await.unwrap();
    let mut kps = Vec::new();
    for batch in laptop.household_enrolled(&granted).unwrap() {
        let Payload::KeyPackages(entries) = Payload::decode(&batch).unwrap() else { panic!("key packages expected") };
        kps.extend(entries);
    }
    let kp = kps.iter().find(|e| e.group_id.as_bytes()[..] == group_id[..]).expect("a KeyPackage for the group");
    // A device certified by another contact key is no household device of
    // Alice's: refused.
    let mut stranger = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    let foreign = stranger.group_key_package(&group_id, "").unwrap();
    assert_eq!(alice.client.household_add_group_device(group, &foreign).await.err(), Some(CoreError::ForeignIdentity));
    alice.client.household_add_group_device(group, &kp.key_package).await.unwrap();
    sync_until(&mut alice.client, &mut alice.feed, "add ordered", |c| group_view(c, group).devices == 3).await;
    let invitation = alice.client.group_invitations(group).unwrap().remove(0);
    assert_eq!(laptop.household_join_group(&invitation, "Lunch").await.unwrap(), group);
    let view = group_view(&laptop, group);
    assert_eq!((view.members, view.devices), (2, 3), "one more device, no new member");
    sync_until(&mut bob.client, &mut bob.feed, "bob sees the laptop", |c| group_view(c, group).devices == 3).await;

    let say = |body: &str| OutgoingContent::Text { body: body.into(), format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    bob.client.send(group, say("hello laptop")).await.unwrap();
    sync_until(&mut laptop, &mut laptop_feed, "bob on the laptop", |c| group_has(c, group, "hello laptop")).await;
    laptop.send(group, say("from the laptop")).await.unwrap();
    sync_until(&mut bob.client, &mut bob.feed, "the laptop on bob", |c| group_has(c, group, "from the laptop")).await;
    // One name for each message on every device of every member.
    sync_until(&mut alice.client, &mut alice.feed, "the laptop on the phone", |c| group_has(c, group, "from the laptop")).await;
    let named = |c: &Client, text: &str| c.message_page(group, None, 200).unwrap().into_iter().find(|m| m.text() == Some(text)).unwrap().id;
    for text in ["hello laptop", "from the laptop"] {
        assert_eq!([&alice.client, &laptop].map(|c| named(c, text)), [named(&bob.client, text); 2]);
    }
    // Bob sees one member, Alice, writing from two devices.
    assert_eq!(own_member(&laptop, group), own_member(&alice.client, group));
    // The laptop holds no contact key of the group: it offers nothing.
    assert!(laptop.household_offer().unwrap().is_empty());
    for c in [&alice.client, &bob.client, &laptop] {
        let drops = c.diagnostics().drops;
        assert_eq!((drops.group_refused, drops.group_policy_rejected), (0, 0), "{:?}", c.diagnostics());
    }
    planes.cleanup().await;
}

/// Carol, a member, seals items as members do, under an MLS header naming
/// an epoch that is not the one of their label: far ahead, just ahead, in
/// the past, and again and again. Each is refused, and Alice and Bob go on
/// writing, removing her and following the epochs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_naming_a_false_epoch_stops_nobody() {
    use common::sync_until;
    use qxp_core::model::{GroupRole, OutgoingContent};
    let planes = Planes::start(options()).await;
    let mut alice = account(&planes, "alice").await;
    let mut bob = account(&planes, "bob").await;
    let mut carol = account(&planes, "carol").await;
    for c in [&mut alice, &mut bob, &mut carol] {
        ensure(c, Context::Deposit, 40).await;
    }
    let mut alice_feed = alice.connect_feed().await.unwrap();
    let mut bob_feed = bob.connect_feed().await.unwrap();
    let mut carol_feed = carol.connect_feed().await.unwrap();
    let group = alice.create_group("Lunch", GroupKind::Community).unwrap();
    let group_id = alice.group_id(group).unwrap();
    let kps = vec![bob.group_key_package(&group_id, "").unwrap(), carol.group_key_package(&group_id, "").unwrap()];
    alice.add_group_members(group, &kps).await.unwrap();
    let invitations = alice.group_invitations(group).unwrap();
    bob.join_group(&invitations[0], "Lunch").await.unwrap();
    carol.join_group(&invitations[1], "Lunch").await.unwrap();
    // A commit, so that there is a past epoch everybody still reads.
    alice.set_group_role(group, own_member(&bob, group), Some(GroupRole::Admin)).await.unwrap();
    let epoch = |c: &Client| group_view(c, group).epoch.0;
    for (c, feed) in [(&mut alice, &mut alice_feed), (&mut bob, &mut bob_feed), (&mut carol, &mut carol_feed)] {
        sync_until(c, feed, "epoch 2", |c| epoch(c) == 2).await;
    }

    let say = |body: String| OutgoingContent::Text { body, format: Default::default(), reply_to: None, mentions: Vec::new(), everyone: false };
    let content = text("false");
    let refused = |c: &Client| c.diagnostics().drops.group_refused;
    assert_eq!((refused(&alice), refused(&bob)), (0, 0));
    for (i, named) in (1..).zip([u64::MAX, 3, 4, 1, 0, u64::MAX, u64::MAX, 3, 3]) {
        carol.send_in_false_epoch(group, &content, named).await.unwrap();
        sync_until(&mut alice, &mut alice_feed, "alice refuses it", |c| refused(c) == i).await;
        sync_until(&mut bob, &mut bob_feed, "bob refuses it", |c| refused(c) == i).await;
        let body = format!("honest {i}");
        bob.send(group, say(body.clone())).await.unwrap_or_else(|e| panic!("bob is stopped by epoch {named}: {e:?}"));
        sync_until(&mut alice, &mut alice_feed, "alice reads bob", |c| group_has(c, group, &body)).await;
    }
    assert_eq!((epoch(&alice), epoch(&bob)), (2, 2));

    // Bob does not read his feed while Alice removes Carol: really behind,
    // he follows as soon as he reads it, and both write in the new epoch.
    alice.remove_group_member(group, own_member(&carol, group)).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "carol is out", |c| epoch(c) == 3).await;
    alice.send(group, say("just us".into())).await.unwrap();
    assert_eq!(epoch(&bob), 2);
    sync_until(&mut bob, &mut bob_feed, "bob catches up", |c| group_has(c, group, "just us")).await;
    assert_eq!(epoch(&bob), 3);
    bob.send(group, say("caught up".into())).await.unwrap();
    sync_until(&mut alice, &mut alice_feed, "alice reads bob again", |c| group_has(c, group, "caught up")).await;
    planes.cleanup().await;
}
