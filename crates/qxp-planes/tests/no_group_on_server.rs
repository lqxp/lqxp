//! After a group of five
//! members has lived through the real Poste (messages, a policy change, an
//! invite link with a join request, a member's own second device, a
//! removal by an admin), a database dump attacker and a reader of the
//! server's logs learn nothing that names the group or its members.
//!
//! 1. The columns of `guichet`, `poste` and `vitrine` are exactly the
//!    reviewed allow-list below: a new column fails until reviewed.
//! 2. No field of any row (`COPY … (FORMAT binary)`) and no line of the
//!    server's log holds the group id, a per-group contact key, a leaf
//!    signature key or credential, a `MemberRef`, a member's name in the
//!    group, a policy extension, an invite secret or a capability or key
//!    of the invite's objects, raw or printed. Positive controls: the
//!    card's object id and read capability hash are found where the Poste
//!    must keep them.
//! 3. No feed label repeats.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;
#[path = "group_engine/mod.rs"]
mod group_engine;

use std::collections::HashMap;

use common::logs::renderings;
use common::process::ServerProcess;
use futures::TryStreamExt;
use group_engine::*;
use qxp_core::envelope::{cap_hash, open_object, seal_object};
use qxp_core::group::invite::{InviteCard, JoinRequest, LinkKeys, CARD_MAX_READS, CARD_TTL_HOURS};
use qxp_core::kdf;
use qxp_core::model::{AppContent, Day, GroupEvent, GroupRole, ObjectId, ReadCap, Text, TextFormat};
use qxp_core::seams::Poste;
use qxp_core::tokens::Context;
use sqlx::Row;

/// Every column of the plane schemas, reviewed:
/// `schema.table.column type`.
const ALLOWED_COLUMNS: &[&str] = &[
    "guichet._sqlx_migrations.checksum bytea",
    "guichet._sqlx_migrations.description text",
    "guichet._sqlx_migrations.execution_time bigint",
    "guichet._sqlx_migrations.installed_on timestamp with time zone",
    "guichet._sqlx_migrations.success boolean",
    "guichet._sqlx_migrations.version bigint",
    "guichet.account_badges.account_id bigint",
    "guichet.account_badges.badge text",
    "guichet.accounts.created_day integer",
    "guichet.accounts.id bigint",
    "guichet.accounts.last_login_week integer",
    "guichet.accounts.login_key bytea",
    "guichet.accounts.registration bytea",
    // Nonces of accepted admin requests until their expiry.
    "guichet.admin_nonces.expiry_ms bigint",
    "guichet.admin_nonces.request_nonce bytea",
    "guichet.auth_failures.failures integer",
    "guichet.auth_failures.hour bigint",
    "guichet.auth_failures.login_key bytea",
    // Badge issuer keys per (badge, month), written by Guichet maintenance;
    // no account column, so which account drew a proof is never stored.
    "guichet.badge_keys.badge text",
    "guichet.badge_keys.month integer",
    "guichet.badge_keys.published boolean",
    "guichet.badge_keys.secret_enc bytea",
    "guichet.badge_keys.spki bytea",
    "guichet.guichet_meta.name text",
    "guichet.guichet_meta.value bytea",
    "guichet.issuer_keys.context smallint",
    "guichet.issuer_keys.day integer",
    "guichet.issuer_keys.generation smallint",
    "guichet.issuer_keys.published boolean",
    "guichet.issuer_keys.secret_enc bytea",
    "guichet.issuer_keys.spki bytea",
    "guichet.opaque_records.account_id bigint",
    "guichet.opaque_records.created_day integer",
    "guichet.opaque_records.kind smallint",
    "guichet.opaque_records.registration bytea",
    // How many times the recovery words were set: a change names
    // the words it replaces. A counter, tied to nothing but the account.
    "guichet.opaque_records.version integer",
    "guichet.registrations.count integer",
    "guichet.registrations.hour bigint",
    "guichet.sessions.account_id bigint",
    "guichet.sessions.expires_hour bigint",
    "guichet.sessions.id bytea",
    // The last rotation of this session, so a lost reply can
    // be replayed. Nothing new about the account: the id and public key
    // the session had before that rotation, and the hour it happened.
    "guichet.sessions.previous_id bytea",
    "guichet.sessions.previous_public bytea",
    "guichet.sessions.public_key bytea",
    "guichet.sessions.rotated_hour bigint",
    "poste._sqlx_migrations.checksum bytea",
    "poste._sqlx_migrations.description text",
    "poste._sqlx_migrations.execution_time bigint",
    "poste._sqlx_migrations.installed_on timestamp with time zone",
    "poste._sqlx_migrations.success boolean",
    "poste._sqlx_migrations.version bigint",
    "poste.backup_parts.content bytea",
    "poste.backup_parts.id bytea",
    "poste.backup_parts.idx smallint",
    "poste.backup_parts.parts smallint",
    "poste.backup_parts.version bigint",
    "poste.backups.id bytea",
    "poste.backups.parts smallint",
    "poste.backups.updated_day integer",
    "poste.backups.version bigint",
    "poste.backups.write_cap_hash bytea",
    "poste.channel_cosignatures.cosignature bytea",
    "poste.channel_cosignatures.tree_size bigint",
    "poste.channel_cosignatures.witness bytea",
    "poste.channel_heads.checkpoint bytea",
    "poste.channel_heads.tree_size bigint",
    "poste.channel_leaves.idx bigint",
    "poste.channel_leaves.leaf bytea",
    "poste.checkpoints.body bytea",
    "poste.log_cosignatures.cosignature bytea",
    "poste.log_cosignatures.log bytea",
    "poste.log_cosignatures.tree_size bigint",
    "poste.log_cosignatures.witness bytea",
    "poste.log_heads.checkpoint bytea",
    "poste.log_heads.log bytea",
    "poste.log_heads.tree_size bigint",
    "poste.log_leaves.idx bigint",
    "poste.log_leaves.leaf bytea",
    "poste.log_leaves.log bytea",
    "poste.logs.id bytea",
    "poste.logs.last_proof bytea",
    "poste.logs.listed boolean",
    "poste.logs.root bytea",
    "poste.checkpoints.cosignatures bytea",
    "poste.checkpoints.day integer",
    "poste.checkpoints.epoch bigint",
    "poste.checkpoints.first_seq bigint",
    "poste.checkpoints.root bytea",
    "poste.checkpoints.tree_size bigint",
    "poste.deposits.created_hour bigint",
    "poste.deposits.digest bytea",
    "poste.deposits.id bytea",
    "poste.deposits.seq bigint",
    "poste.feed_epochs.epoch bigint",
    "poste.feed_epochs.first_seq bigint",
    // The latest anchor checkpoint, public and signed: one row, no link.
    "poste.feed_anchor.body bytea",
    "poste.feed_anchor.epoch bigint",
    "poste.feed_anchor.only_row boolean",
    "poste.feed_items.created_day integer",
    "poste.feed_items.envelope bytea",
    "poste.feed_items.epoch bigint",
    "poste.feed_items.label bytea",
    "poste.feed_items.seq bigint",
    "poste.generation_ids.created_hour bigint",
    "poste.generation_ids.id bytea",
    "poste.objects.class smallint",
    "poste.objects.content bytea",
    "poste.objects.delete_cap_hash bytea",
    "poste.objects.expires_hour bigint",
    "poste.objects.expires_minute bigint",
    "poste.objects.id bytea",
    "poste.objects.read_cap_hash bytea",
    "poste.objects.reads_left integer",
    "poste.spent_tokens.day integer",
    "poste.spent_tokens.nonce bytea",
    "vitrine._sqlx_migrations.checksum bytea",
    "vitrine._sqlx_migrations.description text",
    "vitrine._sqlx_migrations.execution_time bigint",
    "vitrine._sqlx_migrations.installed_on timestamp with time zone",
    "vitrine._sqlx_migrations.success boolean",
    "vitrine._sqlx_migrations.version bigint",
    "vitrine.cosignatures.signature bytea",
    "vitrine.cosignatures.time_ms bigint",
    "vitrine.cosignatures.tree_size bigint",
    "vitrine.cosignatures.witness_key bytea",
    "vitrine.feed_cosignatures.day integer",
    "vitrine.feed_cosignatures.epoch bigint",
    "vitrine.feed_cosignatures.feed_id integer",
    "vitrine.feed_cosignatures.signature bytea",
    "vitrine.feed_cosignatures.time_ms bigint",
    "vitrine.feed_cosignatures.tree_size bigint",
    "vitrine.feed_cosignatures.witness_key bytea",
    // Key-transparency map: a label only the two contacts can compute, an
    // opaque commitment and the map epoch, sent over an anonymous token.
    "vitrine.kt_entries.commitment bytea",
    "vitrine.kt_entries.epoch bigint",
    "vitrine.kt_entries.label bytea",
    // Copies of fields of the public backup-version entry (log id derived
    // from the recovery words, version) and its signature, appended over
    // an anonymous token: no account, slot or session.
    "vitrine.log_entries.backup_log_id bytea",
    "vitrine.log_entries.backup_signature bytea",
    "vitrine.log_entries.backup_version bigint",
    "vitrine.log_entries.entry bytea",
    "vitrine.log_entries.idx bigint",
    // Retired with the map; never written since (key_transparency.rs).
    "vitrine.log_entries.token_context smallint",
    "vitrine.log_entries.token_day integer",
    "vitrine.log_entries.token_generation smallint",
    "vitrine.log_heads.root bytea",
    "vitrine.log_heads.signature bytea",
    "vitrine.log_heads.time_ms bigint",
    "vitrine.log_heads.tree_size bigint",
    // Admin API settings, invite hashes, badge catalogue and the signed
    // audit log: operator key ids at the hour, never an account.
    "guichet.admin_audit.action text",
    "guichet.admin_audit.detail text",
    "guichet.admin_audit.hour bigint",
    "guichet.admin_audit.operator bytea",
    "guichet.admin_audit.prev bytea",
    "guichet.admin_audit.position bigint",
    "guichet.admin_audit.signature bytea",
    "guichet.badge_catalog.badge text",
    "guichet.badge_catalog.kind smallint",
    "guichet.badge_catalog.paid boolean",
    "guichet.invites.expires_day integer",
    "guichet.invites.hash bytea",
    "guichet.settings.id boolean",
    "guichet.settings.registration smallint",
    // Anonymous reports: no reporter column, hour only, the assignee is an
    // operator key id.
    // Sealed reports to the admins: a digest of the whole request, whose
    // blindly signed token names nobody; the readers are admin devices.
    "poste.report_parts.admin bytea",
    "poste.report_parts.done boolean",
    "poste.report_parts.part bytea",
    "poste.report_parts.report bigint",
    "poste.report_readers.admin bytea",
    "poste.report_readers.key bytea",
    "poste.report_readers.place bigint",
    "poste.sealed_reports.day integer",
    "poste.sealed_reports.digest bytea",
    "poste.sealed_reports.id bigint",
    "poste.sealed_reports.list bytea",
    // The clear reports of older servers: nothing writes them any more.
    "poste.reports.assignee bytea",
    "poste.reports.category smallint",
    "poste.reports.content bytea",
    "poste.reports.hour bigint",
    "poste.reports.id bigint",
    "poste.reports.state smallint",
];

const KEY_PACKAGE_TTL_HOURS: u16 = 168;

/// The patterns of `needles` (raw bytes and every printed form), indexed
/// by their first 8 bytes.
struct Matcher<'a> {
    patterns: Vec<(&'a str, Vec<u8>)>,
    by_prefix: HashMap<[u8; 8], Vec<usize>>,
}

impl<'a> Matcher<'a> {
    fn new(needles: &'a [(String, Vec<u8>)]) -> Self {
        let mut patterns = Vec::new();
        for (what, bytes) in needles {
            patterns.push((what.as_str(), bytes.clone()));
            patterns.extend(renderings(bytes).into_iter().map(|r| (what.as_str(), r.into_bytes())));
        }
        let mut by_prefix: HashMap<[u8; 8], Vec<usize>> = HashMap::new();
        for (i, (what, p)) in patterns.iter().enumerate() {
            assert!(p.len() >= 16, "{what}: pattern too short to search");
            by_prefix.entry(p[..8].try_into().unwrap()).or_default().push(i);
        }
        Self { patterns, by_prefix }
    }

    /// What `hay` holds, one entry per needle.
    fn find(&self, hay: &[u8]) -> Vec<&'a str> {
        let mut hits: Vec<&str> = Vec::new();
        for (at, window) in hay.windows(8).enumerate() {
            let Some(candidates) = self.by_prefix.get(<&[u8; 8]>::try_from(window).unwrap()) else { continue };
            for &i in candidates {
                let (what, p) = &self.patterns[i];
                if hay[at..].starts_with(p) && !hits.contains(what) {
                    hits.push(what);
                }
            }
        }
        hits
    }
}

/// The fields of a `COPY … TO STDOUT (FORMAT binary)` stream, row by row
/// (`None` for NULL).
fn copy_rows(dump: &[u8]) -> Vec<Vec<Option<&[u8]>>> {
    const SIGNATURE: &[u8] = b"PGCOPY\n\xff\r\n\0";
    let be32 = |b: &[u8]| i32::from_be_bytes(b[..4].try_into().unwrap());
    assert!(dump.starts_with(SIGNATURE), "not a binary COPY stream");
    let mut at = SIGNATURE.len() + 4;
    at += 4 + usize::try_from(be32(&dump[at..])).unwrap();
    let mut rows = Vec::new();
    loop {
        let fields = i16::from_be_bytes([dump[at], dump[at + 1]]);
        at += 2;
        if fields == -1 {
            break;
        }
        let mut row = Vec::new();
        for _ in 0..fields {
            let len = be32(&dump[at..]);
            at += 4;
            if len < 0 {
                row.push(None);
            } else {
                let len = usize::try_from(len).unwrap();
                row.push(Some(&dump[at..at + len]));
                at += len;
            }
        }
        rows.push(row);
    }
    assert_eq!(at, dump.len(), "trailing bytes after the COPY trailer");
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_group_id_on_the_server() {
    let logs = common::logs::capture();
    let server = ServerProcess::start(options()).await;
    let planes = server.planes();
    let mut net = Net::start(planes).await;
    let today = qxp_planes::today();
    let group_id: [u8; 32] = kdf::random().unwrap();
    // Members 0-3 have 2, 2, 1 and 1 devices; member 4 (2 devices) joins
    // later, one device by the invite link, the other added by the first.
    let mut devs = devices(group_id, &[2, 2, 1, 1, 2]);
    let late: Vec<Dev> = devs.drain(6..).collect();
    build(&mut net, &mut devs, group_id).await;
    let mut policies = vec![devs[0].g().policy().unwrap().encode()];
    broadcast(&mut net, &mut devs, 1, &text("hello")).await;

    // The owner makes member 1 an admin: the policy extension changes.
    let admin = devs[2].member;
    let d = &mut devs[0];
    let out = d.group.as_mut().unwrap().set_role(&d.provider, admin, Some(GroupRole::Admin)).unwrap();
    send_out(&mut net, &mut devs, 0, &[], out).await;
    policies.push(devs[0].g().policy().unwrap().encode());
    assert_ne!(policies[0], policies[1]);
    assert_eq!(devs[5].g().policy().unwrap().encode(), policies[1]);
    let mention = AppContent::Text(Text {
        body: "you are admin".into(),
        format: TextFormat::Plain,
        reply_to: None,
        thread_root: None,
        mentions: vec![admin],
        everyone: false,
        flags: Default::default(),
    });
    broadcast(&mut net, &mut devs, 0, &mention).await;

    // An invite link: the card on the Poste, the secret sent to the group.
    let invite = devs[0].g().create_invite("Climbing", 5, true, 2, today).unwrap();
    ensure(&mut net.writer, Context::ObjectPut, 1).await;
    Poste::object_put(&mut net.writer, &invite.card, CARD_TTL_HOURS, CARD_MAX_READS).await.unwrap();
    let event = GroupEvent::InviteCreated { invite_id: invite.id, secret: invite.secret, uses: 5, approval: true, expires_day: Day(today + 1) };
    broadcast(&mut net, &mut devs, 0, &AppContent::GroupEvent(event)).await;

    // Device 6 opens the link and asks to join; the owner accepts.
    let link: [u8; 32] = *invite.link;
    let keys = LinkKeys::derive(&link).unwrap();
    ensure(&mut net.reader, Context::ObjectGet, 2).await;
    let (class, content) = Poste::object_get(&mut net.reader, ObjectId::from_bytes(keys.object.id), ReadCap::from_bytes(keys.object.read_cap)).await.unwrap();
    let card = InviteCard::open(&link, class, &content, today).unwrap();
    devs.extend(late);
    let kp = seal_object(&devs[6].key_package()).unwrap();
    ensure(&mut net.writer, Context::ObjectPut, 1).await;
    Poste::object_put(&mut net.writer, &kp, KEY_PACKAGE_TTL_HOURS, card.approvers).await.unwrap();
    let request = JoinRequest { nonce: kdf::random().unwrap(), key_package: kp.reference.clone(), display_name: "Eve".into() };
    let deposit = request.seal(&link, &card, at()).unwrap();
    let request_keys = devs[0].g().request_keys(today);
    assert!(request_keys.iter().any(|k| k.matches(deposit.label.as_bytes())));
    net.deposit(&deposit).await;
    let item = net.items(&[deposit.label], &request_keys).await.remove(0);
    let opened = devs[0].g().open_request(&deposit.label, &item.envelope[..], today).unwrap();
    let r = &opened.request.key_package;
    let (class, content) = Poste::object_get(&mut net.reader, ObjectId::from_bytes(r.id), ReadCap::from_bytes(r.read_cap)).await.unwrap();
    let kp_bytes = open_object(r, class, &content).unwrap();
    let d = &mut devs[0];
    let out = d.group.as_mut().unwrap().approve(&d.provider, &[(opened.invite, kp_bytes)], today).unwrap();
    send_out(&mut net, &mut devs, 0, &[6], out).await;
    broadcast(&mut net, &mut devs, 6, &text("thanks for the link")).await;

    // The admin removes member 3; member 4 adds its second device (only a
    // member brings in its own further devices).
    let removed = devs[5].member;
    commit(&mut net, &mut devs, 2, &[], &[removed]).await;
    assert!(devs[5].g().is_removed());
    commit(&mut net, &mut devs, 6, &[7], &[]).await;
    assert_eq!(devs[0].g().devices(), 7);
    policies.push(devs[0].g().policy().unwrap().encode());
    broadcast(&mut net, &mut devs, 7, &text("both devices in")).await;
    broadcast(&mut net, &mut devs, 3, &text("bye member 3")).await;

    // The members read each other's names from the tree.
    let creator = (devs[0].member, devs[0].name().into_bytes());
    assert_eq!(devs[1].g().member_names().get(&creator.0), Some(&creator.1));

    let mut needles: Vec<(String, Vec<u8>)> = vec![("group id".into(), group_id.to_vec())];
    for (i, dev) in devs.iter().enumerate() {
        needles.push((format!("MemberRef of device {i}"), dev.member.0.as_bytes().to_vec()));
        needles.push((format!("MLS signature key of device {i}"), dev.signature_public.clone()));
        needles.push((format!("contact key of device {i}"), dev.identity[..32].to_vec()));
        needles.push((format!("credential of device {i}"), dev.identity.clone()));
        needles.push((format!("group name of device {i}"), dev.name().into_bytes()));
    }
    for (i, p) in policies.iter().enumerate() {
        needles.push((format!("policy extension {i}"), p.clone()));
    }
    needles.extend([
        ("invite secret".into(), invite.secret.as_bytes().to_vec()),
        ("invite id".into(), invite.id.as_bytes().to_vec()),
        ("invite link".into(), link.to_vec()),
        ("card read capability".into(), keys.object.read_cap.to_vec()),
        ("card delete capability".into(), keys.object.delete_cap.to_vec()),
        ("card key".into(), keys.object.key.to_vec()),
        ("invite request key".into(), card.request_public.to_vec()),
        ("join request nonce".into(), request.nonce.to_vec()),
        ("key package read capability".into(), kp.reference.read_cap.to_vec()),
        ("key package key".into(), kp.reference.key.to_vec()),
    ]);
    needles.sort();
    needles.dedup_by(|a, b| a.1 == b.1);
    let matcher = Matcher::new(&needles);
    // What the Poste must keep, to prove the search finds what is there.
    let controls = [
        ("card object id".to_owned(), keys.object.id.to_vec()),
        ("card read capability hash".to_owned(), cap_hash(&keys.object.read_cap).to_vec()),
    ];
    let control_matcher = Matcher::new(&controls);

    let mut db = planes.database.admin().await;
    let columns: Vec<(String, String, String, String)> = sqlx::query(
        "SELECT table_schema::text AS s, table_name::text AS t, column_name::text AS c, data_type::text AS d \
         FROM information_schema.columns WHERE table_schema IN ('guichet', 'poste', 'vitrine') \
         ORDER BY table_schema, table_name, ordinal_position",
    )
    .fetch_all(&mut db)
    .await
    .unwrap()
    .iter()
    .map(|r| (r.get("s"), r.get("t"), r.get("c"), r.get("d")))
    .collect();
    let mut listed: Vec<String> = columns.iter().map(|(s, t, c, d)| format!("{s}.{t}.{c} {d}")).collect();
    listed.sort();
    let mut allowed: Vec<String> = ALLOWED_COLUMNS.iter().map(|c| (*c).to_owned()).collect();
    allowed.sort();
    assert!(
        listed == allowed,
        "the plane columns changed; review each for owner law 3, then update ALLOWED_COLUMNS:\n{}",
        listed.iter().map(|c| format!("    \"{c}\",")).collect::<Vec<_>>().join("\n")
    );

    // A name/value table: the columns do not tell what it holds.
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM guichet.guichet_meta ORDER BY name").fetch_all(&mut db).await.unwrap();
    assert_eq!(names, ["pepper-check", "purge-clock"], "review each new name for owner law 3: today a check of the pepper file and five day numbers of the server");

    let mut tables: Vec<(String, String)> = columns.iter().map(|(s, t, _, _)| (s.clone(), t.clone())).collect();
    tables.dedup();
    let base_tables: Vec<String> = sqlx::query(
        "SELECT table_schema || '.' || table_name AS t FROM information_schema.tables \
         WHERE table_schema IN ('guichet', 'poste', 'vitrine') AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&mut db)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("t"))
    .collect();
    tables.retain(|(s, t)| base_tables.contains(&format!("{s}.{t}")));
    assert_eq!(tables.len(), base_tables.len());
    let (mut rows, mut bytes) = (0usize, 0usize);
    let mut hits: Vec<String> = Vec::new();
    let mut control_hits: Vec<String> = Vec::new();
    for (schema, table) in &tables {
        let names: Vec<&str> = columns.iter().filter(|(s, t, _, _)| s == schema && t == table).map(|(_, _, c, _)| c.as_str()).collect();
        // Names from the catalogue, quoted.
        let copy = format!("COPY \"{schema}\".\"{table}\" TO STDOUT (FORMAT binary)");
        let chunks: Vec<_> = db.copy_out_raw(&copy).await.unwrap().try_collect().await.unwrap();
        let dump: Vec<u8> = chunks.concat();
        bytes += dump.len();
        for row in copy_rows(&dump) {
            rows += 1;
            assert_eq!(row.len(), names.len(), "{schema}.{table}");
            for (field, column) in row.iter().zip(&names) {
                let Some(field) = field else { continue };
                for what in matcher.find(field) {
                    let at = format!("{schema}.{table}.{column}");
                    hits.push(format!("{what} in {at}: {}", hex::encode(&field[..field.len().min(96)])));
                }
                for what in control_matcher.find(field) {
                    control_hits.push(format!("{what} in {schema}.{table}.{column}"));
                }
            }
        }
    }
    eprintln!("no group on the server: {} tables, {rows} rows, {bytes} bytes, {} needles", tables.len(), needles.len());
    assert!(hits.is_empty(), "group data in the database:\n{}", hits.join("\n"));
    control_hits.sort();
    assert_eq!(
        control_hits,
        ["card object id in poste.objects.id", "card read capability hash in poste.objects.read_cap_hash"],
        "positive control"
    );

    // Labels never repeat (one label per message).
    let repeated: i64 = sqlx::query("SELECT count(*) AS n FROM (SELECT label FROM poste.feed_items GROUP BY label HAVING count(*) > 1) r")
        .fetch_one(&mut db)
        .await
        .unwrap()
        .get("n");
    let items: i64 = sqlx::query("SELECT count(*) AS n FROM poste.feed_items").fetch_one(&mut db).await.unwrap().get("n");
    assert!(items >= 12, "only {items} feed items");
    assert_eq!(repeated, 0, "repeated labels among {items} feed items");
    drop(db);

    server.cleanup().await;
    let server_log = logs.server.lock().unwrap().clone();
    assert!(!server_log.is_empty(), "nothing captured from the server threads");
    let leaked = matcher.find(&server_log);
    eprintln!("server log: {} bytes, {} hits", server_log.len(), leaked.len());
    assert!(leaked.is_empty(), "group data in the server log: {leaked:?}");
}
