//! The operator's channel tools as the `qxp` binary runs them: an offline
//! root and a moderator key sealed to passphrases, entry files signed from
//! them, the genesis and first certificate appended at the first start,
//! later entries appended through the running Poste (PostgreSQL required,
//! see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{Options, Planes};
use qxp_core::channel::{ChannelId, EntryBody, KeyFile, SignedEntry};
use qxp_wire::body::ErrorCode;

const BIN: &str = env!("CARGO_BIN_EXE_qxp");
const PG: &str = "QXP_TEST_POSTGRES_URL";

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn qxp(args: Vec<String>) -> Run {
    let out = tokio::task::spawn_blocking(move || Command::new(BIN).args(&args).output().unwrap()).await.unwrap();
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn p(path: &Path) -> &str {
    path.to_str().unwrap()
}

async fn ok(list: &[&str]) -> String {
    let run = qxp(args(list)).await;
    assert!(run.ok, "qxp {list:?} failed: {}", run.stderr);
    run.stdout
}

fn read_entry(path: &Path) -> SignedEntry {
    SignedEntry::decode(&std::fs::read(path).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_root_starts_and_runs_the_channel() {
    assert!(std::env::var(PG).is_ok(), "{PG} must be set");
    let dir = std::env::temp_dir().join(format!("qxp-channel-cli-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    let f = |name: &str| -> PathBuf { dir.join(name) };
    std::fs::write(f("root.pass"), "an offline root passphrase\n").unwrap();
    std::fs::write(f("alice.pass"), "alice moderator passphrase").unwrap();
    std::fs::write(f("wrong.pass"), "not the root passphrase").unwrap();
    std::fs::write(f("short.pass"), "too short").unwrap();

    // Offline machine: root and moderator keys, sealed, owner-only.
    let out = ok(&["channel", "root-keygen", "--out", p(&f("root.key")), "--passphrase-file", p(&f("root.pass"))]).await;
    let root_b64 = out.lines().next().unwrap().strip_prefix("channel_root = \"").unwrap().strip_suffix('"').unwrap().to_owned();
    let root: [u8; 32] = B64.decode(&root_b64).unwrap().try_into().unwrap();
    let channel = ChannelId::of_root(&root);
    assert!(out.contains(&hex::encode(channel.0)), "{out}");
    assert_eq!(KeyFile::decode(&std::fs::read(f("root.key")).unwrap()).unwrap().public, &root[..]);
    ok(&["channel", "moderator-keygen", "--out", p(&f("alice.key")), "--passphrase-file", p(&f("alice.pass"))]).await;
    for key in ["root.key", "alice.key"] {
        assert_eq!(std::fs::metadata(f(key)).unwrap().permissions().mode() & 0o777, 0o600, "{key}");
    }
    let refused = qxp(args(&["channel", "root-keygen", "--out", p(&f("root.key")), "--passphrase-file", p(&f("root.pass"))])).await;
    assert!(!refused.ok, "an existing key file is never overwritten");
    let short = qxp(args(&["channel", "root-keygen", "--out", p(&f("weak.key")), "--passphrase-file", p(&f("short.pass"))])).await;
    assert!(!short.ok && !f("weak.key").exists(), "a short passphrase is refused");

    let root_args = |pass: &str| vec!["--root".to_owned(), p(&f("root.key")).to_owned(), "--passphrase-file".to_owned(), p(&f(pass)).to_owned()];
    let sign = |command: &str, pass: &str, rest: &[&str]| {
        let mut list = vec!["channel".to_owned(), command.to_owned()];
        list.extend(root_args(pass));
        list.extend(args(rest));
        qxp(list)
    };
    let genesis = sign("sign-genesis", "root.pass", &["--name", "QxChat announcements", "--description", "News from the QxChat team.", "--out", p(&f("genesis.entry"))]).await;
    assert!(genesis.ok, "{}", genesis.stderr);
    let today = qxp_planes::today();
    let (from, to) = (qxp_planes::channel_admin::date_of_day(today - 1), qxp_planes::channel_admin::date_of_day(today + 30));
    let (alice_pub, cert_file) = (f("alice.key.pub"), f("cert.entry"));
    let cert_args = ["--mod-pk", p(&alice_pub), "--name", "Alice", "--not-before", &from, "--not-after", &to, "--out", p(&cert_file)];
    let wrong = sign("sign-cert", "wrong.pass", &cert_args).await;
    assert!(!wrong.ok && !f("cert.entry").exists(), "a wrong passphrase signs nothing");
    let cert = sign("sign-cert", "root.pass", &cert_args).await;
    assert!(cert.ok, "{}", cert.stderr);
    assert!(cert.stdout.contains("\"Alice\"") && cert.stdout.contains(&to), "{}", cert.stdout);
    read_entry(&f("genesis.entry")).verify_root(&root).unwrap();
    let EntryBody::ModeratorCert(c) = read_entry(&f("cert.entry")).body else { panic!("not a certificate") };
    assert_eq!((c.not_before_day, c.not_after_day), (today - 1, today + 30));
    let shown = ok(&["channel", "show", p(&f("cert.entry"))]).await;
    assert_eq!(shown, cert.stdout);

    // First start: the genesis and the certificate are appended.
    let planes = Planes::start(Options {
        channel_root: Some(root),
        channel_initial_entries: vec![f("genesis.entry"), f("cert.entry")],
        ..Options::default()
    })
    .await;
    let hub = planes.poste.channel.as_ref().unwrap();
    let initial = hub.size().await;
    assert!(initial >= 2, "{initial} leaves");
    std::fs::write(f("planes.toml"), toml::to_string(&planes.config).unwrap()).unwrap();
    let append = |files: &[&Path]| {
        let mut list = args(&["channel", "append", "--config", p(&f("planes.toml")), "--url", &planes.ws_base]);
        list.extend(files.iter().map(|path| p(path).to_owned()));
        qxp(list)
    };

    // The moderator posts; the operator appends the signed file.
    let post = |seq: &str, name: &str| {
        qxp(args(&[
            "channel", "sign-post", "--key", p(&f("alice.key")), "--passphrase-file", p(&f("alice.pass")),
            "--root-public", &root_b64, "--seq", seq, "--text", "Hello from Alice", "--out", p(&f(name)),
        ]))
    };
    assert!(post("1", "post1.entry").await.ok);
    let run = append(&[&f("post1.entry")]).await;
    assert!(run.ok, "{}", run.stderr);
    assert_eq!(run.stdout.trim(), format!("{}: appended at leaf {initial} (1 leaves)", p(&f("post1.entry"))));

    // Appended again: refused by the same checks as any CHANNEL_APPEND.
    let replay = append(&[&f("post1.entry")]).await;
    assert!(!replay.ok && replay.stderr.contains(&format!("refused: {:?}", ErrorCode::Conflict)), "{}", replay.stderr);
    assert_eq!(hub.size().await, initial + 1);

    // Revoked after post 1: post 2 is refused.
    let revoke = sign("sign-revoke", "root.pass", &["--mod-pk", p(&f("alice.key.pub")), "--last-valid-seq", "1", "--reason", "retired", "--out", p(&f("revoke.entry"))]).await;
    assert!(revoke.ok, "{}", revoke.stderr);
    assert!(post("2", "post2.entry").await.ok);
    let run = append(&[&f("revoke.entry"), &f("post2.entry")]).await;
    assert!(!run.ok, "post after the revocation appended");
    assert!(run.stdout.contains("revoke.entry: appended"), "{}", run.stdout);
    assert!(run.stderr.contains("post2.entry: refused"), "{}", run.stderr);
    let after_revoke = hub.size().await;

    // The root removes post 1.
    let retract = sign("sign-retract", "root.pass", &["--target", &initial.to_string(), "--out", p(&f("retract.entry"))]).await;
    assert!(retract.ok, "{}", retract.stderr);
    assert!(append(&[&f("retract.entry")]).await.ok);
    assert!(hub.size().await > after_revoke);
    planes.cleanup().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
