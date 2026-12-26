//! What `deploy/` tells a web front to accept: every listener
//! offers post-quantum hybrid groups only, except port 5349 (calls of
//! browsers, whose WebRTC stacks offer no ML-KEM there yet), and none
//! speaks HTTP/2, on which nginx has no WebSocket: Firefox 150 and older
//! then retries without ML-KEM. The installation refuses another list
//! before anything runs. No database needed.
//! The same with real browsers: `deploy/production/nginx/test/run.sh`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEPLOY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy");
const HYBRID: [&str; 3] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

fn hybrids_only(groups: &str) -> bool {
    groups.split(':').all(|group| HYBRID.contains(&group))
}

/// What is wrong in one file of `deploy/`, comments included: advice to
/// accept a classical group is refused like the setting itself.
fn faults(text: &str) -> Vec<String> {
    let mut faults = Vec::new();
    let mut listen = "";
    for (at, line) in text.lines().enumerate() {
        let mut fault = |what: &str| faults.push(format!("line {}: {what}: {}", at + 1, line.trim()));
        let setting = line.trim().trim_end_matches(';');
        if let Some(address) = setting.strip_prefix("listen ") {
            listen = address;
            if address.split_whitespace().any(|word| word == "http2") {
                fault("HTTP/2");
            }
        }
        if setting.split_whitespace().take(2).eq(["http2", "on"]) {
            fault("HTTP/2");
        }
        if let Some(groups) = setting.strip_prefix("ssl_ecdh_curve ") {
            let calls_of_browsers = listen.split_whitespace().next() == Some("5349");
            if groups.trim() != "${QXP_TLS_GROUPS}" && !calls_of_browsers && !hybrids_only(groups.trim()) {
                fault("a group without ML-KEM");
            }
        }
        for (before, end) in [("QXP_TLS_GROUPS=", ' '), ("${QXP_TLS_GROUPS:-", '}')] {
            for (found, _) in line.match_indices(before) {
                let groups = line[found + before.len()..].split([end, '"', '\'', '`']).next().unwrap();
                if !groups.starts_with('$') && !hybrids_only(groups) {
                    fault("a group without ML-KEM");
                }
            }
        }
    }
    faults
}

fn files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn every_web_front_keeps_to_hybrid_groups_and_http_1() {
    let mut found = Vec::new();
    files(Path::new(DEPLOY), &mut found);
    let (mut fronts, mut wrong) = (0, Vec::new());
    for path in found {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        fronts += text.matches("ssl_ecdh_curve ${QXP_TLS_GROUPS};").count();
        wrong.extend(faults(&text).into_iter().map(|fault| format!("{}: {fault}", path.display())));
    }
    assert!(fronts >= 2, "the web front and the media front were not found");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_template_with_a_classical_group_or_http2_is_refused() {
    for bad in [
        "listen 443 ssl;\nssl_ecdh_curve X25519MLKEM768:X25519;",
        "listen 443 ssl;\nssl_ecdh_curve X25519;",
        "listen 443 ssl;\nssl_ecdh_curve auto;",
        "listen 15349 ssl;\nssl_ecdh_curve X25519;",
        // The exception ends with its own server.
        "listen 5349 ssl;\nssl_ecdh_curve X25519;\nlisten 443 ssl;\nssl_ecdh_curve X25519;",
        "# set QXP_TLS_GROUPS=X25519MLKEM768:X25519 in .env",
        "QXP_TLS_GROUPS: ${QXP_TLS_GROUPS:-X25519MLKEM768:X25519}",
        "http2 on;",
        "listen 443 ssl http2;",
    ] {
        assert_eq!(faults(bad).len(), 1, "{bad}");
    }
    for good in [
        "listen 443 ssl;\nhttp2 off;\nssl_ecdh_curve ${QXP_TLS_GROUPS};",
        "listen 443 ssl;\nssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;",
        "listen 5349 ssl;\nssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;",
    ] {
        assert!(faults(good).is_empty(), "{good}");
    }
}

/// `bootstrap.sh` in a folder of its own, with a container engine that only
/// notes that it was called.
fn bootstrap(name: &str, groups: &str) -> (bool, String, PathBuf) {
    let dir = std::env::temp_dir().join(format!("qxp-deploy-tls-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("nginx")).unwrap();
    for file in ["bootstrap.sh", "nginx/05-tls-groups.sh"] {
        // Not there is a refusal that never comes: let the test say so.
        let _ = fs::copy(Path::new(DEPLOY).join("production").join(file), dir.join(file));
    }
    let engine = dir.join("engine");
    fs::write(&engine, "#!/bin/sh\ntouch \"$(dirname \"$0\")/called\"\nexit 1\n").unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o755)).unwrap();
    let env = format!("QXP_DOMAIN=chat.example.org\nQXP_IMAGE=qxp:test\nCONTAINER_ENGINE={}\n{groups}\n", engine.display());
    fs::write(dir.join(".env"), env).unwrap();
    let out = Command::new("sh").arg(dir.join("bootstrap.sh")).env_remove("QXP_TLS_GROUPS").output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned(), dir)
}

#[test]
fn the_installation_refuses_a_classical_group_before_anything_runs() {
    for (i, groups) in ["X25519MLKEM768:X25519", "X25519", "X25519MLKEM768:?X25519", "secp384r1", "\"X25519MLKEM768 X25519\""].iter().enumerate() {
        let (done, said, dir) = bootstrap(&format!("bad{i}"), &format!("QXP_TLS_GROUPS={groups}"));
        assert!(!done && said.contains("QXP_TLS_GROUPS"), "{groups}: {said}");
        assert!(!dir.join("called").exists(), "{groups}: a container was started");
        assert!(!dir.join("data").exists(), "{groups}: something was written");
        fs::remove_dir_all(dir).unwrap();
    }
    // The default and a hybrid list go on.
    for (i, line) in ["", "QXP_TLS_GROUPS=", "QXP_TLS_GROUPS=SecP384r1MLKEM1024:X25519MLKEM768"].iter().enumerate() {
        let (_, said, dir) = bootstrap(&format!("good{i}"), line);
        assert!(dir.join("data/secrets/pg_admin").exists() && !said.contains("refused"), "{line}: {said}");
        fs::remove_dir_all(dir).unwrap();
    }
}

/// Started by hand, without `bootstrap.sh`: the nginx image runs the same
/// check, if it is mounted and executable (otherwise it goes on without).
#[test]
fn the_web_front_runs_the_same_check_itself() {
    let production = Path::new(DEPLOY).join("production");
    let compose = fs::read_to_string(production.join("compose.yml")).unwrap();
    assert!(compose.contains("- ./nginx/05-tls-groups.sh:/docker-entrypoint.d/05-tls-groups.sh:ro,z"), "not mounted");
    let mode = fs::metadata(production.join("nginx/05-tls-groups.sh")).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0o111, "not executable");
}
