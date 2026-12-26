//! The `qxp-witness` program itself: `keygen`, then `run` on an ephemeral
//! loopback port, cosigns a feed checkpoint pushed to it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::checkpoint::CheckpointSigner;
use qxp_core::sig::MlDsa65Key;
use qxp_core::translog::WitnessPolicy;
use qxp_witness::FeedPusher;

const BIN: &str = env!("CARGO_BIN_EXE_qxp-witness");

/// Kills the witness when the test ends, even on a failed assertion.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn the_binary_cosigns_a_pushed_feed_checkpoint() {
    let dir = std::env::temp_dir().join(format!("qxp-witness-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("w.key");
    let keygen = Command::new(BIN).arg("keygen").arg("--key-file").arg(&key_file).output().unwrap();
    assert!(keygen.status.success());
    let public = String::from_utf8(keygen.stdout).unwrap().trim().to_owned();

    let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
    let child = Command::new(BIN)
        .args(["run", "--listen", "127.0.0.1:0", "--feed-key", &B64.encode(signer.public())])
        .arg("--key-file")
        .arg(&key_file)
        .arg("--state-dir")
        .arg(dir.join("state"))
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut witness = Running(child);
    // The port comes from the "witness listening" line.
    let mut lines = BufReader::new(witness.0.stdout.take().unwrap()).lines();
    let addr = loop {
        let line = lines.next().expect("the witness exited before listening").unwrap();
        if let Some(at) = line.find("listen=") {
            break line[at + 7..].split_whitespace().next().unwrap().to_owned();
        }
    };
    assert!(addr.starts_with("127.0.0.1:") && !addr.ends_with(":0"), "{addr}");

    let mut tree = qxp_core::merkle::ProofTree::new();
    for i in 0..4 {
        tree.push(qxp_core::merkle::leaf_data_from_digest(i, &[1; 32], &[2; 32])).unwrap();
    }
    let cp = signer.sign(1, 0, 0, 4, tree.root(), 10).unwrap();
    let cosignature = FeedPusher::new(&format!("http://{addr}")).unwrap().push(&cp, 0, &[]).await.unwrap();
    assert_eq!(cosignature.witness, public);
    WitnessPolicy::new(&[public], 1).unwrap().check_checkpoint(&cp, &[cosignature]).unwrap();
    drop(witness);
    std::fs::remove_dir_all(&dir).unwrap();
}
