//! App updater against the real Vitrine: release keys, signed
//! index, logged artifacts and chunked downloads over HTTP, then a hostile
//! server (PostgreSQL required, see `common`). The files of the release
//! directory are what the server hands out, so a hostile server is played
//! by writing them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{KtWriter, NativePlatform, Options, Planes};
use qxp_core::release::{AppPlatform, Artifact, ArtifactDigest, Delegation, IndexBody, IndexFault, SignedIndex, INDEX_CONTEXT, INDEX_SIG_CONTEXT};
use qxp_core::sig::{IdentityKey, SLHDSA_SIG_LEN};
use qxp_core::translog::{
    release_delegation_entry, release_delegation_id, release_delegation_label, release_revocation_message, release_revoked_label, LogEntry, WitnessPolicy, CONTACT_KEY_REVOCATION_SIG_CONTEXT,
};
use qxp_core::update::{Installer, UpdateError, UpdateFault, UpdateState, Updater, UpdaterConfig, VerifiedArtifact, CHUNK};
use qxp_planes::releases::{self, artifact_file, ArtifactFile, INDEX_FILE};

const PLATFORM: AppPlatform = AppPlatform::LinuxX86_64;
const DAY_MS: u64 = 86_400_000;

/// Release keys as the owner makes them with `qxp release`.
struct Keys {
    dir: PathBuf,
    /// The offline root the server is configured with (`app_release_root`).
    root_file: PathBuf,
    root: [u8; 32],
    online_file: PathBuf,
    online: IdentityKey,
    delegation: Vec<u8>,
}

impl Keys {
    fn new(planes: &Planes) -> Self {
        let dir = planes.key_dir.join("release-keys");
        std::fs::create_dir_all(&dir).unwrap();
        let root_file = planes.key_dir.join("release-root.key");
        let online_file = dir.join("online.key");
        let root = qxp_planes::keys::release_key(&root_file, false).unwrap().public();
        let online_public = releases::keygen(&online_file).unwrap();
        assert!(releases::keygen(&online_file).is_err(), "a key file is never overwritten");
        let delegation = releases::delegate(&root_file, online_public, 30).unwrap();
        let online = qxp_planes::keys::release_key(&online_file, false).unwrap();
        Self {
            dir,
            root_file,
            root,
            online_file,
            online,
            delegation,
        }
    }

    /// An artifact file of `size` pseudo-random bytes.
    fn artifact(&self, version: &str, size: usize, fill: u8) -> PathBuf {
        let path = self.dir.join(format!("build-{version}-{fill}.bin"));
        let bytes: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(31) ^ fill ^ (i >> 13) as u8).collect();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn sign(&self, seq: u64, min_version: &str, version: &str, file: &Path) -> Vec<u8> {
        let files = [ArtifactFile {
            platform: PLATFORM,
            version: version.into(),
            path: file.to_path_buf(),
        }];
        releases::sign_index(&self.online_file, &self.delegation, seq, 14, min_version, &files).unwrap()
    }

    /// An index signed outside the command's checks (hostile cases).
    fn sign_raw(&self, online: &IdentityKey, delegation: Delegation, body: IndexBody) -> Vec<u8> {
        SignedIndex::sign(online, delegation, body).unwrap()
    }
}

fn body(seq: u64, expires_ms: u64, min_version: &str, version: &str, file: &Path) -> IndexBody {
    let bytes = std::fs::read(file).unwrap();
    IndexBody {
        seq,
        expires_ms,
        min_version: min_version.into(),
        artifacts: vec![Artifact {
            platform: PLATFORM,
            version: version.into(),
            size: bytes.len() as u64,
            sha512: ArtifactDigest::of(&bytes),
        }],
    }
}

#[derive(Default)]
struct RecordingInstaller {
    installed: Vec<(String, Vec<u8>)>,
}

impl Installer for RecordingInstaller {
    fn install(&mut self, artifact: VerifiedArtifact) -> qxp_core::Result<()> {
        let bytes = std::fs::read(artifact.path()).map_err(|_| qxp_core::CoreError::State("read"))?;
        self.installed.push((artifact.artifact().version.clone(), bytes));
        Ok(())
    }
}

fn updater_config(planes: &Planes, root: [u8; 32], installed: &str) -> UpdaterConfig {
    let witness = qxp_planes::witness::local_key(&planes.key_dir).unwrap();
    UpdaterConfig {
        vitrine_url: format!("{}/v2/vitrine", planes.vitrine_base),
        root_key: root,
        log_key: planes.vitrine.log_key().to_vec(),
        witnesses: WitnessPolicy::new(&[B64.encode(witness.public())], 1).unwrap(),
        platform: PLATFORM,
        installed_version: installed.into(),
    }
}

fn release_dir(planes: &Planes) -> PathBuf {
    common::release_dir(&planes.key_dir)
}

fn serve_index(planes: &Planes, bytes: &[u8]) {
    std::fs::write(release_dir(planes).join(INDEX_FILE), bytes).unwrap();
}

fn refused<T: std::fmt::Debug>(outcome: Result<T, UpdateError>) -> UpdateFault {
    match outcome {
        Err(UpdateError::Refused(fault)) => fault,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updater_installs_a_logged_signed_release_and_resumes() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    // Three chunks and a bit: the resume point falls inside the second.
    let size = (3 * CHUNK + 12_345) as usize;
    let file = keys.artifact("1.1.0", size, 7);
    let index = keys.sign(1, "1.0.0", "1.1.0", &file);
    let indices = releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    assert_eq!(indices.len(), 1);
    // A second publication of an index that is not newer is refused.
    assert!(releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.is_err());

    let net = NativePlatform::boxed();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    let offer = updater.check(net.as_ref()).await.unwrap().expect("an offer");
    assert_eq!((offer.artifact().version.as_str(), offer.artifact().size, offer.required()), ("1.1.0", size as u64, false));
    assert_eq!(updater.state().seq, 1);
    assert!(updater.state().log_size > indices[0], "the head covers the entry");

    // An interrupted download: the first 1.5 chunks are already there.
    let original = std::fs::read(&file).unwrap();
    let partial = keys.dir.join("download.part");
    std::fs::write(&partial, &original[..(CHUNK + CHUNK / 2) as usize]).unwrap();
    let mut installer = RecordingInstaller::default();
    updater.download(net.as_ref(), &offer, &partial, &mut installer).await.unwrap();
    assert_eq!(installer.installed.len(), 1);
    assert_eq!(installer.installed[0].0, "1.1.0");
    assert!(installer.installed[0].1 == original, "installed bytes differ");
    assert!(updater.diagnostics().is_empty(), "{:?}", updater.diagnostics());

    // The state survives a restart; the installed version gets no offer,
    // an older install gets a required one.
    let state = UpdateState::decode(&updater.state().encode().unwrap()).unwrap();
    let mut current = Updater::new(updater_config(&planes, keys.root, "1.1.0"), state.clone());
    assert_eq!(current.check(net.as_ref()).await.unwrap(), None);
    let next = keys.artifact("1.2.0", 1_000, 8);
    let index = keys.sign(2, "1.1.5", "1.2.0", &next);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&next)).await.unwrap();
    let mut old = Updater::new(updater_config(&planes, keys.root, "1.0.0"), state);
    let offer = old.check(net.as_ref()).await.unwrap().expect("an offer");
    assert!(offer.required(), "1.0.0 is below the minimum 1.1.5");
    planes.cleanup().await;
}

/// A fresh install and an already updated client both refuse the index as
/// soon as the root revocation is in the witnessed map. Forged or
/// unsigned revocations do not reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_delegation_is_refused_on_fresh_and_returning_installs() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let file = keys.artifact("5.0.0", 4_000, 11);
    let index = keys.sign(1, "1.0.0", "5.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let delegation = Delegation::decode(&keys.delegation).unwrap();
    let id = release_delegation_id(&delegation);
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert!(updater.check(net.as_ref()).await.unwrap().is_some());
    let seen = updater.state().clone();

    let root_file = keys.root_file.clone();
    let other_root = keys.dir.join("other-root.key");
    releases::keygen(&other_root).unwrap();
    let forged = releases::revoke(&other_root, &id, qxp_planes::now_ms()).unwrap();
    assert_eq!(planes.vitrine.log_release_revocation(&forged).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    assert!(planes.vitrine.log_release_delegation(&forged).await.is_err());
    let root = qxp_planes::keys::release_key(&root_file, false).unwrap();
    let at = qxp_planes::now_ms();
    let wrong_context = LogEntry::ReleaseRevocation {
        id,
        not_before_ms: at,
        root_signature: root.sign(&release_revocation_message(&keys.root, &id, at), CONTACT_KEY_REVOCATION_SIG_CONTEXT).unwrap(),
    }
    .encode();
    assert_eq!(planes.vitrine.log_release_revocation(&wrong_context).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    let revocation = releases::revoke(&root_file, &id, qxp_planes::now_ms()).unwrap();
    assert_eq!(planes.vitrine.publish(&revocation).await, Err(qxp_planes::vitrine::PublishError::Invalid));
    let epoch = releases::publish_revocation(&planes.config, &revocation).await.unwrap();
    assert_eq!(releases::publish_revocation(&planes.config, &revocation).await.unwrap(), epoch, "republication is idempotent");
    assert_eq!(planes.vitrine.release_log.revocations.load(std::sync::atomic::Ordering::Relaxed), 1);

    let mut fresh = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert_eq!(refused(fresh.check(net.as_ref()).await), UpdateFault::DelegationRevoked);
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::DelegationRevoked);
    assert_eq!(updater.state().log_size, seen.log_size, "a revoked release moves no trusted log state");
    assert!(releases::publish_delegation(&planes.config, &delegation).await.unwrap_err().to_string().contains("release delegation revoked by the root"));

    // A new index under the revoked key is not served either.
    let late = keys.artifact("5.0.1", 4_000, 12);
    let late_index = keys.sign(2, "1.0.0", "5.0.1", &late);
    assert!(releases::publish(&planes.config, &keys.root, &late_index, std::slice::from_ref(&late)).await.is_err());
    assert_eq!(std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap(), index);
    planes.cleanup().await;
}

/// The "revoked" label of a delegation can be computed from the public log.
/// An account that names it in `KT_PUT`, before or after the delegation is
/// logged, must not stop the updates; only the root's revocation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kt_put_cannot_block_a_release_delegation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let mut mallory = KtWriter::open(&planes, "mallory", 3).await;
    let fresh = || Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    let revoked_label = |delegation: &[u8]| *release_revoked_label(&release_delegation_id(&Delegation::decode(delegation).unwrap()));

    let file = keys.artifact("8.0.0", 2_000, 15);
    let index = keys.sign(1, "1.0.0", "8.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let label = revoked_label(&keys.delegation);
    mallory.put(label, [7; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap().expect("an epoch with that entry");
    let offer = fresh().check(net.as_ref()).await;
    assert!(matches!(offer, Ok(Some(_))), "an account stopped the updates: {offer:?}");

    // Written first, and in the map for good: that delegation is logged
    // all the same, and updates pass under it.
    let next = releases::delegate(&keys.root_file, keys.online.public(), 40).unwrap();
    mallory.put(revoked_label(&next), [7; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap().expect("an epoch with that entry");
    let size = planes.vitrine.head().await.tree_size;
    let next = Delegation::decode(&next).unwrap();
    let entry = release_delegation_entry(&keys.root, &next).unwrap().encode();
    assert_eq!(planes.vitrine.log_release_delegation(&entry).await, Ok(size));
    releases::publish_delegation(&planes.config, &next).await.unwrap();
    serve_index(&planes, &keys.sign_raw(&keys.online, next, body(2, qxp_planes::now_ms() + DAY_MS, "1.0.0", "8.0.0", &file)));
    let offer = fresh().check(net.as_ref()).await;
    assert!(matches!(offer, Ok(Some(_))), "an account blocked a delegation: {offer:?}");
    // So is another one the root signs, and updates go on under the first.
    let another = releases::delegate(&keys.root_file, keys.online.public(), 41).unwrap();
    releases::publish_delegation(&planes.config, &Delegation::decode(&another).unwrap()).await.unwrap();
    serve_index(&planes, &index);
    assert!(fresh().check(net.as_ref()).await.unwrap().is_some());

    // The root's own revocation still works, and no client entry undoes it.
    let id = release_delegation_id(&Delegation::decode(&keys.delegation).unwrap());
    let revocation = releases::revoke(&keys.root_file, &id, qxp_planes::now_ms()).unwrap();
    releases::publish_revocation(&planes.config, &revocation).await.unwrap();
    assert_eq!(refused(fresh().check(net.as_ref()).await), UpdateFault::DelegationRevoked);
    let after = mallory.put(label, [8; 32]).await;
    assert_eq!(after.unwrap_err(), qxp_core::CoreError::Remote(qxp_wire::body::ErrorCode::Conflict as u16), "the first entry is kept");
    planes.vitrine.close_kt_epoch().await.unwrap();
    assert_eq!(refused(fresh().check(net.as_ref()).await), UpdateFault::DelegationRevoked);
    planes.cleanup().await;
}

/// An index with no delegation in the map is not accepted, even with an
/// empty update state; publishing the delegation repairs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpublished_delegation_is_refused_then_accepted() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let file = keys.artifact("6.0.0", 2_000, 13);
    let index = keys.sign(1, "1.0.0", "6.0.0", &file);
    let verified = releases::verify(&keys.root, &index).unwrap();
    assert_eq!(verified.body.artifacts.len(), 1);
    assert!(releases::verify(&IdentityKey::generate().unwrap().public(), &index).is_err(), "verify accepts only the pinned root");
    serve_index(&planes, &index);
    let mut fresh = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert_eq!(refused(fresh.check(net.as_ref()).await), UpdateFault::DelegationNotLogged);
    // The manually served index would block republication; remove it.
    std::fs::remove_file(release_dir(&planes).join(INDEX_FILE)).unwrap();
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    assert!(fresh.check(net.as_ref()).await.unwrap().is_some());
    planes.cleanup().await;
}

/// A release tool that knows one more platform and one more field: the apps
/// already installed still find theirs, but a server that does not know
/// the platform publishes nothing, rather than an index without its file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_index_with_a_later_platform_reaches_installed_apps() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let file = keys.artifact("7.0.0", 2_000, 14);
    let index = keys.sign(1, "1.0.0", "7.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();

    let mut later = keys.sign(2, "1.0.0", "7.0.0", &file);
    later.truncate(later.len() - SLHDSA_SIG_LEN);
    later[5 + 32 + 8 + SLHDSA_SIG_LEN + 16 + 1 + "1.0.0".len()] = 2;
    later.extend_from_slice(&[200, 1, b'9']);
    later.extend_from_slice(&u64::MAX.to_be_bytes());
    later.extend_from_slice(&[7; 64]);
    later.extend_from_slice(&[1, 0, 2, b'h', b'i']);
    let signature = keys.online.sign(&[INDEX_CONTEXT, &later].concat(), INDEX_SIG_CONTEXT).unwrap();
    later.extend_from_slice(&signature);

    let refusal = releases::publish(&planes.config, &keys.root, &later, std::slice::from_ref(&file)).await.unwrap_err();
    assert!(refusal.to_string().contains("newer than this program"), "{refusal}");
    assert_eq!(std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap(), index);

    serve_index(&planes, &later);
    let mut installed = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    let offer = installed.check(net.as_ref()).await.unwrap().unwrap();
    assert_eq!(offer.artifact().version, "7.0.0");
    let mut target = RecordingInstaller::default();
    installed.download(net.as_ref(), &offer, &keys.dir.join("later.part"), &mut target).await.unwrap();
    assert_eq!(target.installed, vec![("7.0.0".to_owned(), std::fs::read(&file).unwrap())]);
    assert_eq!(installed.state().seq, 2);
    planes.cleanup().await;
}

/// The freshness bound is on the witnesses' clocks: a quiet log whose last
/// cosignature is too old is not a fresh view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_witnessed_head_is_refused() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let file = keys.artifact("7.0.0", 2_000, 14);
    let index = keys.sign(1, "1.0.0", "7.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let ahead = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(25 * 60 * 60_000));
    let net = NativePlatform::driven_clock(ahead.clone());
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::HeadStale);
    ahead.store(23 * 60 * 60_000, std::sync::atomic::Ordering::SeqCst);
    assert!(updater.check(net.as_ref()).await.unwrap().is_some());
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updater_refuses_hostile_indexes() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let now = qxp_planes::now_ms();
    let delegation = Delegation::decode(&keys.delegation).unwrap();
    let file = keys.artifact("2.0.0", 5_000, 1);
    // The delegation is public even while no artifact is logged yet.
    releases::publish_delegation(&planes.config, &delegation).await.unwrap();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());

    // Nothing served yet: a network error, not a verdict.
    assert!(matches!(updater.check(net.as_ref()).await, Err(UpdateError::Core(_))));
    // Garbage.
    serve_index(&planes, b"QXRI\x01 not an index");
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::Invalid));
    // An online key the root never certified (a stolen build machine
    // drawing its own key).
    let thief = IdentityKey::generate().unwrap();
    let forged = Delegation {
        online_key: thief.public(),
        ..delegation.clone()
    };
    serve_index(&planes, &keys.sign_raw(&thief, forged, body(9, now + DAY_MS, "1.0.0", "2.0.0", &file)));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::BadSignature));
    // A signature by the right key over other bytes.
    let mut flipped = keys.sign(9, "1.0.0", "2.0.0", &file);
    let last = flipped.len() - 1;
    flipped[last - 40] ^= 0x10;
    serve_index(&planes, &flipped);
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::BadSignature));
    // Expired: a server freezing the client on an old index.
    serve_index(&planes, &keys.sign_raw(&keys.online, delegation.clone(), body(9, now - 1, "1.0.0", "2.0.0", &file)));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::Expired));
    // A delegation past its date.
    let root = qxp_planes::keys::release_key(&keys.root_file, false).unwrap();
    let stale = Delegation::sign(&root, keys.online.public(), now - 1).unwrap();
    serve_index(&planes, &keys.sign_raw(&keys.online, stale, body(9, now + DAY_MS, "1.0.0", "2.0.0", &file)));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::DelegationExpired));
    // An artifact below the index's own minimum.
    serve_index(&planes, &keys.sign_raw(&keys.online, delegation.clone(), body(9, now + DAY_MS, "2.1.0", "2.0.0", &file)));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Index(IndexFault::BelowMinimum));
    assert_eq!(updater.state().seq, 0, "nothing refused moved the state");

    // A correctly signed index whose artifact was never logged.
    serve_index(&planes, &keys.sign(1, "1.0.0", "2.0.0", &file));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::NotLogged);
    // Logged, but with other bytes than the index names.
    let other = keys.artifact("2.0.1", 5_000, 2);
    let logged = keys.sign(2, "1.0.0", "2.0.1", &other);
    releases::publish(&planes.config, &keys.root, &logged, std::slice::from_ref(&other)).await.unwrap();
    let lying = body(3, now + DAY_MS, "1.0.0", "2.0.1", &file);
    serve_index(&planes, &keys.sign_raw(&keys.online, delegation.clone(), lying));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::NotLogged);
    // The Vitrine refuses to log a second artifact under that version.
    let publisher = qxp_planes::vitrine::Publisher::new(&planes.config.vitrine_url, qxp_planes::keys::publish_secret(&planes.key_dir, false).unwrap()).unwrap();
    let second = LogEntry::AppRelease {
        platform: PLATFORM,
        version: "2.0.1".into(),
        size: 5_000,
        sha512: ArtifactDigest::of(&std::fs::read(&file).unwrap()),
        key_id: SignedIndex::decode(&logged).unwrap().online_key_id(),
    };
    assert!(publisher.publish(&second).await.is_err());
    // So does `qxp release publish`, before touching the served files.
    let served_before = std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap();
    let conflicting = keys.sign(10, "1.0.0", "2.0.1", &file);
    assert!(releases::publish(&planes.config, &keys.root, &conflicting, std::slice::from_ref(&file)).await.is_err());
    let served = std::fs::read(release_dir(&planes).join(artifact_file(PLATFORM, "2.0.1"))).unwrap();
    assert!(served == std::fs::read(&other).unwrap(), "the logged artifact was replaced");
    assert_eq!(std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap(), served_before);

    // seq 3 was accepted above (its signature is good); the honest index
    // 2 is now a replay, and another index 3 a split view.
    serve_index(&planes, &logged);
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Rollback);
    serve_index(&planes, &keys.sign_raw(&keys.online, delegation.clone(), body(3, now + 2 * DAY_MS, "1.0.0", "2.0.1", &other)));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::SplitIndex);
    // A newer honest index goes through.
    let good = keys.sign(4, "1.0.0", "2.0.1", &other);
    serve_index(&planes, &good);
    assert_eq!(updater.check(net.as_ref()).await.unwrap().unwrap().artifact().version, "2.0.1");

    let counts: Vec<(&str, u64)> = updater.diagnostics().iter().map(|(f, n)| (f.name(), *n)).collect();
    assert_eq!(
        counts,
        vec![
            ("app-index-invalid", 1),
            ("app-index-bad-signature", 2),
            ("app-index-delegation-expired", 1),
            ("app-index-expired", 1),
            ("app-index-below-minimum", 1),
            ("app-index-rollback", 1),
            ("app-index-split-view", 1),
            ("app-release-not-logged", 2),
        ]
    );
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updater_refuses_bad_downloads_and_never_installs_them() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let size = (CHUNK + 777) as usize;
    let file = keys.artifact("3.0.0", size, 3);
    let original = std::fs::read(&file).unwrap();
    let index = keys.sign(1, "1.0.0", "3.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    let offer = updater.check(net.as_ref()).await.unwrap().unwrap();
    let served = release_dir(&planes).join(artifact_file(PLATFORM, "3.0.0"));
    let partial = keys.dir.join("download.part");
    let mut installer = RecordingInstaller::default();

    // Same size, other bytes: refused after the download, file deleted.
    let mut evil = original.clone();
    evil[size - 1] ^= 1;
    std::fs::write(&served, &evil).unwrap();
    assert_eq!(refused(updater.download(net.as_ref(), &offer, &partial, &mut installer).await), UpdateFault::HashMismatch);
    assert!(!partial.exists());

    // Longer than announced: the server never gets to send the rest.
    let mut long = original.clone();
    long.extend_from_slice(&[0; 4_096]);
    std::fs::write(&served, &long).unwrap();
    assert_eq!(refused(updater.download(net.as_ref(), &offer, &partial, &mut installer).await), UpdateFault::Oversize);
    assert!(!partial.exists());
    // A partial file already longer than the artifact.
    std::fs::write(&partial, vec![0; size + 1]).unwrap();
    assert_eq!(refused(updater.download(net.as_ref(), &offer, &partial, &mut installer).await), UpdateFault::Oversize);
    assert!(!partial.exists());

    // Shorter: what came is kept, and the download resumes once the
    // server serves the whole file again.
    std::fs::write(&served, &original[..size - 100]).unwrap();
    assert_eq!(refused(updater.download(net.as_ref(), &offer, &partial, &mut installer).await), UpdateFault::Truncated);
    assert_eq!(std::fs::metadata(&partial).unwrap().len(), (size - 100) as u64);
    assert!(installer.installed.is_empty(), "nothing refused was installed");
    std::fs::write(&served, &original).unwrap();
    updater.download(net.as_ref(), &offer, &partial, &mut installer).await.unwrap();
    assert!(installer.installed.len() == 1 && installer.installed[0].1 == original);

    let counts: Vec<(&str, u64)> = updater.diagnostics().iter().map(|(f, n)| (f.name(), *n)).collect();
    assert_eq!(
        counts,
        vec![("app-download-oversize", 2), ("app-download-truncated", 1), ("app-download-hash-mismatch", 1)]
    );
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updater_recovers_from_a_fast_forwarded_index_after_a_new_delegation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let now = qxp_planes::now_ms();
    let file = keys.artifact("2.0.0", 3_000, 5);
    releases::publish(&planes.config, &keys.root, &keys.sign(1, "1.0.0", "2.0.0", &file), std::slice::from_ref(&file)).await.unwrap();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    updater.check(net.as_ref()).await.unwrap().unwrap();

    // A thief holding the online key signs the highest seq: the client
    // takes it (the signature and the logged artifact are good), and the
    // honest next index is now a rollback.
    let delegation = Delegation::decode(&keys.delegation).unwrap();
    let stolen = keys.sign_raw(&keys.online, delegation, body(u64::MAX, now + DAY_MS, "1.0.0", "2.0.0", &file));
    serve_index(&planes, &stolen);
    updater.check(net.as_ref()).await.unwrap().unwrap();
    assert_eq!(updater.state().seq, u64::MAX);
    serve_index(&planes, &keys.sign(2, "1.0.0", "2.0.0", &file));
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::Rollback);

    // The root delegates a new online key for longer: its seq starts again.
    let online2 = keys.dir.join("online2.key");
    let delegation2 = releases::delegate(&keys.root_file, releases::keygen(&online2).unwrap(), 60).unwrap();
    let next = keys.artifact("2.1.0", 3_000, 6);
    let files = [ArtifactFile {
        platform: PLATFORM,
        version: "2.1.0".into(),
        path: next.clone(),
    }];
    let index = releases::sign_index(&online2, &delegation2, 1, 14, "1.0.0", &files).unwrap();
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&next)).await.unwrap();
    assert_eq!(updater.check(net.as_ref()).await.unwrap().unwrap().artifact().version, "2.1.0");
    assert_eq!(updater.state().seq, 1);

    // The old key's indexes are refused from now on, by the client and by
    // `qxp release publish`.
    serve_index(&planes, &stolen);
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::StaleDelegation);
    serve_index(&planes, &index);
    let late = keys.artifact("2.2.0", 3_000, 7);
    let old_key_index = keys.sign(99, "1.0.0", "2.2.0", &late);
    assert!(releases::publish(&planes.config, &keys.root, &old_key_index, std::slice::from_ref(&late)).await.is_err());
    assert_eq!(std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap(), index);

    let counts: Vec<(&str, u64)> = updater.diagnostics().iter().map(|(f, n)| (f.name(), *n)).collect();
    assert_eq!(counts, vec![("app-index-rollback", 1), ("app-index-stale-delegation", 1)]);
    planes.cleanup().await;
}

/// Copies the key directory of a deployment, without the local witness's
/// state: a second deployment with the same log and witness keys and its
/// own history (a compromised operator and witness forking the log).
fn clone_keys(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if !entry.file_type().unwrap().is_file()
            || name == qxp_planes::witness::LOCAL_LOG_WITNESS_STATE
            || name == qxp_planes::witness::LOCAL_FEED_WITNESS_STATE
        {
            continue;
        }
        std::fs::copy(entry.path(), to.join(&name)).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(to.join(&name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updater_refuses_a_split_view_of_the_log() {
    let a = Planes::start(Options::default()).await;
    let keys = Keys::new(&a);
    let net = NativePlatform::boxed();
    let file = keys.artifact("4.0.0", 2_000, 4);
    let index = keys.sign(1, "1.0.0", "4.0.0", &file);
    releases::publish(&a.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let mut updater = Updater::new(updater_config(&a, keys.root, "1.0.0"), UpdateState::default());
    updater.check(net.as_ref()).await.unwrap().unwrap();
    let seen = updater.state().clone();

    // Witnesses this client requires but that never cosigned: the head is
    // not trusted.
    let mut strict = updater_config(&a, keys.root, "1.0.0");
    let stranger = qxp_core::sig::MlDsa65Key::generate().unwrap();
    strict.witnesses = WitnessPolicy::new(&[B64.encode(stranger.public())], 1).unwrap();
    let mut unwitnessed = Updater::new(strict, UpdateState::default());
    assert_eq!(refused(unwitnessed.check(net.as_ref()).await), UpdateFault::HeadNotWitnessed);

    // Another log under the same keys, with the same release logged.
    let (database, key_dir) = Planes::create_databases().await;
    clone_keys(&a.key_dir, &key_dir);
    let b = Planes::start(Options {
        existing: Some((database, key_dir)),
        ..Options::default()
    })
    .await;
    assert_eq!(b.vitrine.log_key(), a.vitrine.log_key());
    releases::publish(&b.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    // A fresh client accepts B: alone, it cannot tell.
    let mut fresh = Updater::new(updater_config(&b, keys.root, "1.0.0"), UpdateState::default());
    fresh.check(net.as_ref()).await.unwrap().unwrap();
    // The client that verified A's head refuses B's.
    let mut forked = Updater::new(updater_config(&b, keys.root, "1.0.0"), seen.clone());
    assert_eq!(refused(forked.check(net.as_ref()).await), UpdateFault::LogFork);
    assert_eq!((forked.state().log_size, forked.state().log_root), (seen.log_size, seen.log_root), "the fork was not adopted");
    b.cleanup().await;
    a.cleanup().await;
}

fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    tar_with(&[], files)
}

/// `raw` entries byte for byte (hostile headers), then `files` as the
/// release job writes them, then the end marker.
fn tar_with(raw: &[(tar::Header, Vec<u8>)], files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (header, data) in raw {
        builder.append(header, data.as_slice()).unwrap();
    }
    for (name, bytes) in files {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, name, *bytes).unwrap();
    }
    builder.into_inner().unwrap()
}

/// A header written without the builder's path checks; `size` may differ
/// from the data that follows.
fn raw_header(name: &[u8], kind: tar::EntryType, size: u64, link: Option<&str>) -> tar::Header {
    let mut header = tar::Header::new_ustar();
    header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    header.set_entry_type(kind);
    header.set_size(size);
    header.set_mode(0o644);
    header.set_mtime(0);
    if let Some(link) = link {
        header.set_link_name(link).unwrap();
    }
    header.set_cksum();
    header
}

fn raw(name: &[u8], kind: tar::EntryType, data: &[u8]) -> (tar::Header, Vec<u8>) {
    (raw_header(name, kind, data.len() as u64, None), data.to_vec())
}

/// A PAX extended header record setting `path`.
fn pax_path(path: &str) -> Vec<u8> {
    let field = format!(" path={path}\n");
    let mut len = field.len() + 1;
    while len.to_string().len() + field.len() != len {
        len += 1;
    }
    format!("{len}{field}").into_bytes()
}

fn receive_config(planes: &Planes, keys: &Keys, key_dir: Option<&Path>) -> PathBuf {
    let mut config = planes.config.clone();
    if let Some(dir) = key_dir {
        config.key_dir = dir.to_path_buf();
    }
    let path = keys.dir.join(format!("receive-planes-{}.toml", key_dir.is_some()));
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    path
}

/// Starts the forced command on `archive`; `umask` is that of the release
/// account's shell.
fn receive_spawn(config: &Path, archive: &[u8], umask: Option<&str>) -> std::process::Child {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut command = match umask {
        Some(mask) => {
            let mut command = Command::new("sh");
            command.arg("-c").arg(format!("umask {mask}; exec \"$0\" \"$@\"")).arg(env!("CARGO_BIN_EXE_qxp"));
            command
        }
        None => Command::new(env!("CARGO_BIN_EXE_qxp")),
    };
    let mut child = command
        .args(["release", "receive", "--config"])
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child.stdin.take().unwrap().write_all(archive);
    if let Err(error) = written {
        // A rejected archive can close the forced command before its input is drained.
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child
}

fn receive_command(planes: &Planes, keys: &Keys, archive: &[u8]) -> std::process::Output {
    receive_spawn(&receive_config(planes, keys, None), archive, None).wait_with_output().unwrap()
}

/// No upload directory or temporary file left in the served directory.
fn assert_no_leftovers(planes: &Planes, case: &str) {
    for entry in std::fs::read_dir(release_dir(planes)).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".receive-") && !name.ends_with(".tmp"), "{case}: {name} left behind");
    }
}

/// A release `version` signed as index `seq`, and its archive.
fn release_archive(keys: &Keys, seq: u64, version: &str, fill: u8) -> (Vec<u8>, Vec<u8>) {
    let file = keys.artifact(version, 2_000, fill);
    let index = keys.sign(seq, "1.0.0", version, &file);
    let archive = tar_of(&[("index.qxri", &index), ("QxChat.AppImage", &std::fs::read(&file).unwrap())]);
    (index, archive)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forced_command_receives_one_tar_and_refuses_rollback_tamper_and_hostile_archives() {
    use tar::EntryType;

    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let file = keys.artifact("8.0.0", CHUNK as usize + 321, 41);
    let original = std::fs::read(&file).unwrap();
    let index = keys.sign(1, "1.0.0", "8.0.0", &file);
    let archive = tar_of(&[("index.qxri", &index), ("./QxChat-8.0.0-linux-x86_64.AppImage", &original)]);
    let output = receive_command(&planes, &keys, &archive);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap(), index);
    assert_eq!(std::fs::read(release_dir(&planes).join(artifact_file(PLATFORM, "8.0.0"))).unwrap(), original);

    let net = NativePlatform::boxed();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    let offer = updater.check(net.as_ref()).await.unwrap().unwrap();
    let mut installer = RecordingInstaller::default();
    updater.download(net.as_ref(), &offer, &keys.dir.join("received.part"), &mut installer).await.unwrap();
    assert_eq!(installer.installed, vec![("8.0.0".into(), original.clone())]);

    let served_index = || std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap();
    let other = keys.artifact("8.0.1", 2_000, 42);
    let tampered = keys.sign(2, "1.0.0", "8.0.1", &file);
    let output = receive_command(&planes, &keys, &tar_of(&[("index.qxri", &tampered), ("other.bin", &std::fs::read(&other).unwrap())]));
    assert!(!output.status.success());
    assert_eq!(served_index(), index);
    assert!(!release_dir(&planes).join(artifact_file(PLATFORM, "8.0.1")).exists());

    let rollback = keys.sign(1, "1.0.0", "8.0.2", &other);
    let output = receive_command(&planes, &keys, &tar_of(&[("index.qxri", &rollback), ("other.bin", &std::fs::read(&other).unwrap())]));
    assert!(!output.status.success());
    assert_eq!(served_index(), index);

    // Every hostile archive below carries a new, valid index (seq 2) and its
    // artifact: only the defect it adds can explain the refusal, whose
    // reason the command names. Without the defect the same release is
    // accepted at the end.
    let next = std::fs::read(&other).unwrap();
    let fresh = keys.sign(2, "1.0.0", "8.0.1", &other);
    let good: [(&str, &[u8]); 2] = [("index.qxri", &fresh), ("QxChat-8.0.1-linux-x86_64.AppImage", &next)];
    let clean = tar_of(&good);
    // Two platforms may honestly contain the same bytes. The archive still
    // needs one distinct file for each: one matching file and an unrelated
    // second file is not the exact artifact set.
    let twin = keys.sign_raw(
        &keys.online,
        Delegation::decode(&keys.delegation).unwrap(),
        IndexBody {
            seq: 2,
            expires_ms: qxp_planes::now_ms() + DAY_MS,
            min_version: "1.0.0".into(),
            artifacts: vec![
                Artifact {
                    platform: PLATFORM,
                    version: "8.0.2".into(),
                    size: next.len() as u64,
                    sha512: ArtifactDigest::of(&next),
                },
                Artifact {
                    platform: AppPlatform::AndroidArm64,
                    version: "8.0.2".into(),
                    size: next.len() as u64,
                    sha512: ArtifactDigest::of(&next),
                },
            ],
        },
    );
    let artifact_data = 512 + fresh.len().div_ceil(512) * 512 + 512;
    let mut long_name = format!("../{}", "a".repeat(150)).into_bytes();
    long_name.push(0);
    let extras: Vec<(String, Vec<u8>)> = (0..16).map(|i| (format!("extra-{i}.bin"), vec![i; 10])).collect();
    let mut crowded: Vec<(&str, &[u8])> = good.to_vec();
    crowded.extend(extras.iter().map(|(name, bytes)| (name.as_str(), bytes.as_slice())));
    // The index is not an artifact: after exactly MAX_ARTIFACTS files it is
    // still read, and only the exact-set check may reject this archive.
    let mut index_last: Vec<(&str, &[u8])> = extras[..15]
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    index_last.push(good[1]);
    index_last.push(good[0]);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("parent path", tar_with(&[raw(b"../escape", EntryType::Regular, b"x")], &good), "unsafe name"),
        ("absolute path", tar_with(&[raw(b"/absolute", EntryType::Regular, b"x")], &good), "unsafe name"),
        ("subdirectory", tar_with(&[raw(b"sub/x.bin", EntryType::Regular, b"x")], &good), "unsafe name"),
        ("name outside the alphabet", tar_with(&[raw(b"a b.bin", EntryType::Regular, b"x")], &good), "unsafe name"),
        (
            "PAX path with ..",
            tar_with(&[raw(b"PaxHeaders/x", EntryType::XHeader, &pax_path("../escape")), raw(b"innocent.bin", EntryType::Regular, b"x")], &good),
            "unsafe name",
        ),
        (
            "GNU long name with ..",
            tar_with(&[raw(b"././@LongLink", EntryType::GNULongName, &long_name), raw(b"innocent.bin", EntryType::Regular, b"x")], &good),
            "unsafe name",
        ),
        ("duplicate index", tar_of(&[good[0], ("./index.qxri", &fresh), good[1]]), "duplicate name"),
        ("symbolic link", tar_with(&[(raw_header(b"link.bin", EntryType::Symlink, 0, Some("/etc/passwd")), Vec::new())], &good), "not a regular file"),
        ("hard link", tar_with(&[(raw_header(b"link.bin", EntryType::Link, 0, Some("index.qxri")), Vec::new())], &good), "not a regular file"),
        ("directory", tar_with(&[raw(b"dir", EntryType::Directory, b"")], &good), "not a regular file"),
        ("missing index", tar_of(&good[1..]), "missing index"),
        ("missing artifact", tar_of(&good[..1]), "files differ from the index"),
        ("extra file", tar_of(&[good[0], good[1], ("extra.bin", b"extra")]), "files differ from the index"),
        (
            "one file reused for two platforms",
            tar_of(&[("index.qxri", &twin), ("same.bin", &next), ("unused.bin", b"unused")]),
            "files differ from the index",
        ),
        (
            "size over the limit",
            tar_with(&[(raw_header(b"huge.bin", EntryType::Regular, qxp_core::release::MAX_ARTIFACT_SIZE + 1, None), Vec::new())], &good),
            "too large",
        ),
        ("too many files", tar_of(&crowded), "too many files"),
        ("index after the artifact cap", tar_of(&index_last), "files differ from the index"),
        ("truncated inside the artifact", clean[..artifact_data + next.len() / 2].to_vec(), "truncated"),
        ("truncated inside the index", clean[..512 + fresh.len() / 2].to_vec(), "truncated"),
        ("no end marker", clean[..clean.len() - 1024].to_vec(), "no end marker"),
        ("half an end marker", clean[..clean.len() - 512].to_vec(), "no end marker"),
        ("nonzero byte after the end", [clean.clone(), vec![0; 100], vec![1]].concat(), "trailing data"),
        ("padding over 1 MiB", [clean.clone(), vec![0; 1024 * 1024 + 1]].concat(), "trailing data"),
    ];
    for (case, archive, reason) in cases {
        let output = receive_command(&planes, &keys, &archive);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{case}: accepted");
        assert!(stderr.contains(reason), "{case}: expected {reason:?}, got {stderr}");
        assert_eq!(served_index(), index, "{case}");
        assert!(!release_dir(&planes).join(artifact_file(PLATFORM, "8.0.1")).exists(), "{case}");
        assert!(!release_dir(&planes).join("escape").exists(), "{case}");
        assert_no_leftovers(&planes, case);
    }
    // The index may be the last entry of an otherwise valid archive.
    let output = receive_command(&planes, &keys, &tar_of(&[good[1], good[0]]));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(served_index(), fresh);
    assert_eq!(std::fs::read(release_dir(&planes).join(artifact_file(PLATFORM, "8.0.1"))).unwrap(), next);
    assert_no_leftovers(&planes, "accepted");
    planes.cleanup().await;
}

/// One publication at a time: a receive waits for the lock of the release
/// directory, and of two concurrent ones the higher index stays served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_receives_take_turns_and_keep_the_highest_index() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let config = receive_config(&planes, &keys, None);
    let served_index = || std::fs::read(release_dir(&planes).join(INDEX_FILE)).unwrap();
    let (first_index, first) = release_archive(&keys, 1, "9.0.0", 51);
    assert!(receive_spawn(&config, &first, None).wait_with_output().unwrap().status.success());

    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(release_dir(&planes).join(".publish.lock"))
        .unwrap();
    lock.lock().unwrap();
    let (second_index, second) = release_archive(&keys, 2, "9.0.1", 52);
    let mut child = receive_spawn(&config, &second, None);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < until {
        assert!(child.try_wait().unwrap().is_none(), "a receive ran while another publication held the lock");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(served_index(), first_index);
    lock.unlock().unwrap();
    drop(lock);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(served_index(), second_index);

    for round in 0..3_u8 {
        let seq = 3 + 2 * u64::from(round);
        let (_, low) = release_archive(&keys, seq, &format!("9.1.{round}"), 60 + round);
        let (high_index, high) = release_archive(&keys, seq + 1, &format!("9.2.{round}"), 70 + round);
        let a = receive_spawn(&config, &high, None);
        let b = receive_spawn(&config, &low, None);
        let (a, _) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
        assert!(a.status.success(), "{}", String::from_utf8_lossy(&a.stderr));
        assert_eq!(served_index(), high_index, "round {round}");
        SignedIndex::decode(&served_index()).unwrap();
        assert_no_leftovers(&planes, "concurrent");
    }
    planes.cleanup().await;
}

/// The release account holds `vitrine.release` and nothing else. Whatever
/// its umask, the served files are readable by the Vitrine; temporaries of
/// a killed run are purged and a failed run leaves none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receive_with_the_release_secret_only_serves_readable_files_and_leaves_no_temporaries() {
    use std::os::unix::fs::PermissionsExt as _;

    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let ci_keys = keys.dir.join("ci-keys");
    std::fs::create_dir(&ci_keys).unwrap();
    std::fs::copy(planes.key_dir.join("vitrine.release"), ci_keys.join("vitrine.release")).unwrap();
    std::fs::set_permissions(ci_keys.join("vitrine.release"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = receive_config(&planes, &keys, Some(&ci_keys));
    let dir = release_dir(&planes);
    let served_index = || std::fs::read(dir.join(INDEX_FILE)).unwrap();

    let orphan = dir.join(".receive-0123456789abcdef0123456789abcdef");
    std::fs::create_dir(&orphan).unwrap();
    std::fs::write(orphan.join("artifact.bin"), [0; 4096]).unwrap();
    std::fs::write(dir.join("index.tmp"), b"old").unwrap();
    std::fs::write(dir.join(".index.qxri.00ff.tmp"), b"old").unwrap();

    let (index, archive) = release_archive(&keys, 1, "9.5.0", 81);
    let output = receive_spawn(&config, &archive, Some("077")).wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(served_index(), index);
    for name in [INDEX_FILE.to_owned(), artifact_file(PLATFORM, "9.5.0")] {
        assert_eq!(std::fs::metadata(dir.join(&name)).unwrap().permissions().mode() & 0o777, 0o644, "{name}");
    }
    assert_no_leftovers(&planes, "orphans");

    // The artifact's place is taken: the run fails once its copy is written.
    let (next_index, next) = release_archive(&keys, 2, "9.5.1", 82);
    let blocked = dir.join(artifact_file(PLATFORM, "9.5.1"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("x"), b"x").unwrap();
    let output = receive_spawn(&config, &next, None).wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(served_index(), index);
    assert_no_leftovers(&planes, "failed copy");
    std::fs::remove_dir_all(&blocked).unwrap();
    // The rerun logs nothing twice and serves the release.
    let output = receive_spawn(&config, &next, None).wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(served_index(), next_index);
    planes.cleanup().await;
}

async fn post_json(planes: &Planes, secret: &[u8; 32], path: &str, body: &serde_json::Value) -> reqwest::StatusCode {
    reqwest::Client::new()
        .post(format!("{}/v2/vitrine/{path}", planes.vitrine_base))
        .header("authorization", format!("Bearer {}", B64.encode(secret)))
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
}

async fn post_entries(planes: &Planes, secret: &[u8; 32], path: &str, entries: &[Vec<u8>]) -> reqwest::StatusCode {
    let body = if path == "publish" {
        serde_json::json!({ "entries": entries.iter().map(|e| B64.encode(e)).collect::<Vec<_>>() })
    } else {
        assert_eq!(entries.len(), 1);
        serde_json::json!({ "entry": B64.encode(&entries[0]) })
    };
    post_json(planes, secret, path, &body).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_credential_publishes_only_artifacts_and_their_delegation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let general = qxp_planes::keys::publish_secret(&planes.key_dir, false).unwrap();
    let scoped = qxp_planes::keys::release_publish_secret(&planes.key_dir, false).unwrap();
    assert_ne!(&general[..], &scoped[..]);
    let logged = |entry: Vec<u8>| {
        let vitrine = planes.vitrine.clone();
        async move { vitrine.entries(0, qxp_planes::vitrine::MAX_LIST).await.contains(&B64.encode(entry)) }
    };
    let config = LogEntry::SignedConfig { seq: 91, digest: [9; 32] }.encode();
    assert_eq!(post_entries(&planes, &scoped, "publish", std::slice::from_ref(&config)).await, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(post_entries(&planes, &general, "publish", &[config]).await, reqwest::StatusCode::OK);

    // A root revocation never passes with the CI secret, on either route,
    // and each route takes only its own kind of entry, whatever the secret.
    let delegation = Delegation::decode(&keys.delegation).unwrap();
    let delegation_entry = LogEntry::ReleaseDelegation { delegation: delegation.clone() }.encode();
    let id = release_delegation_id(&delegation);
    let revocation = releases::revoke(&keys.root_file, &id, qxp_planes::now_ms()).unwrap();
    assert_eq!(post_entries(&planes, &scoped, "app/revocation", std::slice::from_ref(&revocation)).await, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(post_entries(&planes, &scoped, "app/delegation", std::slice::from_ref(&revocation)).await, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(post_entries(&planes, &general, "app/delegation", std::slice::from_ref(&revocation)).await, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(post_entries(&planes, &general, "app/revocation", std::slice::from_ref(&delegation_entry)).await, reqwest::StatusCode::BAD_REQUEST);
    assert!(!logged(revocation.clone()).await, "a refused revocation was logged");
    assert!(!logged(delegation_entry.clone()).await);
    assert_eq!(post_entries(&planes, &scoped, "app/delegation", std::slice::from_ref(&delegation_entry)).await, reqwest::StatusCode::OK);

    // Artifacts under the CI secret name the online key of a logged
    // delegation the root has not revoked.
    let key_id = qxp_core::kdf::sha256(&[&delegation.online_key]);
    let artifact = |version: &str, key_id: [u8; 32]| {
        LogEntry::AppRelease {
            platform: PLATFORM,
            version: version.into(),
            size: 1,
            sha512: ArtifactDigest::of(&[7]),
            key_id,
        }
        .encode()
    };
    let stranger = qxp_core::kdf::sha256(&[&IdentityKey::generate().unwrap().public()]);
    for unknown in [[0; 32], stranger] {
        assert_eq!(post_entries(&planes, &scoped, "publish", &[artifact("90.0.0", unknown)]).await, reqwest::StatusCode::BAD_REQUEST);
        assert!(!logged(artifact("90.0.0", unknown)).await);
    }
    assert_eq!(post_entries(&planes, &scoped, "publish", &[artifact("90.0.0", key_id)]).await, reqwest::StatusCode::OK);

    // A mixed batch is refused as a whole: nothing of it is in the log.
    let web = LogEntry::WebRelease {
        version: "90.0.0".into(),
        manifest_sha256: [1; 32],
        slh_key_id: [2; 32],
    }
    .encode();
    let mixed = vec![artifact("90.0.1", key_id), web.clone()];
    let mixed_status = post_entries(&planes, &scoped, "publish", &mixed).await;
    let artifact_logged = logged(artifact("90.0.1", key_id)).await;
    let web_logged = logged(web).await;
    assert!(!artifact_logged, "the mixed batch logged its AppRelease");
    assert!(!web_logged, "the mixed batch logged its WebRelease");
    assert_eq!(mixed_status, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(post_entries(&planes, &general, "publish", &[artifact("90.0.1", key_id)]).await, reqwest::StatusCode::OK);

    // Once the root revokes the delegation, the CI secret logs nothing more
    // under its key.
    assert_eq!(post_entries(&planes, &general, "app/revocation", std::slice::from_ref(&revocation)).await, reqwest::StatusCode::OK);
    assert_eq!(post_entries(&planes, &scoped, "publish", &[artifact("90.0.2", key_id)]).await, reqwest::StatusCode::BAD_REQUEST);
    assert!(!logged(artifact("90.0.2", key_id)).await);

    // Every other publication route stays with the general secret.
    let zero = B64.encode([0_u8; 32]);
    let routes = [
        ("feed-cosign", serde_json::json!({ "checkpoint": zero, "cosignatures": [] })),
        ("backup-version", serde_json::json!({ "public_key": zero, "version": 1, "blob_sha256": zero, "signature": zero })),
        ("key-revocation", serde_json::json!({ "contact_key": zero, "signature": zero })),
        ("contact-key", serde_json::json!({ "label": zero, "commitment": zero })),
        ("kt-proof", serde_json::json!({ "label": zero })),
    ];
    for (path, body) in &routes {
        assert_eq!(post_json(&planes, &scoped, path, body).await, reqwest::StatusCode::UNAUTHORIZED, "{path}");
        assert_ne!(post_json(&planes, &general, path, body).await, reqwest::StatusCode::UNAUTHORIZED, "{path}");
    }
    planes.cleanup().await;
}

/// The delegation id is in the public log, so anyone can compute the label
/// that revokes it. A client that writes there stops no update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_revoke_a_release_delegation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let file = keys.artifact("5.0.0", 4_000, 11);
    let index = keys.sign(1, "1.0.0", "5.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let id = release_delegation_id(&Delegation::decode(&keys.delegation).unwrap());
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert!(updater.check(net.as_ref()).await.unwrap().is_some());

    KtWriter::open(&planes, "mallory", 2).await.put(*release_revoked_label(&id), [7; 32]).await.unwrap();
    assert!(planes.vitrine.close_kt_epoch().await.unwrap().is_some());
    let mut fresh = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    for u in [&mut updater, &mut fresh] {
        let offer = u.check(net.as_ref()).await;
        assert!(matches!(offer, Ok(Some(_))), "{offer:?}");
    }
    planes.cleanup().await;
}

/// Nor does it keep the root's own revocation out of the map, also when
/// both arrive at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_block_a_true_release_revocation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let net = NativePlatform::boxed();
    let file = keys.artifact("5.0.0", 4_000, 11);
    let index = keys.sign(1, "1.0.0", "5.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let id = release_delegation_id(&Delegation::decode(&keys.delegation).unwrap());

    // Before the revocation.
    let mut mallory = KtWriter::open(&planes, "mallory", 12).await;
    mallory.put(*release_revoked_label(&id), [7; 32]).await.unwrap();
    let revocation = releases::revoke(&keys.root_file, &id, qxp_planes::now_ms()).unwrap();
    releases::publish_revocation(&planes.config, &revocation).await.unwrap();
    // At the same moment, neither being there yet.
    let mut lost = Vec::new();
    for i in 0..8u8 {
        let id = [i; 32];
        let revocation = releases::revoke(&keys.root_file, &id, qxp_planes::now_ms()).unwrap();
        let (put, revoked) = tokio::join!(mallory.put(*release_revoked_label(&id), [7; 32]), releases::publish_revocation(&planes.config, &revocation));
        if put.is_err() || revoked.is_err() {
            lost.push(i);
        }
    }
    assert!(lost.is_empty(), "races lost: {lost:?}");
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert_eq!(refused(updater.check(net.as_ref()).await), UpdateFault::DelegationRevoked);
    planes.cleanup().await;
}

/// A delegation known before it is published (a rehearsal, a leaked file)
/// has a label anyone can compute: writing there does not block it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_block_a_release_delegation() {
    let planes = Planes::start(Options::default()).await;
    let keys = Keys::new(&planes);
    let id = release_delegation_id(&Delegation::decode(&keys.delegation).unwrap());
    KtWriter::open(&planes, "mallory", 2).await.put(*release_delegation_label(&id), [7; 32]).await.unwrap();
    planes.vitrine.close_kt_epoch().await.unwrap();

    let file = keys.artifact("5.0.0", 4_000, 11);
    let index = keys.sign(1, "1.0.0", "5.0.0", &file);
    releases::publish(&planes.config, &keys.root, &index, std::slice::from_ref(&file)).await.unwrap();
    let mut updater = Updater::new(updater_config(&planes, keys.root, "1.0.0"), UpdateState::default());
    assert!(updater.check(NativePlatform::boxed().as_ref()).await.unwrap().is_some());
    planes.cleanup().await;
}
