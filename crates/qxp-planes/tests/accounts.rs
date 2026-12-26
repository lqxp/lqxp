//! Accounts on the real planes:
//! recovery words drawn by the client and usable on a fresh device,
//! password change, account deletion, hashed logins.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use async_trait::async_trait;
use common::{NativePlatform, Options, Planes};
use futures::future::LocalBoxFuture;
use qxp_core::client::transport::{Platform, Socket};
use qxp_core::client::recovery::LATE_REQUEST_MS;
use qxp_core::client::Client;
use qxp_core::model::RecoveryChange; // RED: no such type before
use qxp_core::tokens::Context;
use qxp_core::CoreError;
use qxp_wire::body::ErrorCode;
use sqlx::Row;

fn client(planes: &Planes) -> Client {
    Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap()
}

fn remote(code: ErrorCode) -> CoreError {
    CoreError::Remote(code as u16)
}

/// Answers the confirmation of a pending phrase.
fn answers(setup: &qxp_core::client::recovery::RecoverySetup) -> Vec<String> {
    setup.confirm.iter().map(|p| setup.words[usize::from(*p)].clone()).collect()
}

/// Whether a device-bound session still works (a refill proves it).
async fn session_works(client: &mut Client) -> bool {
    client.refill_tokens(Context::Deposit, qxp_planes::today(), 1).await.is_ok()
}

/// Cuts the network at a chosen request to the Guichet, and keeps it down
/// until told otherwise.
#[derive(Default)]
struct Net {
    /// Frames sent to the Guichet so far.
    sent: usize,
    /// The frame at which the network goes, and whether the Guichet still
    /// receives it (only its answer is lost then).
    cut: Option<(usize, bool)>,
    down: bool,
    /// The frame kept back, for the test to let through later: its
    /// connection only is lost to the client.
    hold: Option<usize>,
    held: Option<(Box<dyn Socket>, Vec<u8>)>,
    /// Whether the wait for late requests is over.
    waited: bool,
    /// How far the clock of the device runs ahead.
    ahead_ms: u64,
}

struct CutPlatform(Box<dyn Platform>, Rc<Mutex<Net>>);
struct CutSocket(Option<Box<dyn Socket>>, Rc<Mutex<Net>>);

const LOST: CoreError = CoreError::Network("cut by the test");

#[async_trait(?Send)]
impl Platform for CutPlatform {
    async fn connect(&self, url: &str) -> qxp_core::Result<Box<dyn Socket>> {
        if self.1.lock().unwrap().down {
            return Err(LOST);
        }
        let socket = self.0.connect(url).await?;
        Ok(if url.contains("/guichet") { Box::new(CutSocket(Some(socket), self.1.clone())) } else { socket })
    }
    async fn http_get(&self, url: &str) -> qxp_core::Result<Vec<u8>> {
        if self.1.lock().unwrap().down {
            return Err(LOST);
        }
        self.0.http_get(url).await
    }
    fn now_ms(&self) -> u64 {
        self.0.now_ms() + self.1.lock().unwrap().ahead_ms
    }
    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        if ms != LATE_REQUEST_MS {
            return self.0.sleep(ms);
        }
        let net = self.1.clone();
        Box::pin(std::future::poll_fn(move |_| if net.lock().unwrap().waited { Poll::Ready(()) } else { Poll::Pending }))
    }
}

#[async_trait(?Send)]
impl Socket for CutSocket {
    async fn send(&mut self, frame: Vec<u8>) -> qxp_core::Result<()> {
        let delivered = {
            let mut net = self.1.lock().unwrap();
            if net.down {
                return Err(LOST);
            }
            net.sent += 1;
            if net.hold == Some(net.sent) {
                net.held = self.0.take().map(|socket| (socket, frame));
                return Err(LOST);
            }
            let cut = net.cut.filter(|(at, _)| *at == net.sent);
            net.down = cut.is_some();
            cut.map(|(_, delivered)| delivered)
        };
        if delivered == Some(false) {
            return Err(LOST);
        }
        let socket = self.0.as_mut().ok_or(LOST)?;
        socket.send(frame).await?;
        if delivered == Some(true) {
            // The Guichet answered, so it did the work; nobody reads it.
            let _ = socket.recv(30_000).await;
        }
        Ok(())
    }
    async fn recv(&mut self, timeout_ms: u64) -> qxp_core::Result<Option<Vec<u8>>> {
        if self.1.lock().unwrap().down {
            return Err(LOST);
        }
        self.0.as_mut().ok_or(LOST)?.recv(timeout_ms).await
    }
    async fn close(&mut self) {
        if let Some(socket) = self.0.as_mut() {
            socket.close().await;
        }
    }
}

fn cut_client(planes: &Planes, net: &Rc<Mutex<Net>>, saved: Option<&[u8]>) -> Client {
    let platform = Box::new(CutPlatform(NativePlatform::boxed(), net.clone()));
    Client::new(planes.client_config(), platform, saved).unwrap()
}

/// Every point at which `frames` frames can be cut: lost on the way, or
/// their answer lost.
fn cuts(frames: usize) -> impl Iterator<Item = (usize, bool)> {
    (1..=frames).flat_map(|at| [(at, false), (at, true)])
}

/// Arms (or lifts) the cut and counts the frames from here.
fn arm(net: &Rc<Mutex<Net>>, cut: Option<(usize, bool)>) {
    *net.lock().unwrap() = Net { cut, ..Net::default() };
}

async fn words_open(planes: &Planes, login: &str, words: &[String]) -> bool {
    client(planes).recover(login, &words.join(" "), "found again password").await.is_ok()
}

const PASSWORD: &str = "a long enough password";

/// Wherever the network goes during the creation, a person who gets in has
/// the words page, also after a restart of the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_account_needs_its_words_wherever_the_network_was_lost() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    cut_client(&planes, &net, None).register("whole", PASSWORD, "W").await.unwrap();
    let frames = net.lock().unwrap().sent;
    let mut created = 0;
    for (i, cut) in cuts(frames).enumerate() {
        let login = format!("person{i}");
        let mut c = cut_client(&planes, &net, None);
        arm(&net, Some(cut));
        let made = c.register(&login, PASSWORD, "P").await;
        assert!(net.lock().unwrap().down, "{cut:?} did not happen");
        if made.is_ok() {
            created += 1;
            assert!(c.recovery_required(), "{cut:?}: words missing and not said");
            let saved = c.export_state().unwrap();
            assert!(cut_client(&planes, &net, Some(&saved)).recovery_required(), "{cut:?}: forgotten by a restart");
        }
    }
    assert!(created > 0);
    planes.cleanup().await;
}

/// A login whose status answer is lost does not know: it says so, and asks
/// again by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_without_a_status_asks_again() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    client(&planes).register("ana", PASSWORD, "Ana").await.unwrap();
    cut_client(&planes, &net, None).login("ana", PASSWORD).await.unwrap();
    let last = net.lock().unwrap().sent;
    for delivered in [false, true] {
        let mut c = cut_client(&planes, &net, None);
        arm(&net, Some((last, delivered)));
        c.login("ana", PASSWORD).await.unwrap();
        assert!(net.lock().unwrap().down);
        assert!(c.recovery_unknown(), "not known"); // RED: no such call before
        let saved = c.export_state().unwrap();
        arm(&net, None);
        let mut c = cut_client(&planes, &net, Some(&saved));
        assert!(c.next_maintenance_at().unwrap() <= qxp_planes::now_ms());
        let _ = c.maintenance().await;
        assert!(c.recovery_required());
        assert!(!c.recovery_unknown()); // RED: no such call before
    }
    planes.cleanup().await;
}

/// The network lost at every point of the confirmation. The same words
/// again finish it; after a restart new ones never replace words the
/// Guichet had taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmation_cut_anywhere_leaves_one_valid_set_of_words() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let mut c = cut_client(&planes, &net, None);
    c.register("whole", PASSWORD, "W").await.unwrap();
    let setup = c.recovery_generate().unwrap();
    arm(&net, None);
    c.recovery_confirm(PASSWORD, &answers(&setup)).await.unwrap();
    let frames = net.lock().unwrap().sent;
    let mut taken = 0;
    for (i, cut) in cuts(frames).enumerate() {
        let login = format!("person{i}");
        arm(&net, None);
        let mut c = cut_client(&planes, &net, None);
        c.register(&login, PASSWORD, "P").await.unwrap();
        let first = c.recovery_generate().unwrap();
        arm(&net, Some(cut));
        assert!(c.recovery_confirm(PASSWORD, &answers(&first)).await.is_err(), "{cut:?}");
        assert!(c.recovery_required(), "{cut:?}: not confirmed, so still missing");
        let saved = c.export_state().unwrap();
        arm(&net, None);

        // Restarted, and the page opened before anything else ran.
        let mut again = cut_client(&planes, &net, Some(&saved));
        assert!(again.recovery_required());
        let second = again.recovery_generate().unwrap();
        let confirmed = again.recovery_confirm(PASSWORD, &answers(&second)).await;
        assert!(!again.recovery_required());
        // Only the last request, once received, gives the words.
        if cut == (frames, true) {
            taken += 1;
            assert!(matches!(confirmed, Err(CoreError::Conflict(_))), "{confirmed:?}");
            assert_eq!(again.recovery_change(), Some(RecoveryChange::AppliedEarlier), "the first sheet, not the last one shown");
            // The first ones are good and nothing replaced them; the
            // client that sent them finishes with them.
            c.recovery_confirm(PASSWORD, &answers(&first)).await.unwrap();
            assert!(!c.recovery_required() && c.backup_enabled());
            // A restart that lets the maintenance ask needs no page.
            let mut later = cut_client(&planes, &net, Some(&saved));
            let _ = later.maintenance().await;
            assert!(!later.recovery_required() && later.backup_enabled());
            assert_eq!(later.recovery_change(), Some(RecoveryChange::Applied)); // RED: no such call before
            assert!(!words_open(&planes, &login, &second.words).await);
            assert!(words_open(&planes, &login, &first.words).await);
        } else {
            confirmed.unwrap();
            // The first client comes back with its own words: refused.
            assert!(matches!(c.recovery_confirm(PASSWORD, &answers(&first)).await, Err(CoreError::Conflict(_))), "{cut:?}");
            assert!(!c.recovery_required() && !c.backup_enabled());
            assert!(!words_open(&planes, &login, &first.words).await);
            assert!(words_open(&planes, &login, &second.words).await);
        }
    }
    assert_eq!(taken, 1);
    planes.cleanup().await;
}

/// Two devices on the words page: the second to confirm does not replace
/// the words of the first, unless asked to once it knows of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_device_does_not_replace_the_words_unasked() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("zoe", PASSWORD, "Zoe").await.unwrap();
    let mut laptop = client(&planes);
    laptop.login("zoe", PASSWORD).await.unwrap();
    assert!(laptop.recovery_required());
    let shown = laptop.recovery_generate().unwrap();
    let good = phone.recovery_generate().unwrap();
    phone.recovery_confirm(PASSWORD, &answers(&good)).await.unwrap();

    assert!(matches!(laptop.recovery_confirm(PASSWORD, &answers(&shown)).await, Err(CoreError::Conflict(_))));
    assert!(!laptop.recovery_required());
    assert!(laptop.recovery_confirm(PASSWORD, &answers(&shown)).await.is_err(), "that phrase is gone");
    let again = laptop.recovery_generate().unwrap();
    assert!(matches!(laptop.recovery_confirm(PASSWORD, &answers(&again)).await, Err(CoreError::Conflict(_))), "still first words");
    let chosen = laptop.recovery_replace().unwrap();
    laptop.recovery_confirm(PASSWORD, &answers(&chosen)).await.unwrap();
    assert!(!words_open(&planes, "zoe", &shown.words).await);
    assert!(!words_open(&planes, "zoe", &good.words).await);
    assert!(words_open(&planes, "zoe", &chosen.words).await);
    planes.cleanup().await;
}

/// Registers `login` with words, over the network `net`.
async fn with_words(planes: &Planes, net: &Rc<Mutex<Net>>, login: &str) -> (Client, Vec<String>) {
    let mut c = cut_client(planes, net, None);
    c.register(login, PASSWORD, login).await.unwrap();
    let setup = c.recovery_generate().unwrap();
    c.recovery_confirm(PASSWORD, &answers(&setup)).await.unwrap();
    (c, setup.words)
}

/// Frames of one confirmation, of the first words or of others that replace
/// them (the last frame gives the words).
async fn confirm_frames(planes: &Planes, net: &Rc<Mutex<Net>>, replaced: bool) -> usize {
    let login = format!("counted{replaced}");
    let mut c = cut_client(planes, net, None);
    let setup = if replaced {
        c = with_words(planes, net, &login).await.0;
        c.recovery_replace().unwrap()
    } else {
        c.register(&login, PASSWORD, "C").await.unwrap();
        c.recovery_generate().unwrap()
    };
    arm(net, None);
    c.recovery_confirm(PASSWORD, &answers(&setup)).await.unwrap();
    let sent = net.lock().unwrap().sent;
    arm(net, None);
    sent
}

/// The network lost at every point of a replacement, then a restart: the
/// device says which words are valid, and its backup opens with those.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_cut_anywhere_says_which_words_are_valid() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let frames = confirm_frames(&planes, &net, true).await;
    for (i, cut) in cuts(frames).enumerate() {
        let login = format!("person{i}");
        arm(&net, None);
        let (mut c, old) = with_words(&planes, &net, &login).await;
        c.backup_now().await.unwrap();
        let new = c.recovery_replace().unwrap();
        arm(&net, Some(cut));
        assert!(c.recovery_confirm(PASSWORD, &answers(&new)).await.is_err(), "{cut:?}");
        let saved = c.export_state().unwrap();
        *net.lock().unwrap() = Net { waited: true, ..Net::default() };
        let mut c = cut_client(&planes, &net, Some(&saved));
        let _ = c.maintenance().await;
        let applied = cut == (frames, true);
        let told = if applied { Some(RecoveryChange::Applied) } else { (cut.0 == frames).then_some(RecoveryChange::NotApplied) }; // RED: no such type before
        assert_eq!(c.recovery_change(), told, "{cut:?}"); // RED: no such call before
        c.backup_now().await.unwrap();
        let (valid, dead) = if applied { (&new.words, &old) } else { (&old, &new.words) };
        assert!(!words_open(&planes, &login, dead).await, "{cut:?}");
        let mut fresh = client(&planes);
        fresh.recover(&login, &valid.join(" "), "found again password").await.unwrap();
        assert!(!fresh.recovery_unknown(), "the status is read in the same channel");
        let restored = fresh.restore_backup(&valid.join(" ")).await;
        assert_eq!(restored.map(|r| r.display_name), Ok(login), "{cut:?}: the valid words open the backup");
    }
    planes.cleanup().await;
}

/// The app killed during a replacement, before anything was saved: it does
/// not know the new words, says that others are valid, and writes no backup
/// under the old ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_killed_while_replacing_does_not_trust_the_old_words() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let frames = confirm_frames(&planes, &net, true).await;
    let (mut c, old) = with_words(&planes, &net, "zoe").await;
    c.backup_now().await.unwrap();
    let saved = c.export_state().unwrap();
    let new = c.recovery_replace().unwrap();
    arm(&net, Some((frames, true)));
    assert!(c.recovery_confirm(PASSWORD, &answers(&new)).await.is_err());
    drop(c);
    arm(&net, None);
    let mut c = cut_client(&planes, &net, Some(&saved));
    c.login("zoe", PASSWORD).await.unwrap();
    assert_eq!(c.recovery_change(), Some(RecoveryChange::Elsewhere)); // RED: no such call before
    assert!(c.backup_now().await.is_err(), "under words that open nothing");
    assert!(!c.restore_backup(&old.join(" ")).await.unwrap().words_valid);
    c.login("zoe", PASSWORD).await.unwrap();
    assert!(c.backup_now().await.is_err(), "the old words typed again");
    assert!(matches!(c.restore_backup(&new.words.join(" ")).await, Err(CoreError::NotFound)), "no backup under them yet");
    c.backup_now().await.unwrap();
    planes.cleanup().await;
}

/// A request the server gets after the client gave up never overwrites the
/// words confirmed meanwhile, first ones or replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_request_never_overwrites_newer_words() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    for replaced in [false, true] {
        let frames = confirm_frames(&planes, &net, replaced).await;
        let login = format!("person{replaced}");
        let mut c = if replaced {
            with_words(&planes, &net, &login).await.0
        } else {
            let mut c = cut_client(&planes, &net, None);
            c.register(&login, PASSWORD, "P").await.unwrap();
            c
        };
        let draw = |c: &mut Client| if replaced { c.recovery_replace() } else { c.recovery_generate() }.unwrap();
        let late = draw(&mut c);
        *net.lock().unwrap() = Net { hold: Some(frames), ..Net::default() };
        assert!(c.recovery_confirm(PASSWORD, &answers(&late)).await.is_err());
        let newer = draw(&mut c);
        c.recovery_confirm(PASSWORD, &answers(&newer)).await.unwrap();
        let (mut socket, frame) = net.lock().unwrap().held.take().unwrap();
        socket.send(frame).await.unwrap();
        assert!(socket.recv(30_000).await.unwrap().is_some(), "the server answered it");
        arm(&net, None);
        assert!(!words_open(&planes, &login, &late.words).await, "replaced: {replaced}");
        assert!(words_open(&planes, &login, &newer.words).await, "replaced: {replaced}");
    }
    planes.cleanup().await;
}

/// A request may still land after the network was lost: nobody is told that
/// the new words open nothing before that is over, whatever the clock says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_on_their_way_are_not_called_refused() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let frames = confirm_frames(&planes, &net, true).await;
    for lands in [true, false] {
        arm(&net, None);
        let login = format!("person{lands}");
        let (mut c, _) = with_words(&planes, &net, &login).await;
        let new = c.recovery_replace().unwrap();
        *net.lock().unwrap() = Net { hold: Some(frames), ..Net::default() };
        assert!(c.recovery_confirm(PASSWORD, &answers(&new)).await.is_err());
        let (mut socket, frame) = net.lock().unwrap().held.take().unwrap();
        let mut c = cut_client(&planes, &net, Some(&c.export_state().unwrap()));
        for hours in 0..2 {
            net.lock().unwrap().ahead_ms = hours * 3_600_000;
            let _ = c.maintenance().await;
            c.recovery_change_seen();
            assert_eq!(c.recovery_change(), Some(RecoveryChange::Asked), "clock {hours} h ahead");
            assert!(c.recovery_unknown());
            assert!(c.next_maintenance_at().is_some());
        }
        if lands {
            socket.send(frame).await.unwrap();
            assert!(socket.recv(30_000).await.unwrap().is_some());
        } else {
            net.lock().unwrap().waited = true;
        }
        net.lock().unwrap().ahead_ms = 2 * 3_600_000;
        let _ = c.maintenance().await;
        let told = if lands { RecoveryChange::Applied } else { RecoveryChange::NotApplied };
        assert_eq!(c.recovery_change(), Some(told));
        assert!(!c.recovery_unknown());
    }
    planes.cleanup().await;
}

/// Words typed to restore a backup turn it on only once the Guichet proved
/// that they are the account's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_typed_for_the_backup_are_proved_first() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let (mut phone, old) = with_words(&planes, &net, "zoe").await;
    phone.backup_now().await.unwrap();
    let before = phone.export_state().unwrap();
    let new = phone.recovery_replace().unwrap();
    phone.recovery_confirm(PASSWORD, &answers(&new)).await.unwrap();
    phone.backup_now().await.unwrap();
    let never = phone.recovery_replace().unwrap().words;

    // A device stopped by the change: a sheet that never was valid.
    let mut stopped = cut_client(&planes, &net, Some(&before));
    stopped.login("zoe", PASSWORD).await.unwrap();
    assert!(stopped.backup_needs_words());
    assert!(matches!(stopped.restore_backup(&never.join(" ")).await, Err(CoreError::AuthFailed)));
    assert!(stopped.backup_needs_words() && stopped.backup_now().await.is_err());

    // A new device: the former sheet restores, and turns nothing on.
    let mut laptop = cut_client(&planes, &net, None);
    laptop.login("zoe", PASSWORD).await.unwrap();
    let restored = laptop.restore_backup(&old.join(" ")).await.unwrap();
    assert!(restored.display_name == "zoe" && !restored.words_valid);
    assert!(!laptop.backup_enabled());
    // Without the Guichet nothing changes, and the error says so.
    *net.lock().unwrap() = Net { hold: Some(1), ..Net::default() };
    assert!(matches!(laptop.restore_backup(&new.words.join(" ")).await, Err(CoreError::Network(_))));
    assert!(!laptop.backup_enabled());
    arm(&net, None);
    assert!(laptop.restore_backup(&new.words.join(" ")).await.unwrap().words_valid);
    laptop.backup_now().await.unwrap();

    // Another account on that device: the backup is not under its words.
    with_words(&planes, &net, "bob").await;
    laptop.login("bob", PASSWORD).await.unwrap();
    assert!(laptop.backup_needs_words() && laptop.backup_now().await.is_err());
    planes.cleanup().await;
}

/// The account has words, and the network goes while this device checks
/// whether they are its own: the page must not close on a doubt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_cut_halfway_does_not_close_the_words_page() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let mut phone = client(&planes);
    phone.register("zoe", PASSWORD, "Zoe").await.unwrap();
    let mut laptop = cut_client(&planes, &net, None);
    laptop.login("zoe", PASSWORD).await.unwrap();
    let saved = laptop.export_state().unwrap();
    let good = phone.recovery_generate().unwrap();
    phone.recovery_confirm(PASSWORD, &answers(&good)).await.unwrap();
    let shown = laptop.recovery_generate().unwrap();
    arm(&net, None);
    assert!(matches!(laptop.recovery_confirm(PASSWORD, &answers(&shown)).await, Err(CoreError::Conflict(_))));
    let last = net.lock().unwrap().sent;
    for cut in [(last, false), (last, true)] {
        arm(&net, None);
        let mut laptop = cut_client(&planes, &net, Some(&saved));
        let shown = laptop.recovery_generate().unwrap();
        arm(&net, Some(cut));
        assert!(laptop.recovery_confirm(PASSWORD, &answers(&shown)).await.is_err());
        assert!(net.lock().unwrap().down, "the check was cut");
        assert!(laptop.recovery_required(), "{cut:?}");
        let saved = laptop.export_state().unwrap();
        arm(&net, None);
        let mut laptop = cut_client(&planes, &net, Some(&saved));
        assert!(laptop.recovery_required(), "{cut:?}: after a restart");
        let _ = laptop.maintenance().await;
        assert!(!laptop.recovery_required());
        assert_eq!(laptop.recovery_change(), Some(RecoveryChange::Elsewhere)); // RED: no such call before
    }
    planes.cleanup().await;
}

/// Words replaced on one device: the backup of the other one, under the old
/// words, stops until the present ones are typed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_with_old_words_stops_its_backup() {
    let planes = Planes::start(Options::default()).await;
    let net = Rc::<Mutex<Net>>::default();
    let (mut phone, old) = with_words(&planes, &net, "zoe").await;
    phone.backup_now().await.unwrap();
    let mut laptop = client(&planes);
    laptop.login("zoe", PASSWORD).await.unwrap();
    let new = laptop.recovery_replace().unwrap();
    laptop.recovery_confirm(PASSWORD, &answers(&new)).await.unwrap();
    laptop.backup_now().await.unwrap();

    phone.login("zoe", PASSWORD).await.unwrap();
    assert!(phone.backup_now().await.is_err(), "under words that open nothing");
    assert_eq!(phone.recovery_change(), Some(RecoveryChange::Elsewhere)); // RED: no such call before
    phone.restore_backup(&new.words.join(" ")).await.unwrap();
    phone.backup_now().await.unwrap();
    assert!(!words_open(&planes, "zoe", &old).await);
    planes.cleanup().await;
}

/// Exit scenario 1 of without the browser: a new account
/// → mandatory recovery words → logout → login → login with the words on a
/// fresh device, which sets a new password and revokes every session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_account_sets_recovery_words_and_recovers_on_a_fresh_device() {
    let planes = Planes::start(Options::default()).await;
    let mut first = client(&planes);
    first.register("Inès", "first long password", "Inès").await.unwrap();
    assert!(first.recovery_required());
    // A new login on another device also learns it from the Guichet.
    let mut other = client(&planes);
    other.login("inès", "first long password").await.unwrap();
    assert!(other.recovery_required());

    // Words drawn by the client; three typed back; a wrong word is refused
    // and nothing is registered.
    let setup = first.recovery_generate().unwrap();
    assert_eq!(setup.words.len(), 24);
    let mut wrong = answers(&setup);
    wrong[0] = if wrong[0] == "zoo" { "abandon".into() } else { "zoo".into() };
    assert_eq!(first.recovery_confirm("first long password", &wrong).await.unwrap_err(), CoreError::Invalid);
    // The password is checked by a fresh OPAQUE login.
    assert!(first.recovery_confirm("not the password", &answers(&setup)).await.is_err());
    first.recovery_confirm("first long password", &answers(&setup)).await.unwrap();
    assert!(!first.recovery_required());
    // A pending phrase is consumed once confirmed.
    assert!(first.recovery_confirm("first long password", &answers(&setup)).await.is_err());
    let mut g = planes.guichet_db().await;
    let records: i64 = sqlx::query("SELECT count(*) AS n FROM opaque_records WHERE kind = 1")
        .fetch_one(&mut g)
        .await
        .unwrap()
        .get("n");
    assert_eq!(records, 1);
    // Nothing the server stores contains the words.
    for row in sqlx::query("SELECT registration FROM opaque_records").fetch_all(&mut g).await.unwrap() {
        let file: Vec<u8> = row.get("registration");
        for word in &setup.words {
            assert!(word.len() < 5 || !file.windows(word.len()).any(|w| w == word.as_bytes()));
        }
    }

    // Logout (the device forgets its state), login again.
    drop(first);
    let mut again = client(&planes);
    again.login("inès", "first long password").await.unwrap();
    assert!(!again.recovery_required());

    // Recovery on a fresh device: wrong words, then the right ones.
    let mut fresh = client(&planes);
    let other_phrase = qxp_core::recovery::RecoveryPhrase::generate().unwrap().words().unwrap().join(" ");
    assert_eq!(
        fresh.recover("inès", &other_phrase, "brand new password").await.unwrap_err(),
        CoreError::AuthFailed
    );
    assert_eq!(fresh.recover("inès", "not twenty four words", "x y z").await.unwrap_err(), CoreError::Invalid);
    // An unknown login fails the same way as wrong words.
    assert_eq!(
        fresh.recover("nobody", &setup.words.join(" "), "brand new password").await.unwrap_err(),
        CoreError::AuthFailed
    );
    let typed = setup.words.join("  ").to_uppercase();
    fresh.recover("Inès", &typed, "brand new password").await.unwrap();
    assert!(session_works(&mut fresh).await);
    // Every other session is revoked; the old password is dead.
    assert!(!session_works(&mut again).await);
    assert!(!session_works(&mut other).await);
    let mut old = client(&planes);
    assert!(old.login("inès", "first long password").await.is_err());
    old.login("inès", "brand new password").await.unwrap();
    // The words keep working after the reset.
    let mut later = client(&planes);
    later.recover("inès", &setup.words.join(" "), "third password").await.unwrap();
    drop(g);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_change_and_account_deletion() {
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("bob", "bob first password", "Bob").await.unwrap();
    assert!(phone.recovery_required());
    let mut laptop = client(&planes);
    laptop.login("bob", "bob first password").await.unwrap();

    // A wrong current password changes nothing.
    assert!(phone.change_password("not it", "bob second password").await.is_err());
    assert!(session_works(&mut laptop).await);
    phone.change_password("bob first password", "bob second password").await.unwrap();
    // This device keeps a (new) session, the others are revoked.
    assert!(session_works(&mut phone).await);
    assert!(!session_works(&mut laptop).await);
    let mut third = client(&planes);
    assert_eq!(third.login("bob", "bob first password").await.unwrap_err(), CoreError::AuthFailed);
    third.login("bob", "bob second password").await.unwrap();

    // Deletion needs the password, then the account is gone everywhere.
    assert!(phone.delete_account("bob first password").await.is_err());
    assert!(session_works(&mut third).await);
    phone.delete_account("bob second password").await.unwrap();
    assert!(phone.state().session.is_none() && phone.state().login.is_none());
    assert!(!session_works(&mut third).await);
    let mut g = planes.guichet_db().await;
    for table in ["accounts", "sessions", "opaque_records", "account_badges"] {
        let n: i64 = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) AS n FROM {table}")))
            .fetch_one(&mut g)
            .await
            .unwrap()
            .get("n");
        assert_eq!(n, 0, "{table}");
    }
    let mut again = client(&planes);
    assert!(again.login("bob", "bob second password").await.is_err());
    // The login is free again.
    again.register("bob", "a new bob password", "Bob").await.unwrap();
    drop(g);
    planes.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logins_are_hashed_confusables_collide_and_the_pepper_is_checked() {
    let planes = Planes::start(Options::default()).await;
    let mut a = client(&planes);
    a.register("paypal", "a long password", "P").await.unwrap();
    // UTS #39 skeleton: `1` is confusable with `l`, Cyrillic `а` with `a`.
    for name in ["paypa1", "PayPal", "pаypal"] {
        let mut b = client(&planes);
        assert_eq!(
            b.register(name, "another password", "Q").await.unwrap_err(),
            remote(ErrorCode::Conflict),
            "{name}"
        );
    }
    // Login under the same canonical form works.
    let mut c = client(&planes);
    c.login(" PAYPAL ", "a long password").await.unwrap();

    let mut g = planes.guichet_db().await;
    // The login is never stored: no text column holds it.
    let text_columns: i64 = sqlx::query(
        "SELECT count(*) AS n FROM information_schema.columns
         WHERE table_schema = 'guichet' AND table_name = 'accounts' AND data_type = 'text'",
    )
    .fetch_one(&mut g)
    .await
    .unwrap()
    .get("n");
    assert_eq!(text_columns, 0);
    for row in sqlx::query("SELECT login_key FROM accounts").fetch_all(&mut g).await.unwrap() {
        let key: Vec<u8> = row.get("login_key");
        assert_eq!(key, planes.guichet.login_key("paypal").to_vec());
    }
    // Sessions expire on an hour boundary, stored as an hour number:
    // an hour in the future, within the lifetime.
    let now_hour = i64::try_from(qxp_planes::now_ms() / 3_600_000).unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let rows = sqlx::query("SELECT expires_hour FROM sessions").fetch_all(&mut g).await.unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        let hour: i64 = row.get("expires_hour");
        assert!(hour > now_hour && hour <= now_hour + 24 * 365 + 1, "{hour}");
    }
    // A Guichet started with another pepper refuses to start (it would
    // lose every account).
    let mut keys = qxp_planes::keys::GuichetKeys::load(&planes.key_dir, false).unwrap();
    keys.pepper = zeroize::Zeroizing::new([7; 32]);
    assert!(qxp_planes::guichet::Guichet::start(&planes.config, keys).await.is_err());
    drop(g);
    planes.cleanup().await;
}

/// Every account, new or old, gets the same free daily
/// quota (no age reduction); beyond it each token request costs a proof
/// of work, solved by the client without a hard cap; a burst guard per
/// account and minute answers `Quota` with a delay. The daily
/// counts live in the Guichet's memory only, never in the database, and a
/// restart forgets them (more generous, never stricter).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_quota_is_free_then_proof_of_work_with_a_burst_guard() {
    let planes = Planes::start(Options {
        free_tokens_per_day: 16,
        tokens_per_minute: 40,
        ..Options::default()
    })
    .await;
    let mut a = client(&planes);
    a.register("quota", "a long password", "Q").await.unwrap();
    let today = qxp_planes::today();
    let deposit = Context::Deposit.code();
    let mut g = planes.guichet_db().await;
    let account: i64 = sqlx::query("SELECT id FROM accounts").fetch_one(&mut g).await.unwrap().get("id");
    let held = |c: &Client| c.state().tokens.iter().filter(|t| t.context == deposit).count();
    let before = held(&a);
    let issued_before = planes.guichet.issued_tokens(account, deposit, today);
    assert_eq!(issued_before, u32::try_from(before).unwrap(), "the login refill is counted");
    // A brand-new account gets the free quota at once (no age reduction).
    assert_eq!(a.refill_tokens(Context::Deposit, today, 8).await.unwrap(), 8);
    // Beyond the free quota: proof of work, transparently, no cap. The
    // Guichet counts tokens beyond the quota only after a valid proof.
    let started = std::time::Instant::now();
    for _ in 0..2 {
        assert_eq!(a.refill_tokens(Context::Deposit, today, 8).await.unwrap(), 8);
    }
    assert_eq!(held(&a), before + 24);
    let issued = planes.guichet.issued_tokens(account, deposit, today);
    assert_eq!(issued, issued_before + 24);
    assert!(issued > 16, "{issued}");
    eprintln!("24 tokens beyond the free quota in {:?}", started.elapsed());
    // Burst guard: 40 per minute; a request beyond waits. At most 5
    // requests of 8 fit in a minute, so 12 attempts meet a refusal even
    // when the loop crosses one minute boundary (the window resets there).
    let mut refused = None;
    for _ in 0..12 {
        if let Err(e) = a.refill_tokens(Context::Deposit, today, 8).await {
            refused = Some(e);
            break;
        }
    }
    assert_eq!(refused, Some(remote(ErrorCode::Quota)), "burst guard");
    let issued = planes.guichet.issued_tokens(account, deposit, today);
    assert_eq!(issued, issued_before + u32::try_from(held(&a) - before).unwrap());

    // A restarted Guichet (same database and keys) starts from zero: the
    // same account is back within its free quota. A stop writes the
    // pending sessions first.
    planes.guichet.flush_account_writes().await.unwrap();
    let restarted = qxp_planes::guichet::Guichet::start(
        &planes.config,
        qxp_planes::keys::GuichetKeys::load(&planes.key_dir, false).unwrap(),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v2/guichet/rpc", listener.local_addr().unwrap());
    let router = qxp_planes::guichet::router(restarted.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut config = planes.client_config();
    config.guichet_url = url;
    let mut after = Client::new(config, NativePlatform::boxed(), Some(&a.export_state().unwrap())).unwrap();
    assert_eq!(after.refill_tokens(Context::Deposit, today, 8).await.unwrap(), 8);
    assert_eq!(restarted.issued_tokens(account, deposit, today), 8);
    planes.guichet.purge_quotas();
    assert_eq!(planes.guichet.issued_tokens(account, deposit, today), issued, "today is kept");
    assert_eq!(planes.guichet.untracked_token_counters(), 0);

    // No column of the Guichet holds a count or anything else per account
    // beyond the reviewed tables.
    let mut columns: Vec<String> = sqlx::query(
        "SELECT table_name::text AS t FROM information_schema.columns
         WHERE table_schema = 'guichet' AND column_name = 'account_id' ORDER BY 1",
    )
    .fetch_all(&mut g)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("t"))
    .collect();
    columns.dedup();
    assert_eq!(columns, ["account_badges", "opaque_records", "sessions"]);
    let quota_table: Option<String> = sqlx::query("SELECT to_regclass('guichet.token_quota')::text AS t")
        .fetch_one(&mut g)
        .await
        .unwrap()
        .get("t");
    assert_eq!(quota_table, None);
    drop(g);
    planes.cleanup().await;
}

/// An account without a login for 180 days is deleted with
/// everything attached; only the week of the last login is stored, and a
/// login (password or device session) moves it to the current week.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inactive_accounts_are_deleted_after_180_days_with_everything_attached() {
    use qxp_planes::guichet::{oldest_kept_week, week_of_day};
    let planes = Planes::start(Options::default()).await;
    let this_week = week_of_day(qxp_planes::today());

    // "old": badges, recovery words, a session and token counters.
    let mut old = client(&planes);
    old.register("old", "first long password", "Old").await.unwrap();
    let mut g = planes.guichet_db().await;
    sqlx::query("INSERT INTO badge_catalog (badge, kind) VALUES ('early', 2), ('tester', 2)").execute(&mut g).await.unwrap();
    sqlx::query("INSERT INTO account_badges (account_id, badge) SELECT id, b FROM accounts, unnest(ARRAY['early', 'tester']) AS b")
        .execute(&mut g)
        .await
        .unwrap();
    drop(g);
    let setup = old.recovery_generate().unwrap();
    old.recovery_confirm("first long password", &answers(&setup)).await.unwrap();
    assert!(session_works(&mut old).await);
    let mut kept = client(&planes);
    kept.register("kept", "a long password", "Kept").await.unwrap();
    assert!(session_works(&mut kept).await);
    let mut back = client(&planes);
    back.register("back", "a long password", "Back").await.unwrap();

    let mut g = planes.guichet_db().await;
    planes.guichet.flush_account_writes().await.unwrap();
    // Only a week is stored: an integer column, today's week for all.
    let weeks: Vec<i32> = sqlx::query("SELECT last_login_week FROM accounts")
        .fetch_all(&mut g)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("last_login_week"))
        .collect();
    assert_eq!(weeks, [this_week; 3]);
    let count = |table: &'static str| format!("SELECT count(*) AS n FROM {table}");
    for table in ["sessions", "opaque_records", "account_badges"] {
        let n: i64 = sqlx::query(sqlx::AssertSqlSafe(count(table))).fetch_one(&mut g).await.unwrap().get("n");
        assert!(n > 0, "{table} has rows before the purge");
    }

    // Every account inactive since the week before the oldest kept one.
    let keep_from = oldest_kept_week(this_week, 180);
    sqlx::query("UPDATE accounts SET last_login_week = $1")
        .bind(keep_from - 1)
        .execute(&mut g)
        .await
        .unwrap();
    // "kept" logs in again (a device session): back to this week.
    assert!(session_works(&mut kept).await);
    // "back" logs in with its password: also this week.
    let mut back_again = client(&planes);
    back_again.login("back", "a long password").await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let recent: i64 = sqlx::query("SELECT count(*) AS n FROM accounts WHERE last_login_week = $1")
        .bind(this_week)
        .fetch_one(&mut g)
        .await
        .unwrap()
        .get("n");
    assert_eq!(recent, 2);
    // An account exactly at the limit stays.
    sqlx::query("UPDATE accounts SET last_login_week = $1 WHERE last_login_week = $2 AND id = (SELECT min(id) FROM accounts WHERE last_login_week = $2)")
        .bind(keep_from)
        .bind(this_week)
        .execute(&mut g)
        .await
        .unwrap();

    assert_eq!(planes.guichet.purge_inactive_accounts().await.unwrap(), 1);
    // "old" is gone with everything attached; the two others remain.
    assert!(old.login("old", "first long password").await.is_err());
    assert!(!session_works(&mut old).await);
    let accounts: i64 = sqlx::query("SELECT count(*) AS n FROM accounts").fetch_one(&mut g).await.unwrap().get("n");
    assert_eq!(accounts, 2);
    for table in ["opaque_records", "account_badges"] {
        let n: i64 = sqlx::query(sqlx::AssertSqlSafe(count(table))).fetch_one(&mut g).await.unwrap().get("n");
        assert_eq!(n, 0, "{table}: only the deleted account had some");
    }
    let orphans: i64 = sqlx::query(
        "SELECT count(*) AS n FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id = s.account_id)",
    )
    .fetch_one(&mut g)
    .await
    .unwrap()
    .get("n");
    assert_eq!(orphans, 0);
    // The login of a deleted account is free again.
    let mut fresh = client(&planes);
    fresh.register("old", "a new long password", "Old").await.unwrap();
    assert!(planes.guichet.account_badges("old").await.unwrap().is_empty());
    assert_eq!(planes.guichet.purge_inactive_accounts().await.unwrap(), 0);
    drop(g);
    planes.cleanup().await;
}

async fn guichet_rpc(planes: &Planes) -> qxp_core::client::rpc::Rpc {
    use base64::Engine as _;
    let key = qxp_core::noise::StaticPublic::from_bytes(
        &base64::engine::general_purpose::STANDARD.decode(&planes.pinned.guichet_static).unwrap(),
    )
    .unwrap();
    qxp_core::client::rpc::Rpc::open(
        NativePlatform::boxed().as_ref(),
        &format!("{}/v2/guichet/rpc", planes.ws_base),
        qxp_wire::Plane::Guichet,
        &key,
    )
    .await
    .unwrap()
}

/// The hourly budget of new accounts was charged at
/// `RegisterStart`, so starts never finished (one proof of work each)
/// used it up and refused every real sign-up of the hour. It is charged
/// when an account is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registrations_never_finished_do_not_use_the_hourly_budget() {
    use qxp_core::proto::{account_reply, account_request, AccountReply, AccountRequest, RegisterStart};
    let planes = Planes::start(Options {
        registrations_per_hour: 2,
        ..Options::default()
    })
    .await;
    for i in 0..6 {
        let login = format!("squatter{i}");
        let mut rpc = guichet_rpc(&planes).await;
        let mut pow = Vec::new();
        let answer = loop {
            let body = qxp_core::proto::encode(&AccountRequest {
                req: Some(account_request::Req::RegisterStart(RegisterStart {
                    login: login.clone(),
                    registration_request: qxp_core::opaque::client_register_start(b"never finished").unwrap().0,
                    pow: pow.clone(),
                    invite: Vec::new(),
                })),
            });
            match rpc.call(qxp_wire::op::ACCOUNT, &body).await {
                Err(CoreError::PowRequired(bits)) if pow.is_empty() => {
                    let challenge = qxp_core::pow::challenge(qxp_core::pow::Purpose::Register, &rpc.handshake_hash(), &login);
                    pow = qxp_core::pow::solve(&challenge, bits).unwrap().to_vec();
                }
                other => break other.unwrap(),
            }
        };
        let reply: AccountReply = qxp_core::proto::decode(&answer.body).unwrap();
        assert!(matches!(reply.rep, Some(account_reply::Rep::RegistrationResponse(_))), "start {i}");
        rpc.close().await;
    }
    let mut g = planes.guichet_db().await;
    let charged: i64 = sqlx::query("SELECT coalesce(sum(count), 0)::bigint AS n FROM registrations")
        .fetch_one(&mut g)
        .await
        .unwrap()
        .get("n");
    assert_eq!(charged, 0, "nothing written, nothing charged");
    client(&planes).register("first", "a long password", "F").await.unwrap();
    client(&planes).register("second", "a long password", "S").await.unwrap();
    // The budget still holds for accounts actually written.
    assert_eq!(
        client(&planes).register("third", "a long password", "T").await.unwrap_err(),
        remote(ErrorCode::Quota)
    );
    let accounts: i64 = sqlx::query("SELECT count(*) AS n FROM accounts").fetch_one(&mut g).await.unwrap().get("n");
    assert_eq!(accounts, 2);
    drop(g);
    planes.cleanup().await;
}

/// The difficulty of a registration climbs as the hour's budget runs out:
/// one more bit each time the room left halves past the middle, on
/// top of one per doubling beyond 32.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_work_grows_steeply_near_the_hourly_budget() {
    let planes = Planes::start(Options {
        registration_pow_bits: 3,
        registrations_per_hour: 1_024,
        ..Options::default()
    })
    .await;
    let bits = |n| planes.guichet.registration_pow_bits(n);
    assert_eq!(bits(0), 3);
    assert_eq!(bits(31), 3);
    assert_eq!(bits(511), 3 + 4);
    assert_eq!(bits(512), 3 + 5 + 1);
    assert_eq!(bits(768), 3 + 5 + 2);
    assert_eq!(bits(1_008), 3 + 5 + 6);
    assert_eq!(bits(1_023), 3 + 5 + 10);
    assert_eq!(bits(1_024), qxp_core::pow::MAX_BITS);
    planes.cleanup().await;
}

/// A Guichet channel that proved the device session of `client`.
async fn session_channel(planes: &Planes, client: &Client) -> qxp_core::client::rpc::Rpc {
    let session = client.state().session.clone().unwrap();
    let mut rpc = guichet_rpc(planes).await;
    let key = qxp_core::sig::MlDsa44Key::from_seed(&session.seed);
    let message = qxp_core::client::account::session_proof_message(&rpc.handshake_hash());
    let body = qxp_core::proto::encode(&qxp_core::proto::SessionProof {
        session_id: session.id.to_vec(),
        signature: key.sign(&message, b"").unwrap().to_vec(),
    });
    assert_eq!(rpc.call(qxp_wire::op::SESSION_PROOF, &body).await.unwrap().op, qxp_wire::op::SESSION_REPLY);
    rpc
}

async fn request_tokens(rpc: &mut qxp_core::client::rpc::Rpc, day: u32, requests: &[Vec<u8>], pow: &[u8]) -> Result<(), CoreError> {
    let body = qxp_core::proto::encode(&qxp_core::proto::TokensRequest {
        context: u32::from(Context::Deposit.code()),
        day,
        requests: requests.to_vec(),
        pow: pow.to_vec(),
    });
    let answer = rpc.call(qxp_wire::op::TOKENS_REQ, &body).await?;
    assert_eq!(answer.op, qxp_wire::op::TOKENS);
    Ok(())
}

/// Past the free quota every token request carrying a
/// proof of work cost the Guichet an Argon2id evaluation, as many per
/// channel as requests. Now a channel gets one wrong solution, and a
/// solution is checked once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_proofs_of_work_are_checked_once_and_one_failure_ends_the_channel_checks() {
    let planes = Planes::start(Options {
        free_tokens_per_day: 16,
        ..Options::default()
    })
    .await;
    let mut a = client(&planes);
    a.register("worker", "a long password", "W").await.unwrap();
    // Tomorrow's quota: the login refill only takes today's tokens.
    let day = qxp_planes::today() + 1;
    let mut g = planes.guichet_db().await;
    let spki: Vec<u8> = sqlx::query("SELECT spki FROM issuer_keys WHERE context = $1 AND day = $2 ORDER BY generation DESC LIMIT 1")
        .bind(i16::from(Context::Deposit.code()))
        .bind(i32::try_from(day).unwrap())
        .fetch_one(&mut g)
        .await
        .unwrap()
        .get("spki");
    drop(g);
    let public = qxp_core::tokens::public_key_from_spki(&spki).unwrap();
    let challenge = qxp_core::tokens::Challenge::new(&planes.config.issuer, &planes.config.origin, Context::Deposit, day).unwrap();
    let batch = |n: usize| -> Vec<Vec<u8>> {
        (0..n).map(|_| qxp_core::tokens::request(&public, &challenge).unwrap().0.to_vec()).collect()
    };
    let bits = qxp_planes::guichet::EXTRA_TOKENS_POW_BITS;

    let mut rpc = session_channel(&planes, &a).await;
    request_tokens(&mut rpc, day, &batch(16), &[]).await.unwrap();
    let extra = batch(8);
    let work = qxp_core::pow::tokens_challenge(&rpc.handshake_hash(), u32::from(Context::Deposit.code()), day, &extra);
    let wrong = (0u64..)
        .map(u64::to_be_bytes)
        .find(|n| !qxp_core::pow::verify(&work, bits, n))
        .unwrap();
    assert_eq!(request_tokens(&mut rpc, day, &extra, &wrong).await, Err(CoreError::PowRequired(bits)));
    // After a wrong solution the channel checks no other.
    let right = qxp_core::pow::solve(&work, bits).unwrap();
    assert_eq!(request_tokens(&mut rpc, day, &extra, &right).await, Err(CoreError::PowRequired(bits)));
    rpc.close().await;

    // A new channel: a right solution passes once; the same request and
    // solution again are not checked a second time.
    let mut rpc = session_channel(&planes, &a).await;
    let work = qxp_core::pow::tokens_challenge(&rpc.handshake_hash(), u32::from(Context::Deposit.code()), day, &extra);
    let right = qxp_core::pow::solve(&work, bits).unwrap();
    request_tokens(&mut rpc, day, &extra, &right).await.unwrap();
    assert_eq!(request_tokens(&mut rpc, day, &extra, &right).await, Err(CoreError::PowRequired(bits)));
    // A fresh request with its own solution still passes on this channel.
    let fresh = batch(8);
    let work = qxp_core::pow::tokens_challenge(&rpc.handshake_hash(), u32::from(Context::Deposit.code()), day, &fresh);
    request_tokens(&mut rpc, day, &fresh, &qxp_core::pow::solve(&work, bits).unwrap()).await.unwrap();
    rpc.close().await;
    planes.cleanup().await;
}

/// The household session: shared by two devices, rotated by
/// one; the copy the other kept is refused, and so is its own rotation
/// racing with the first. A rotation needs both signatures over this
/// channel, a new key, and a session that exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn household_session_rotation_refuses_the_old_key() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use qxp_core::client::account::session_rotate_message;
    use qxp_core::client::rpc::Rpc;
    use qxp_core::noise::StaticPublic;
    use qxp_core::proto;
    use qxp_core::sig::MlDsa44Key;
    use qxp_wire::{op, Plane};

    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("household", "household long password", "Inès").await.unwrap();
    let mut laptop = client(&planes);
    laptop.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    assert!(session_works(&mut laptop).await);
    let stolen = phone.household_session().unwrap();

    // Hostile rotations on a raw channel leave the session as it was.
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let mut g = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap();
    let session = phone.state().session.clone().unwrap();
    let old = MlDsa44Key::from_seed(&session.seed);
    let new = MlDsa44Key::generate().unwrap();
    let rotate = |id: &[u8], new_key: &[u8], old_key: &MlDsa44Key, new_signer: &MlDsa44Key, hh: &[u8; 32]| {
        let message = session_rotate_message(hh, id, new_key);
        proto::encode(&proto::SessionRotate {
            session_id: id.to_vec(),
            new_public_key: new_key.to_vec(),
            old_signature: old_key.sign(&message, b"").unwrap().to_vec(),
            new_signature: new_signer.sign(&message, b"").unwrap().to_vec(),
        })
    };
    let hh = g.handshake_hash();
    let other = MlDsa44Key::generate().unwrap();
    for (body, code) in [
        (rotate(&session.id, &new.public(), &other, &new, &hh), ErrorCode::Unauthorized),
        (rotate(&session.id, &new.public(), &old, &other, &hh), ErrorCode::Unauthorized),
        (rotate(&session.id, &new.public(), &old, &new, &[7; 32]), ErrorCode::Unauthorized),
        (rotate(&[9; 16], &new.public(), &old, &new, &hh), ErrorCode::Unauthorized),
        (rotate(&session.id, &old.public(), &old, &old, &hh), ErrorCode::Invalid),
        (rotate(&session.id[..15], &new.public(), &old, &new, &hh), ErrorCode::Invalid),
        (rotate(&session.id, &new.public()[..100], &old, &new, &hh), ErrorCode::Invalid),
        (vec![0xff; 40], ErrorCode::Invalid),
    ] {
        assert_eq!(g.call(op::SESSION_ROTATE, &body).await.unwrap_err(), remote(code));
    }
    g.close().await;
    assert!(session_works(&mut laptop).await);

    // The phone rotates; the laptop's copy and a racing rotation from it
    // are refused; the phone's new session works.
    phone.rotate_household_session().await.unwrap();
    assert!(session_works(&mut phone).await);
    assert!(!session_works(&mut laptop).await);
    laptop.adopt_household_session(&stolen).await.unwrap();
    assert_eq!(laptop.rotate_household_session().await.unwrap_err(), CoreError::NotLoggedIn);
    let mut g = planes.guichet_db().await;
    let sessions: i64 = sqlx::query("SELECT count(*) AS n FROM sessions").fetch_one(&mut g).await.unwrap().get("n");
    assert_eq!(sessions, 1);
    planes.cleanup().await;
}

/// Sessions in the database, the pending ones of this window written first.
async fn sessions(planes: &Planes) -> i64 {
    planes.guichet.flush_account_writes().await.unwrap();
    let mut g = planes.guichet_db().await;
    sqlx::query("SELECT count(*) AS n FROM sessions").fetch_one(&mut g).await.unwrap().get("n")
}

/// Read receipts are on in a new account, on the device that created it. A
/// device that signs in cannot know the choice made elsewhere: off, until
/// the user turns them on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_receipts_start_off_where_the_account_was_not_created() {
    let receipts = |c: &Client| c.settings().read_receipts;
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("receipts", "receipts long password", "Inès").await.unwrap();
    assert!(receipts(&phone), "created here");
    phone.login("Receipts", "receipts long password").await.unwrap();
    assert!(receipts(&phone), "the same account signs in again");

    let mut laptop = client(&planes);
    laptop.login("receipts", "receipts long password").await.unwrap();
    assert!(!receipts(&laptop), "a new device");
    let mut chosen = laptop.settings();
    chosen.read_receipts = true;
    laptop.set_settings(chosen);
    laptop.login("receipts", "receipts long password").await.unwrap();
    assert!(receipts(&laptop), "turned on here: a later sign-in keeps it");
    planes.cleanup().await;
}

/// A sign-in or a recovery on another device cannot know that the account
/// was on the Maximum profile: the device starts on it, typing and receipts
/// off, until the user chooses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_signs_in_starts_on_the_maximum_profile() {
    use qxp_core::model::{PrivacyProfile, Settings};
    let maximum = Settings::of_profile(PrivacyProfile::Maximum);
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("strict", "strict long password", "Inès").await.unwrap();
    let setup = phone.recovery_generate().unwrap();
    phone.recovery_confirm("strict long password", &answers(&setup)).await.unwrap();
    let words = setup.words.join(" ");

    let mut laptop = client(&planes);
    laptop.login("strict", "strict long password").await.unwrap();
    assert_eq!(laptop.settings(), maximum, "signed in");
    let mut fresh = client(&planes);
    fresh.recover("strict", &words, "another long password").await.unwrap();
    assert_eq!(fresh.settings(), maximum, "recovered");

    // Both ask, again after a restart, until the answer.
    assert!(!phone.profile_choice_due(), "created here");
    assert!(laptop.profile_choice_due() && fresh.profile_choice_due());
    let state = fresh.export_state().unwrap();
    let mut fresh = Client::new(planes.client_config(), NativePlatform::boxed(), Some(&state)).unwrap();
    assert!(fresh.profile_choice_due(), "closed before the answer");
    fresh.apply_privacy_profile(PrivacyProfile::Standard);
    assert!(!fresh.profile_choice_due());
    planes.cleanup().await;
}

/// A recovery on a device in use keeps its settings and asks nothing;
/// with the question still open, it stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_on_a_device_in_use_keeps_its_settings() {
    use qxp_core::model::{ExpiryTimer, PrivacyProfile, Settings};
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("inuse", "in use long password", "Inès").await.unwrap();
    let setup = phone.recovery_generate().unwrap();
    phone.recovery_confirm("in use long password", &answers(&setup)).await.unwrap();
    let words = setup.words.join(" ");
    let own = Settings { read_receipts: false, default_timer: ExpiryTimer::Week1, ..phone.settings() };
    phone.set_settings(own);
    phone.recover("InUse", &words, "a second long password").await.unwrap();
    assert_eq!((phone.settings(), phone.profile_choice_due()), (own, false));

    let mut laptop = client(&planes);
    laptop.login("inuse", "a second long password").await.unwrap();
    laptop.recover("inuse", &words, "a third long password").await.unwrap();
    assert_eq!((laptop.settings(), laptop.profile_choice_due()), (Settings::of_profile(PrivacyProfile::Maximum), true));
    planes.cleanup().await;
}

/// A recovery that stops half-way, signed in but the new password not set,
/// leaves the device on the Maximum profile too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_cut_half_way_leaves_the_maximum_profile() {
    use qxp_core::model::{PrivacyProfile, Settings};
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("strict", "strict long password", "Inès").await.unwrap();
    let setup = phone.recovery_generate().unwrap();
    phone.recovery_confirm("strict long password", &answers(&setup)).await.unwrap();
    let words = setup.words.join(" ");

    // The network ends after the message that signs in: one more allowed
    // each time, until the login is saved.
    let mut half = None;
    for sends in 0..100 {
        let meter = common::FeedMeter::default();
        *meter.lock().unwrap() = common::MeterData { all_planes: true, sends_left: Some(sends), ..Default::default() };
        let mut cut = Client::new(planes.client_config(), NativePlatform::metered(meter, None), None).unwrap();
        let done = cut.recover("strict", &words, "a third long password").await;
        if cut.state().login.is_some() {
            assert!(done.is_err(), "the new password was not sent");
            half = Some(cut);
            break;
        }
    }
    let half = half.unwrap();
    assert_eq!(half.settings(), Settings::of_profile(PrivacyProfile::Maximum));
    assert!(half.profile_choice_due(), "what was chosen is not known: ask");
    planes.cleanup().await;
}

/// A device linked without a password: read receipts are off, then what the
/// account has once the link has carried its settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_takes_the_read_receipts_of_the_account() {
    use qxp_core::household::enrol::Urgency;
    let receipts = |c: &Client| c.settings().read_receipts;
    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("linked", "linked long password", "Inès").await.unwrap();
    let mut tablet = client(&planes);
    tablet.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    assert!(!receipts(&tablet), "linked, before the settings arrive");
    let transfer = phone.household_transfer("Pixel phone", Urgency::Now).await.unwrap();
    tablet.refill_tokens(Context::ObjectGet, qxp_planes::today(), 8).await.unwrap();
    tablet.household_import(&transfer).await.unwrap();
    assert!(receipts(&tablet), "the link carries the settings");
    assert!(!tablet.profile_choice_due(), "nothing left to ask");

    // Signed in, the user chose Maximum, then linked it: the phone's
    // settings turn nothing back on.
    let mut laptop = client(&planes);
    laptop.login("linked", "linked long password").await.unwrap();
    let chosen = laptop.apply_privacy_profile(qxp_core::model::PrivacyProfile::Maximum);
    let transfer = phone.household_transfer("Pixel phone", Urgency::Now).await.unwrap();
    laptop.refill_tokens(Context::ObjectGet, qxp_planes::today(), 8).await.unwrap();
    laptop.household_import(&transfer).await.unwrap();
    assert_eq!(laptop.settings(), chosen, "chosen on this device");

    // Linked without a password, one switch changed before the history
    // comes: it counts as chosen too.
    let mut watch = client(&planes);
    watch.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    let own = qxp_core::model::Settings { typing: true, ..watch.settings() };
    watch.set_settings(own);
    let transfer = phone.household_transfer("Pixel phone", Urgency::Now).await.unwrap();
    watch.refill_tokens(Context::ObjectGet, qxp_planes::today(), 8).await.unwrap();
    watch.household_import(&transfer).await.unwrap();
    assert_eq!(watch.settings(), own, "changed on this device");
    planes.cleanup().await;
}

/// A device that logged in on its own ends that session at the Guichet
/// when it takes the household's: the Guichet keeps one session for the
/// household, and the device's own key no longer works anywhere. Ending
/// needs the session's key over this channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_the_household_session_ends_the_device_own_session() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use qxp_core::client::account::session_end_message;
    use qxp_core::client::rpc::Rpc;
    use qxp_core::noise::StaticPublic;
    use qxp_core::proto;
    use qxp_core::sig::MlDsa44Key;
    use qxp_wire::{op, Plane};

    let planes = Planes::start(Options::default()).await;
    let mut phone = client(&planes);
    phone.register("household", "household long password", "Inès").await.unwrap();
    let mut laptop = client(&planes);
    laptop.login("household", "household long password").await.unwrap();
    let own = laptop.state().session.clone().unwrap();
    assert_eq!(sessions(&planes).await, 2);

    // Hostile ends on a raw channel: another key, another channel, an
    // unknown or malformed session; nothing is deleted.
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap();
    let mut g = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap();
    let hh = g.handshake_hash();
    let end = |id: &[u8], signer: &MlDsa44Key, hh: &[u8; 32]| {
        proto::encode(&proto::SessionEnd { session_id: id.to_vec(), signature: signer.sign(&session_end_message(hh, id), b"").unwrap().to_vec() })
    };
    let key_of_own = MlDsa44Key::from_seed(&own.seed);
    for (body, code) in [
        (end(&own.id, &MlDsa44Key::generate().unwrap(), &hh), ErrorCode::Unauthorized),
        (end(&own.id, &key_of_own, &[7; 32]), ErrorCode::Unauthorized),
        (end(&[9; 16], &key_of_own, &hh), ErrorCode::Unauthorized),
        (end(&own.id[..15], &key_of_own, &hh), ErrorCode::Invalid),
        (vec![0xff; 40], ErrorCode::Invalid),
    ] {
        assert_eq!(g.call(op::SESSION_END, &body).await.unwrap_err(), remote(code));
    }
    g.close().await;
    assert_eq!(sessions(&planes).await, 2);

    laptop.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    assert_eq!(sessions(&planes).await, 1);
    assert!(session_works(&mut laptop).await);
    assert!(session_works(&mut phone).await);
    // The laptop's own key is refused from now on.
    let mut g = Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/guichet/rpc", planes.ws_base), Plane::Guichet, &key)
        .await
        .unwrap();
    let proof = proto::encode(&proto::SessionProof {
        session_id: own.id.to_vec(),
        signature: key_of_own.sign(&qxp_core::client::account::session_proof_message(&g.handshake_hash()), b"").unwrap().to_vec(),
    });
    assert_eq!(g.call(op::SESSION_PROOF, &proof).await.unwrap_err(), remote(ErrorCode::Unauthorized));
    g.close().await;
    // Adopting the household session again ends nothing more.
    laptop.adopt_household_session(&phone.household_session().unwrap()).await.unwrap();
    assert_eq!(sessions(&planes).await, 1);
    planes.cleanup().await;
}

mod password {
    //! OPAQUE exchanges sent one message at a time.

    use qxp_core::client::rpc::Rpc;
    use qxp_core::opaque;
    use qxp_core::proto::{self, account_reply::Rep, account_request::Req};
    use qxp_core::CoreError;
    use qxp_wire::op;

    pub async fn account(rpc: &mut Rpc, req: Req) -> Result<Rep, CoreError> {
        let body = proto::encode(&proto::AccountRequest { req: Some(req) });
        let answer = rpc.call(op::ACCOUNT, &body).await?;
        Ok(proto::decode::<proto::AccountReply>(&answer.body).unwrap().rep.unwrap())
    }

    pub async fn status(rpc: &mut Rpc) -> Result<(), CoreError> {
        account(rpc, Req::Status(proto::StatusRequest {})).await.map(|_| ())
    }

    /// A login up to its last message, with the key of a new session.
    pub async fn login_started(rpc: &mut Rpc, login: &str, password: &str) -> Vec<u8> {
        let (ke1, state) = opaque::client_login_start(password.as_bytes()).unwrap();
        let start = proto::LoginStart { login: login.into(), ke1, pow: Vec::new() };
        let answer = rpc.call(op::OPAQUE_KE1, &proto::encode(&start)).await.unwrap();
        let ke2 = proto::decode::<proto::LoginResponse>(&answer.body).unwrap().ke2;
        let outcome = opaque::client_login_finish(state, password.as_bytes(), login, &ke2).unwrap();
        let public = qxp_core::sig::MlDsa44Key::generate().unwrap().public().to_vec();
        let binding_mac = qxp_core::client::account::binding_mac(&outcome.session_key, &rpc.handshake_hash(), &public).unwrap();
        proto::encode(&proto::LoginFinish { ke3: outcome.ke3, session_public_key: public, binding_mac })
    }

    pub async fn log_in(rpc: &mut Rpc, login: &str, password: &str) -> Result<(), CoreError> {
        let finish = login_started(rpc, login, password).await;
        rpc.call(op::OPAQUE_KE3, &finish).await.map(|_| ())
    }

    /// A new password (or recovery) record up to its last message.
    pub async fn record_started(rpc: &mut Rpc, login: &str, password: &str, recovery: bool) -> Result<Req, CoreError> {
        let (registration_request, state) = opaque::client_register_start(password.as_bytes()).unwrap();
        let req = if recovery {
            Req::RecoverySetup(proto::RecoverySetup { registration_request, replaces: 0 })
        } else {
            Req::ChangePassword(proto::ChangePassword { registration_request })
        };
        let Rep::RegistrationResponse(response) = account(rpc, req).await? else { panic!("another answer") };
        let (upload, _) = opaque::client_register_finish(state, password.as_bytes(), login, &response).unwrap();
        Ok(Req::RegisterFinish(proto::RegisterFinish { upload }))
    }
}

/// A password change ends what the old password opened: the channels where
/// it was proven, those of the sessions it revokes, the changes they had
/// under way, and a login that started before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_change_ends_open_channels_and_logins_under_way() {
    use password::{account, log_in, login_started, record_started, status};
    use qxp_core::proto::{account_request::Req, DeleteAccount};
    let planes = Planes::start(Options::default()).await;
    let refused = || remote(ErrorCode::Unauthorized);
    let mut owner = client(&planes);
    owner.register("owner", "the first password", "O").await.unwrap();
    // An intruder who knows the password: a device session and channels.
    let mut device = client(&planes);
    device.login("owner", "the first password").await.unwrap();
    let mut by_session = session_channel(&planes, &device).await;
    status(&mut by_session).await.unwrap();
    let mut open = Vec::new();
    for _ in 0..4 {
        let mut rpc = guichet_rpc(&planes).await;
        log_in(&mut rpc, "owner", "the first password").await.unwrap();
        status(&mut rpc).await.unwrap();
        open.push(rpc);
    }
    let password = record_started(&mut open[1], "owner", "taken over", false).await.unwrap();
    let recovery = record_started(&mut open[2], "owner", "taken over", true).await.unwrap();
    let mut late = guichet_rpc(&planes).await;
    let finish = login_started(&mut late, "owner", "the first password").await;

    owner.change_password("the first password", "the second password").await.unwrap();

    assert_eq!(late.call(qxp_wire::op::OPAQUE_KE3, &finish).await.unwrap_err(), refused(), "a login started before");
    assert_eq!(account(&mut open[1], password).await.unwrap_err(), refused(), "a password change under way");
    assert_eq!(account(&mut open[2], recovery).await.unwrap_err(), refused(), "new recovery words under way");
    assert_eq!(account(&mut open[3], Req::Delete(DeleteAccount {})).await.unwrap_err(), refused(), "deletion");
    assert!(record_started(&mut open[0], "owner", "taken over", false).await.is_err());
    let requests = vec![vec![0u8; qxp_core::tokens::TOKEN_REQUEST_LEN]];
    for rpc in open.iter_mut().chain([&mut by_session, &mut late]) {
        assert_eq!(status(rpc).await.unwrap_err(), refused());
        assert_eq!(request_tokens(rpc, qxp_planes::today(), &requests, &[]).await.unwrap_err(), refused());
    }
    assert!(!session_works(&mut device).await);
    // The owner's device keeps the session it opened with the change, and
    // the new password works, also for two changes on one channel.
    assert!(session_works(&mut owner).await);
    let mut rpc = guichet_rpc(&planes).await;
    log_in(&mut rpc, "owner", "the second password").await.unwrap();
    for next in ["the third password", "the fourth password"] {
        let finish = record_started(&mut rpc, "owner", next, false).await.unwrap();
        account(&mut rpc, finish).await.unwrap();
        status(&mut rpc).await.unwrap();
    }
    client(&planes).login("owner", "the fourth password").await.unwrap();
    planes.cleanup().await;
}

/// Everything the old password opened ends, each checked alone on an
/// account of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_thing_the_old_password_opened_ends_with_it() {
    use password::{account, log_in, login_started, record_started, status};
    use qxp_core::proto::{account_request::Req, DeleteAccount};
    let planes = Planes::start(Options::default()).await;
    let mut still_open = Vec::new();
    for (n, what) in ["login under way", "password change under way", "recovery words under way", "new password change", "deletion", "status", "tokens", "status by session", "tokens by session"].into_iter().enumerate() {
        let name = format!("owner{n}");
        let mut owner = client(&planes);
        owner.register(&name, "the first password", "O").await.unwrap();
        let mut rpc = if what.ends_with("by session") {
            let mut device = client(&planes);
            device.login(&name, "the first password").await.unwrap();
            session_channel(&planes, &device).await
        } else {
            guichet_rpc(&planes).await
        };
        let mut finish = Vec::new();
        let mut record = None;
        match what {
            "login under way" => finish = login_started(&mut rpc, &name, "the first password").await,
            "status by session" | "tokens by session" => status(&mut rpc).await.unwrap(),
            _ => log_in(&mut rpc, &name, "the first password").await.unwrap(),
        }
        if what.ends_with("change under way") || what == "recovery words under way" {
            record = Some(record_started(&mut rpc, &name, "taken over", what == "recovery words under way").await.unwrap());
        }
        owner.change_password("the first password", "the second password").await.unwrap();
        let requests = vec![vec![0u8; qxp_core::tokens::TOKEN_REQUEST_LEN]];
        let answer = match what {
            "login under way" => rpc.call(qxp_wire::op::OPAQUE_KE3, &finish).await.map(|_| ()),
            "new password change" => record_started(&mut rpc, &name, "taken over", false).await.map(|_| ()),
            "deletion" => account(&mut rpc, Req::Delete(DeleteAccount {})).await.map(|_| ()),
            "status" | "status by session" => status(&mut rpc).await,
            "tokens" | "tokens by session" => request_tokens(&mut rpc, qxp_planes::today(), &requests, &[]).await.map(|_| ()),
            _ => account(&mut rpc, record.unwrap()).await.map(|_| ()),
        };
        if answer != Err(remote(ErrorCode::Unauthorized)) {
            still_open.push(format!("{what}: {answer:?}"));
        }
    }
    assert!(still_open.is_empty(), "{still_open:#?}");
    planes.cleanup().await;
}

/// The stored purge clock of a server that last ran on `last`.
async fn last_ran(g: &mut sqlx::PgConnection, last: u32) {
    sqlx::query("UPDATE guichet_meta SET value = $1 WHERE name = 'purge-clock'")
        .bind([last, last, 0, last, 0].iter().flat_map(|d| d.to_be_bytes()).collect::<Vec<u8>>())
        .execute(g)
        .await
        .unwrap();
}

async fn trusted_day(g: &mut sqlx::PgConnection) -> u32 {
    let stored: Vec<u8> = sqlx::query("SELECT value FROM guichet_meta WHERE name = 'purge-clock'").fetch_one(g).await.unwrap().get("value");
    u32::from_be_bytes(stored[..4].try_into().unwrap())
}

async fn restarted(planes: &Planes) -> std::sync::Arc<qxp_planes::guichet::Guichet> {
    qxp_planes::guichet::Guichet::start(&planes.config, qxp_planes::keys::GuichetKeys::load(&planes.key_dir, false).unwrap()).await.unwrap()
}

/// A server whose last run was long ago by its clock deletes no account at
/// once, whatever it stored; one that ran yesterday purges as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_date_deletes_no_account() {
    let planes = Planes::start(Options::default()).await;
    client(&planes).register("idle", "a long password", "I").await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let mut g = planes.guichet_db().await;
    // Idle for 52 weeks by today's date, for none by the date before.
    sqlx::query("UPDATE accounts SET last_login_week = last_login_week - 52").execute(&mut g).await.unwrap();
    for (ago, deleted) in [(365u32, 0), (1, 1)] {
        let last = qxp_planes::today() - ago;
        last_ran(&mut g, last).await;
        assert_eq!(restarted(&planes).await.purge_inactive_accounts().await.unwrap(), deleted, "{ago} days after the last run");
        let trusted = if ago == 1 { qxp_planes::today() } else { last };
        assert_eq!(trusted_day(&mut g).await, trusted, "kept for the next start");
    }
    drop(g);
    planes.cleanup().await;
}

/// Without a stored clock (the first start of this version) the last run
/// is read off the issuer keys, which are made two days ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_start_knows_the_day_of_the_last_run() {
    let planes = Planes::start(Options::default()).await;
    let mut g = planes.guichet_db().await;
    sqlx::query("DELETE FROM guichet_meta WHERE name = 'purge-clock'").execute(&mut g).await.unwrap();
    restarted(&planes).await;
    assert_eq!(trusted_day(&mut g).await, qxp_planes::today());
    drop(g);
    planes.cleanup().await;
}

/// The operator sees the date and what goes, and the purges of the
/// running server follow the date only after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operator_confirms_a_date_far_ahead() {
    use qxp_planes::confirm_date::run;
    let planes = Planes::start(Options::default()).await;
    client(&planes).register("idle", "a long password", "I").await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let mut g = planes.guichet_db().await;
    let shown = qxp_planes::channel_admin::date_of_day(qxp_planes::today());
    assert!(run(&planes.config, None).await.unwrap().contains("nothing to confirm"));
    sqlx::query("UPDATE accounts SET last_login_week = last_login_week - 52").execute(&mut g).await.unwrap();
    let last = qxp_planes::today() - 200;
    last_ran(&mut g, last).await;
    let server = restarted(&planes).await;

    let said = run(&planes.config, None).await.unwrap();
    assert!(said.contains(&shown) && said.contains("  1 accounts") && said.contains(&format!("--date {shown}")), "{said}");
    assert!(run(&planes.config, Some("2001-01-01")).await.is_err(), "another date than the server's");
    server.save_purge_clock().await.unwrap();
    assert_eq!(server.purge_inactive_accounts().await.unwrap(), 0, "nothing was confirmed");
    assert_eq!(trusted_day(&mut g).await, last);

    assert!(run(&planes.config, Some(&shown)).await.unwrap().contains("Confirmed"));
    server.save_purge_clock().await.unwrap();
    assert_eq!(server.purge_inactive_accounts().await.unwrap(), 1);
    assert_eq!(trusted_day(&mut g).await, qxp_planes::today(), "the server keeps the word of the operator");
    drop(g);
    planes.cleanup().await;
}

/// Run before the first start of this version, there is no row yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_date_confirmed_before_the_first_start_is_stored() {
    let planes = Planes::start(Options::default()).await;
    let mut g = planes.guichet_db().await;
    sqlx::query("DELETE FROM guichet_meta WHERE name = 'purge-clock'").execute(&mut g).await.unwrap();
    sqlx::query("UPDATE issuer_keys SET day = day - 200").execute(&mut g).await.unwrap();
    let shown = qxp_planes::channel_admin::date_of_day(qxp_planes::today());
    assert!(qxp_planes::confirm_date::run(&planes.config, Some(&shown)).await.unwrap().contains("Confirmed"));
    assert_eq!(trusted_day(&mut g).await, qxp_planes::today());
    drop(g);
    planes.cleanup().await;
}

/// An account made or used while the date is set back is not long unused
/// once the date is right again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_used_under_an_old_date_is_kept() {
    let planes = Planes::start(Options::default()).await;
    let mut used = client(&planes);
    used.register("used", "a long password", "U").await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    // The server ran for 400 days more, then the date was set back.
    let now = qxp_planes::now_ms();
    for day in 1..=400 {
        planes.guichet.purge_clock.time(now + day * 86_400_000);
    }
    client(&planes).register("new", "a long password", "N").await.unwrap();
    client(&planes).login("used", "a long password").await.unwrap();
    planes.guichet.flush_account_writes().await.unwrap();
    let mut g = planes.guichet_db().await;
    let weeks: Vec<i32> = sqlx::query_scalar("SELECT last_login_week FROM accounts").fetch_all(&mut g).await.unwrap();
    let true_week = qxp_planes::guichet::week_of_day(qxp_planes::today() + 400);
    assert_eq!(weeks, [true_week, true_week]);
    drop(g);
    planes.cleanup().await;
}

/// With the date set back, tokens spent under the later date could be spent
/// again when their day comes: the keys of these days are replaced, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_date_set_back_replaces_the_token_keys_once() {
    let planes = Planes::start(Options::default()).await;
    let mut g = planes.guichet_db().await;
    let generations = "SELECT DISTINCT max(generation) FROM issuer_keys GROUP BY context, day";
    planes.guichet.ensure_issuer_keys().await.unwrap();
    assert_eq!(sqlx::query_scalar::<_, i16>(generations).fetch_all(&mut g).await.unwrap(), [0]);
    let now = qxp_planes::now_ms();
    for day in 1..=30 {
        planes.guichet.purge_clock.time(now + day * 86_400_000);
    }
    for _ in 0..2 {
        planes.guichet.ensure_issuer_keys().await.unwrap();
        assert_eq!(sqlx::query_scalar::<_, i16>(generations).fetch_all(&mut g).await.unwrap(), [1]);
    }
    let unpublished: i64 = sqlx::query_scalar("SELECT count(*) FROM issuer_keys WHERE NOT published").fetch_one(&mut g).await.unwrap();
    assert_eq!(unpublished, 0);
    drop(g);
    planes.cleanup().await;
}

/// A network that goes after `left` more frames sent: the last one reaches
/// the server, its answer never comes back.
struct CountedCut {
    inner: Box<dyn Platform>,
    left: Arc<AtomicU32>,
}

struct CountedSocket {
    inner: Box<dyn Socket>,
    left: Arc<AtomicU32>,
}

#[async_trait(?Send)]
impl Socket for CountedSocket {
    async fn send(&mut self, frame: Vec<u8>) -> qxp_core::Result<()> {
        if self.left.load(Ordering::SeqCst) == 0 {
            return Err(CoreError::Network("cut"));
        }
        self.inner.send(frame).await?;
        self.left.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
    async fn recv(&mut self, timeout_ms: u64) -> qxp_core::Result<Option<Vec<u8>>> {
        let answer = self.inner.recv(timeout_ms).await;
        if self.left.load(Ordering::SeqCst) == 0 { Err(CoreError::Network("cut")) } else { answer }
    }
    async fn close(&mut self) {
        self.inner.close().await;
    }
}

#[async_trait(?Send)]
impl Platform for CountedCut {
    async fn connect(&self, url: &str) -> qxp_core::Result<Box<dyn Socket>> {
        Ok(Box::new(CountedSocket { inner: self.inner.connect(url).await?, left: self.left.clone() }))
    }
    async fn http_get(&self, url: &str) -> qxp_core::Result<Vec<u8>> {
        self.inner.http_get(url).await
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }
}

/// A sign-up cut after each of its frames in turn. Whatever was lost, the
/// account ends with the name that was typed and asks for its recovery words.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_up_cut_anywhere_keeps_the_name_and_asks_for_the_words() {
    let planes = Planes::start(Options::default()).await;
    client(&planes).register("other", "other long password", "Other").await.unwrap();
    let (mut existed, mut ended, mut wrong) = (0, 0, Vec::new());
    for n in 1.. {
        let left = Arc::new(AtomicU32::new(n));
        let platform = CountedCut { inner: NativePlatform::boxed(), left: left.clone() };
        let mut c = Client::new(planes.client_config(), Box::new(platform), None).unwrap();
        let (login, password) = (format!("cut{n}"), "a long password");
        let signed_up = c.register(&login, password, "Inès").await;
        let whole = left.swap(u32::MAX, Ordering::SeqCst) > 0;
        if signed_up.is_ok() {
            ended += 1;
        } else {
            assert!(!c.recovery_required());
            // What a person does next: log in if the account is there, else sign up again.
            if c.login(&login, password).await.is_ok() {
                existed += 1;
            } else {
                c.register(&login, password, "Inès").await.unwrap();
            }
        }
        if (c.state().display_name.as_str(), c.recovery_required()) != ("Inès", true) {
            wrong.push((n, signed_up.is_ok(), c.state().display_name.clone(), c.recovery_required()));
        }
        if whole {
            break;
        }
    }
    assert_eq!(wrong, []);
    // Both kinds were met: refused with the account made, and accepted with a later answer lost.
    assert!(existed > 0 && ended > 1, "{existed} {ended}");

    // The name is for the account it was typed for, not for another one opened next.
    let left = Arc::new(AtomicU32::new(3));
    let platform = CountedCut { inner: NativePlatform::boxed(), left: left.clone() };
    let mut c = Client::new(planes.client_config(), Box::new(platform), None).unwrap();
    assert!(c.register("someone", "a long password", "Inès").await.is_err());
    left.store(u32::MAX, Ordering::SeqCst);
    c.login("other", "other long password").await.unwrap();
    assert_eq!(c.state().display_name, "");
    planes.cleanup().await;
}
