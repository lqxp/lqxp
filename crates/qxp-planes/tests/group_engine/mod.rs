//! Group engine driven device by device through the real Poste: one
//! writer and one reader account carry the deposits and bundles of every
//! simulated device. Shared by the group tests (`#[path]` module, so other
//! test binaries do not compile it).

#![allow(dead_code)]

use std::time::{Duration, Instant};

use crate::common::{NativePlatform, Options, Planes};
use qxp_core::bundle::{self, BundleKind, Carried, ReplicaCount, SealedBundle};
use qxp_core::client::feedconn::{FeedConn, FeedStatus};
use qxp_core::client::Client;
use qxp_core::feed::VerifiedItem;
use qxp_core::group::{member_of, GroupDevice, HandshakeOut, LabelAt, Received, SealedHandshake};
use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use qxp_core::household::group::{DeviceLeaf, LeafKey};
use qxp_core::kdf;
use qxp_core::label::{EpochKeys, SlotParams};
use qxp_core::mls::Provider;
use qxp_core::model::{AppContent, GroupKind, Label, MemberRef, SentId, Text, TextFormat};
use qxp_core::seams::OutgoingDeposit;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;

pub const REPLICAS: ReplicaCount = ReplicaCount::STANDARD_MAX;
/// Worker threads for the per-device MLS work (each device is independent).
pub const THREADS: usize = 6;

/// Members above which an epoch's labels are of the large class (the
/// Poste's default configuration).
pub const LARGE: usize = 32;

/// Slot parameters of the Poste under test, set when the network starts.
static SLOTS: std::sync::OnceLock<SlotParams> = std::sync::OnceLock::new();

/// Where a deposit made now is sealed.
pub fn at() -> LabelAt<'static> {
    let params = SLOTS.get().expect("slot parameters set by Net::start");
    LabelAt { params, slot: qxp_core::label::slot_index(qxp_planes::now_ms(), params.slot_ms()), accepts: 1 }
}

pub fn now() -> u64 {
    qxp_planes::now_ms()
}

pub fn msg_id() -> SentId {
    SentId::from_bytes(kdf::random().unwrap())
}

pub fn text(body: &str) -> AppContent {
    AppContent::Text(Text { body: body.into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false, flags: Default::default() })
}

pub struct Dev {
    pub provider: Provider,
    pub group: Option<GroupDevice>,
    pub leaf: Option<DeviceLeaf>,
    pub signature_public: Vec<u8>,
    pub identity: Vec<u8>,
    pub member: MemberRef,
}

impl Dev {
    pub fn g(&mut self) -> &mut GroupDevice {
        self.group.as_mut().unwrap()
    }

    pub fn active(&self) -> bool {
        self.group.as_ref().is_some_and(|g| !g.is_removed())
    }

    /// The name this device's member chose for the group (in its leaf).
    pub fn name(&self) -> String {
        format!("member name {:02x?}", &self.member.0.as_bytes()[..6])
    }

    pub fn key_package(&self) -> Vec<u8> {
        GroupDevice::key_package(&self.provider, self.leaf.as_ref().unwrap(), &self.name()).unwrap()
    }

    pub fn watches(&self, label: &Label) -> bool {
        self.group.as_ref().unwrap().watches(label, now())
    }

    pub fn encrypt(&mut self, content: &AppContent) -> OutgoingDeposit {
        self.group.as_mut().unwrap().encrypt(&self.provider, content, msg_id(), now(), at()).unwrap()
    }
}

/// Runs `f` on every device, spread over [`THREADS`] threads.
pub fn par_each(devs: &mut [Dev], f: impl Fn(usize, &mut Dev) + Sync) {
    let per = devs.len().div_ceil(THREADS).max(1);
    tokio::task::block_in_place(|| {
        std::thread::scope(|s| {
            for (c, chunk) in devs.chunks_mut(per).enumerate() {
                let f = &f;
                s.spawn(move || {
                    for (i, dev) in chunk.iter_mut().enumerate() {
                        f(c * per + i, dev);
                    }
                });
            }
        });
    });
}

/// `per_member[i]` devices for member `i`, each with its own certificate
/// for `group_id` signed by the member's contact key.
pub fn devices(group_id: [u8; 32], per_member: &[usize]) -> Vec<Dev> {
    let today = qxp_planes::today();
    let mut keys: Vec<Option<IdentityKey>> = per_member.iter().map(|_| None).collect();
    tokio::task::block_in_place(|| {
        std::thread::scope(|s| {
            for chunk in keys.chunks_mut(per_member.len().div_ceil(THREADS).max(1)) {
                s.spawn(move || chunk.iter_mut().for_each(|k| *k = Some(IdentityKey::generate().unwrap())));
            }
        });
    });
    let keys: Vec<IdentityKey> = keys.into_iter().map(Option::unwrap).collect();
    let mut devs: Vec<Dev> = per_member
        .iter()
        .enumerate()
        .flat_map(|(m, &n)| std::iter::repeat_n(m, n))
        .map(|m| Dev {
            provider: Provider::default(),
            group: None,
            leaf: None,
            signature_public: Vec::new(),
            identity: Vec::new(),
            member: member_of(&keys[m].public()),
        })
        .collect();
    let owner: Vec<usize> = per_member.iter().enumerate().flat_map(|(m, &n)| std::iter::repeat_n(m, n)).collect();
    let keys = &keys;
    let owner = &owner;
    par_each(&mut devs, |i, dev| {
        let ck = &keys[owner[i]];
        let key = LeafKey::generate().unwrap();
        let cert = DeviceConvCert::issue(ck, group_id, key.public(), DeviceRole::Authority, today).unwrap();
        dev.signature_public = key.public().to_vec();
        dev.identity = member_credential(&ck.public(), &cert);
        dev.leaf = Some(key.certify(dev.identity.clone()));
    });
    devs
}

/// The transport: one client that writes (deposits, chunks) and one that
/// reads (feed, chunks) for every simulated device.
pub struct Net {
    pub writer: Client,
    pub reader: Client,
    pub feed: FeedConn,
}

pub async fn account(planes: &Planes, login: &str) -> Client {
    let mut c = Client::new(planes.client_config(), NativePlatform::boxed(), None).unwrap();
    c.register(login, "a long enough password", login).await.unwrap();
    c
}

/// Keeps at least `n` (at most 480) tokens of `context` in the wallet.
/// One Guichet connection serves a few operations only, so a refill asks
/// 128 tokens (four requests) at a time.
pub async fn ensure(client: &mut Client, context: Context, n: usize) {
    assert!(n <= 480);
    while client.token_count(context) < n {
        client.refill_tokens(context, qxp_planes::today(), 128).await.unwrap();
    }
}

impl Net {
    pub async fn start(planes: &Planes) -> Self {
        SLOTS.get_or_init(|| planes.client_config().slot_params().unwrap());
        let writer = account(planes, "writer").await;
        let mut reader = account(planes, "reader").await;
        let feed = reader.connect_feed().await.unwrap();
        Self { writer, reader, feed }
    }

    pub async fn deposit(&mut self, deposit: &OutgoingDeposit) -> u64 {
        ensure(&mut self.writer, Context::Deposit, 1).await;
        self.writer.deposit_group(deposit).await.unwrap()
    }

    pub async fn upload(&mut self, sealed: &SealedBundle) {
        ensure(&mut self.writer, Context::ObjectPut, sealed.chunks.len().min(400)).await;
        for part in sealed.chunks.chunks(400) {
            ensure(&mut self.writer, Context::ObjectPut, part.len()).await;
            for chunk in part {
                qxp_core::seams::Poste::chunk_put(&mut self.writer, chunk, sealed.ttl_hours).await.unwrap();
            }
        }
    }

    pub async fn receive(&mut self, carried: &Carried, kind: BundleKind) -> Vec<u8> {
        let chunks = match carried {
            Carried::Chunked { manifest, .. } => usize::from(manifest.chunks.get()),
            Carried::Inline(_) => 0,
        };
        ensure(&mut self.reader, Context::ObjectGet, chunks).await;
        bundle::receive(&mut self.reader, carried, kind, now()).await.unwrap().to_vec()
    }

    /// Follows the feed, watching the epochs of `keys`, until an item under
    /// each of `labels` is verified.
    pub async fn items(&mut self, labels: &[Label], keys: &[EpochKeys]) -> Vec<VerifiedItem> {
        self.reader.watch_group_keys(keys);
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut got: Vec<VerifiedItem> = Vec::new();
        while !labels.iter().all(|l| got.iter().any(|i| i.label == *l.as_bytes())) {
            assert!(Instant::now() < deadline, "items not delivered; {:?}", self.reader.diagnostics());
            if self.reader.sync_feed(&mut self.feed, 200).await.unwrap() == FeedStatus::Reconnect {
                self.feed = self.reader.connect_feed().await.unwrap();
            }
            got.extend(self.reader.take_group_items());
        }
        got.retain(|i| labels.iter().any(|l| i.label == *l.as_bytes()));
        got
    }
}

/// Sizes of one group as built: `(devices, commit, Welcome, Welcome
/// chunks, Add proposals, tree, tree chunks)`.
pub type Built = (usize, usize, usize, usize, usize, usize, usize);

pub fn proposals_len(out: &HandshakeOut) -> usize {
    out.proposals.iter().map(Vec::len).sum()
}

/// Device 0 creates the group and adds every other device in one commit;
/// the joiners fetch their replica of the Welcome from the Poste.
pub async fn build(net: &mut Net, devs: &mut [Dev], group_id: [u8; 32]) -> Built {
    let today = qxp_planes::today();
    let leaf = devs[0].leaf.take().unwrap();
    let name = devs[0].name();
    devs[0].group = Some(GroupDevice::create(&devs[0].provider, leaf, group_id, GroupKind::Classic, &name, LARGE).unwrap());
    let kps: Vec<Vec<u8>> = devs[1..].iter().map(Dev::key_package).collect();
    let creator = &mut devs[0];
    let out = creator.group.as_mut().unwrap().commit(&creator.provider, &kps, &[], today).unwrap();
    // Nobody else is in the group yet: the commit takes effect at once.
    assert!(creator.group.as_mut().unwrap().seal_commit(&creator.provider, &out, msg_id(), REPLICAS, now(), at()).unwrap().is_none());
    creator.group.as_mut().unwrap().confirm_own_commit(&creator.provider, None, now()).unwrap();
    let welcome = out.welcome.as_ref().unwrap();
    let tree = creator.g().export_tree().unwrap();
    let (chunks, tree_chunks) = deliver_welcome(net, &mut devs[1..], &out, &tree).await;
    (devs.len(), out.commit.len(), welcome.len(), chunks, proposals_len(&out), tree.len(), tree_chunks)
}

/// Seals the Welcome of `out` and the tree of the epoch it opens, uploads
/// both, and joins each device of `joiners` (in the order of the commit's
/// KeyPackages) from its replicas. Returns the chunk counts.
pub async fn deliver_welcome(net: &mut Net, joiners: &mut [Dev], out: &HandshakeOut, tree: &[u8]) -> (usize, usize) {
    let today = qxp_planes::today();
    let (sealed, carried) = GroupDevice::seal_welcome(out.welcome.as_ref().unwrap(), out.joiners, REPLICAS, now()).unwrap();
    let (sealed_tree, tree_carried) = GroupDevice::seal_tree(tree, out.joiners, REPLICAS, now()).unwrap();
    net.upload(&sealed).await;
    net.upload(&sealed_tree).await;
    let mut fetched = Vec::new();
    for (w, t) in carried.iter().zip(&tree_carried) {
        fetched.push((net.receive(w, BundleKind::Welcome).await, net.receive(t, BundleKind::RatchetTree).await));
    }
    let fetched = &fetched;
    par_each(joiners, |i, dev| {
        let leaf = dev.leaf.take().unwrap();
        dev.group = Some(GroupDevice::join(&dev.provider, leaf, &fetched[i].0, &fetched[i].1, &qxp_core::group::snapshot::GroupSnapshot::default().encode(), today, LARGE).unwrap());
    });
    (usize::from(sealed.manifest.chunks.get()), usize::from(sealed_tree.manifest.chunks.get()))
}

/// Device `from` sends `content`; every other active device must watch
/// its label and read it from the feed. Returns the feed item.
pub async fn broadcast(net: &mut Net, devs: &mut [Dev], from: usize, content: &AppContent) -> VerifiedItem {
    let today = qxp_planes::today();
    let deposit = devs[from].encrypt(content);
    net.deposit(&deposit).await;
    let keys = devs[from].g().watched_keys(now());
    let item = net.items(&[deposit.label], &keys).await.remove(0);
    let sender = devs[from].member;
    let item_ref = &item;
    par_each(devs, |i, dev| {
        if i == from || !dev.active() {
            return;
        }
        let label = Label::from_bytes(item_ref.label);
        assert!(dev.watches(&label), "device {i} does not watch the label");
        let got = dev.group.as_mut().unwrap().receive(&dev.provider, &label, &item_ref.envelope[..], item_ref.seq, today, now()).unwrap();
        assert!(
            matches!(&got, Received::Content { sender: s, content: c, .. } if *s == sender && c == content)
                // A pin or another moderation event is applied, not shown.
                || matches!((&got, content), (Received::Moderated { actor, .. }, AppContent::GroupEvent(_)) if *actor == sender),
            "device {i}: {got:?}"
        );
    });
    item
}

/// Uploads both bundles of `sealed`, then deposits the proposals pointer
/// and the commit pointer in that order. Returns their feed items.
pub async fn send_handshake(net: &mut Net, sealed: &SealedHandshake, keys: &[EpochKeys]) -> (Option<VerifiedItem>, VerifiedItem) {
    let mut labels = Vec::new();
    if let Some((bundle, pointer)) = &sealed.proposals {
        net.upload(bundle).await;
        labels.push(pointer.label);
    }
    net.upload(&sealed.commit).await;
    if let Some((_, pointer)) = &sealed.proposals {
        net.deposit(pointer).await;
    }
    net.deposit(&sealed.pointer).await;
    labels.push(sealed.pointer.label);
    let mut items = net.items(&labels, keys).await;
    items.sort_by_key(|i| i.seq);
    let commit = items.pop().unwrap();
    (items.pop(), commit)
}

/// What one device fetched for a commit: the proposals it references (if
/// any) and the commit, with the committer's leaf.
pub type Fetched = Option<(u32, Option<Vec<u8>>, Vec<u8>)>;

/// Every other active device reads the pointers in feed order and fetches
/// its replicas.
pub async fn fetch_handshake(net: &mut Net, devs: &mut [Dev], from: usize, proposals: Option<&VerifiedItem>, commit: &VerifiedItem) -> Vec<Fetched> {
    let today = qxp_planes::today();
    let mut fetched: Vec<Fetched> = Vec::new();
    for (i, dev) in devs.iter_mut().enumerate() {
        if i == from || !dev.active() {
            fetched.push(None);
            continue;
        }
        let mut proposal_bytes = None;
        if let Some(item) = proposals {
            let label = Label::from_bytes(item.label);
            assert!(dev.watches(&label), "device {i} does not watch the proposals pointer");
            let got = dev.group.as_mut().unwrap().receive(&dev.provider, &label, &item.envelope[..], item.seq, today, now()).unwrap();
            let Received::Proposals { manifest, replica, .. } = got else { panic!("device {i}: {got:?}") };
            ensure(&mut net.reader, Context::ObjectGet, usize::from(manifest.chunks.get())).await;
            proposal_bytes = Some(bundle::download(&mut net.reader, &manifest, BundleKind::Proposals, replica, now()).await.unwrap().to_vec());
        }
        let label = Label::from_bytes(commit.label);
        assert!(dev.watches(&label), "device {i} does not watch the pointer");
        let got = dev.group.as_mut().unwrap().receive(&dev.provider, &label, &commit.envelope[..], commit.seq, today, now()).unwrap();
        let Received::Commit { committer_leaf, manifest, replica } = got else { panic!("device {i}: {got:?}") };
        ensure(&mut net.reader, Context::ObjectGet, usize::from(manifest.chunks.get())).await;
        let bytes = bundle::download(&mut net.reader, &manifest, BundleKind::Commit, replica, now()).await.unwrap();
        fetched.push(Some((committer_leaf, proposal_bytes, bytes.to_vec())));
    }
    fetched
}

/// Device `from` commits `adds` (devices not yet in the group) and
/// `removes`; the Add proposals and the commit go as bundles with a
/// pointer deposit each, every other member applies them from its
/// replica, the joiners join. Returns the commit, Welcome and proposals
/// sizes and the commit pointer's feed item.
pub async fn commit(net: &mut Net, devs: &mut [Dev], from: usize, adds: &[usize], removes: &[MemberRef]) -> (usize, usize, usize, VerifiedItem) {
    let today = qxp_planes::today();
    let kps: Vec<Vec<u8>> = adds.iter().map(|&i| devs[i].key_package()).collect();
    let d = &mut devs[from];
    let out = d.group.as_mut().unwrap().commit(&d.provider, &kps, removes, today).unwrap();
    send_out(net, devs, from, adds, out).await
}

/// A self update of `from`, applied by every member; returns its size.
pub async fn update(net: &mut Net, devs: &mut [Dev], from: usize) -> usize {
    let d = &mut devs[from];
    let out = d.group.as_mut().unwrap().self_update(&d.provider).unwrap();
    send_out(net, devs, from, &[], out).await.0
}

/// The size of the commit `from` would send to remove the devices of
/// `member` (built and dropped, as a probe of the tree's shape).
pub fn removal_probe(dev: &mut Dev, member: MemberRef) -> usize {
    let today = qxp_planes::today();
    let g = dev.group.as_mut().unwrap();
    let out = g.commit(&dev.provider, &[], &[member], today).unwrap();
    g.abandon_commit(&dev.provider).unwrap();
    out.commit.len()
}

pub async fn send_out(net: &mut Net, devs: &mut [Dev], from: usize, adds: &[usize], out: HandshakeOut) -> (usize, usize, usize, VerifiedItem) {
    let today = qxp_planes::today();
    let d = &mut devs[from];
    let sealed = d.group.as_mut().unwrap().seal_commit(&d.provider, &out, msg_id(), REPLICAS, now(), at()).unwrap().unwrap();
    let keys = d.g().watched_keys(now());
    let (proposals_item, item) = send_handshake(net, &sealed, &keys).await;
    // The deposits are acknowledged and ordered: our commit takes effect.
    devs[from].group.as_mut().unwrap().confirm_own_commit(&devs[from].provider, Some(item.seq), now()).unwrap();
    let fetched = fetch_handshake(net, devs, from, proposals_item.as_ref(), &item).await;
    let fetched = &fetched;
    let seq = item.seq;
    par_each(devs, |i, dev| {
        if let Some((committer, proposals, bytes)) = &fetched[i] {
            if let Some(p) = proposals {
                dev.group.as_mut().unwrap().apply_proposals(&dev.provider, *committer, p, today).unwrap();
            }
            dev.group.as_mut().unwrap().apply_commit(&dev.provider, *committer, bytes, seq, today, now()).unwrap();
        }
    });
    let welcome = out.welcome.as_ref().map_or(0, Vec::len);
    if !adds.is_empty() {
        let tree = devs[from].g().export_tree().unwrap();
        // In the KeyPackage order of the commit.
        let mut joiners: Vec<Dev> = adds.iter().map(|&i| std::mem::replace(&mut devs[i], placeholder())).collect();
        deliver_welcome(net, &mut joiners, &out, &tree).await;
        for (dev, &i) in joiners.into_iter().zip(adds) {
            devs[i] = dev;
        }
    }
    (out.commit.len(), welcome, proposals_len(&out), item)
}

pub fn placeholder() -> Dev {
    Dev { provider: Provider::default(), group: None, leaf: None, signature_public: Vec::new(), identity: Vec::new(), member: MemberRef(qxp_core::model::ContactKeyId::from_bytes([0; 32])) }
}

/// A connection that watches everything `dev` watches.
pub async fn observer(planes: &Planes, login: &str, dev: &Dev) -> (Client, FeedConn) {
    let mut client = account(planes, login).await;
    client.watch_group_keys(&dev.group.as_ref().unwrap().watched_keys(now()));
    let mut conn = client.connect_feed().await.unwrap();
    // The watch set is sent on the first sync.
    if client.sync_feed(&mut conn, 200).await.unwrap() == FeedStatus::Reconnect {
        conn = client.connect_feed().await.unwrap();
    }
    (client, conn)
}

pub fn snapshot(dev: &Dev) -> (Provider, Vec<u8>) {
    (Provider::from_bytes(&dev.provider.to_bytes().unwrap()).unwrap(), dev.group.as_ref().unwrap().export().unwrap())
}

/// Checkpoints pushed to idle connections every 500 ms, so that a
/// connection that receives nothing still learns how far the feed went;
/// one reader fetches the chunks of every simulated device, so the
/// per-account token burst guard (not under test here) is lifted.
pub fn options() -> Options {
    Options { checkpoint_push_ms: 500, tokens_per_minute: 100_000, free_tokens_per_day: 100_000, ..Options::default() }
}
