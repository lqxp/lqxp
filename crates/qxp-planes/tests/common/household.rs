//! Devices and group seats for the multi-device tests: every group
//! message rides a feed deposit under a label of its group
//! ([`Mailbox`]); Welcomes and KeyPackages ride as bundles.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qxp_core::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex};
use qxp_core::client::feedconn::FeedConn;
use qxp_core::client::parcel::ReceivedParcel;
use qxp_core::client::Client;
use qxp_core::household::cert::{member_credential, DeviceConvCert, DeviceRole};
use qxp_core::household::enrol::GroupId;
use qxp_core::household::group::{DeviceGroup, DeviceLeaf, GroupEvent, HouseholdResult, LeafKey};
use qxp_core::household::post::{Mailbox, Parcel};
use qxp_core::mls::Provider;
use qxp_core::sig::IdentityKey;
use qxp_core::tokens::Context;

use super::{sync_until, NativePlatform, Planes};

pub fn now() -> u64 {
    qxp_planes::now_ms()
}

/// One device: its connection to the planes and its MLS provider.
pub struct Device {
    pub client: Client,
    pub feed: FeedConn,
    pub provider: Provider,
}

impl Device {
    pub async fn new(planes: &Planes, login: &str) -> Self {
        Self::with_feed(planes, login, None).await
    }

    /// A device whose feed goes through `feed_url` (a hostile relay).
    pub async fn with_feed(planes: &Planes, login: &str, feed_url: Option<&str>) -> Self {
        let mut config = planes.client_config();
        if let Some(url) = feed_url {
            config.poste_feed_url = url.to_owned();
        }
        let mut client = Client::new(config, NativePlatform::boxed(), None).unwrap();
        client.register(login, "a long enough password", login).await.unwrap();
        let today = qxp_planes::today();
        for ctx in [Context::Deposit, Context::ObjectPut, Context::ObjectGet] {
            client.refill_tokens(ctx, today, 64).await.unwrap();
        }
        let feed = client.connect_feed().await.unwrap();
        Self { client, feed, provider: Provider::default() }
    }

    pub async fn upload(&mut self, kind: BundleKind, content: &[u8]) -> Carried {
        let audience = Audience { recipients: 1, max_replicas: ReplicaCount::ONE, ttl_hours: 24 };
        let sealed = bundle::seal(kind, content, audience, now()).unwrap();
        bundle::upload(&mut self.client, &sealed).await.unwrap();
        sealed.carried(ReplicaIndex::new(0)).unwrap()
    }

    pub async fn fetch(&mut self, carried: &Carried, kind: BundleKind) -> Vec<u8> {
        bundle::receive(&mut self.client, carried, kind, now()).await.unwrap().to_vec()
    }

    /// Waits for the next parcels under the labels watched.
    pub async fn next_parcels(&mut self, what: &str) -> Vec<ReceivedParcel> {
        sync_until(&mut self.client, &mut self.feed, what, |c| c.parcels_waiting() > 0).await;
        self.client.take_parcels()
    }
}

/// One device's seat in one group.
pub struct Seat {
    pub leaf: DeviceLeaf,
    pub group: DeviceGroup,
    pub mailbox: Mailbox,
}

impl Seat {
    pub fn new(leaf: DeviceLeaf, group: DeviceGroup) -> Self {
        Self { leaf, group, mailbox: Mailbox::new() }
    }

}

/// Deposits one MLS message of `seat`'s group; returns the parcel.
pub async fn post(d: &mut Device, seat: &mut Seat, mls: &[u8]) -> Parcel {
    let parcel = seat.mailbox.wrap(&mut d.client, &seat.group, &d.provider, mls, now()).await.unwrap();
    d.client.post_parcel(&parcel).await.unwrap();
    parcel
}

/// Watches the group's labels and waits for parcels; for each, the leaf
/// a past-epoch label names as a stale member, and the group's verdict.
pub async fn receive_marked(d: &mut Device, seat: &mut Seat, what: &str) -> Vec<(Option<u32>, HouseholdResult<GroupEvent>)> {
    let watch = seat.mailbox.watch(&seat.group, &d.provider).unwrap();
    d.client.watch_parcels(&watch).unwrap();
    let mut out = Vec::new();
    for p in d.next_parcels(what).await {
        match seat.mailbox.unwrap(&mut d.client, &p.label, &p.payload, now()).await {
            Ok((leaf, mls)) => {
                let stale = seat.mailbox.stale_member(&seat.group, &p.label, leaf);
                out.push((stale, d.client.process_device_group(&d.provider, &mut seat.group, &mls)));
            }
            Err(e) => out.push((None, Err(e.into()))),
        }
    }
    out
}

pub async fn receive_one(d: &mut Device, seat: &mut Seat, what: &str) -> GroupEvent {
    let mut events = receive_marked(d, seat, what).await;
    assert_eq!(events.len(), 1, "{what}");
    let (stale, event) = events.remove(0);
    assert_eq!(stale, None, "{what}");
    event.unwrap()
}

pub fn conv_leaf(ck: &IdentityKey, id: &GroupId, role: DeviceRole) -> DeviceLeaf {
    let key = LeafKey::generate().unwrap();
    let cert = DeviceConvCert::issue(ck, *id.as_bytes(), key.public(), role, qxp_planes::today()).unwrap();
    key.certify(member_credential(&ck.public(), &cert))
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether two byte strings share a 16-byte window.
pub fn shares_16(a: &[u8], b: &[u8]) -> bool {
    let windows: std::collections::HashSet<&[u8]> = a.windows(16).collect();
    b.windows(16).any(|w| windows.contains(w))
}
