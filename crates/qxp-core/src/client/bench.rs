//! Hooks for `benches/client_paths.rs` and the equivalence test of the
//! group cache and the in-place state export: a client without network
//! holding conversations with any number of peer devices. Not part of the
//! API.

use std::collections::VecDeque;

use async_trait::async_trait;
use futures::future::LocalBoxFuture;

use super::messaging::message_id;
use super::state::{Contact, ContactState, GroupMeta};
use super::{Client, ClientConfig, Platform, Socket};
use crate::mls::{validate_key_package, CheckedWelcome, Device, Group, Members, Provider};
use super::state::MessageStatus;
use crate::model::{Author, ConversationId, MessageId, MessageRecord, Seq, StoredContent, TextFormat};
use crate::{kdf, CoreError, Result};

/// Fixed time of the hooks' clients.
pub const NOW_MS: u64 = 1_761_264_000_000;

/// A platform without network, its clock stopped at this time.
pub struct Offline(pub u64);

#[async_trait(?Send)]
impl Platform for Offline {
    async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
        Err(CoreError::Network("offline"))
    }
    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("offline"))
    }
    fn now_ms(&self) -> u64 {
        self.0
    }
    fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

/// A fresh client on the test configuration.
pub fn client() -> Result<Client> {
    client_at(NOW_MS)
}

/// The same, its clock at `now_ms`.
pub fn client_at(now_ms: u64) -> Result<Client> {
    let config: ClientConfig = serde_json::from_str(include_str!("../../tests/data/v1/client-config.json"))
        .map_err(|_| CoreError::Serialization)?;
    Client::new(config, Box::new(Offline(now_ms)), None)
}

/// One conversation of the client and the devices on the other side.
pub struct Conversation {
    pub group_id: Vec<u8>,
    pub conversation: ConversationId,
    pub device: Device,
    pub peers: Vec<(Provider, Device)>,
    /// The group as the last peer device sees it (it joined through the
    /// last Welcome).
    pub joined: Group,
}

impl Conversation {
    /// An application message of the last peer device.
    pub fn peer_message(&mut self) -> Result<Vec<u8>> {
        let (provider, device) = self.peers.last().ok_or(CoreError::Invalid)?;
        self.joined.encrypt(provider, device, b"hello")
    }
}

impl Client {
    /// Creates an active conversation with `peers` other devices, its
    /// current epoch watched as an accepted invitation's is.
    pub fn bench_conversation(&mut self, peers: usize) -> Result<Conversation> {
        let day = self.today();
        let device = Device::create(&self.provider, day)?;
        let mut group = Group::create(&self.provider, &device)?;
        let mut others = Vec::with_capacity(peers);
        let mut welcome = Vec::new();
        for _ in 0..peers {
            let provider = Provider::default();
            let peer = Device::create(&provider, day)?;
            let (key_package, _) = validate_key_package(&self.provider, &peer.key_package(&provider)?)?;
            welcome = group.add(&self.provider, &device, key_package)?.1;
            group.merge_pending(&self.provider)?;
            others.push((provider, peer));
        }
        let (last, _) = others.last().ok_or(CoreError::Invalid)?;
        let joined = CheckedWelcome::new(last, &welcome, day)?.join(last)?;
        let group_id = group.id();
        let id = message_id(&kdf::random()?);
        let now = self.now();
        self.state.contacts.push(Contact {
            id: id.clone(),
            group_id: group_id.clone(),
            peer_ik: kdf::random()?,
            display_name: String::new(),
            verified: false,
            state: ContactState::Active,
            created_ms: now,
        });
        self.state.groups.push(GroupMeta {
            group_id: group_id.clone(),
            contact_id: id.clone(),
            epoch: group.epoch(),
            sent: 0,
            pending_commit_label: None,
            msgs_since_update: 0,
            last_update_ms: now,
            seen_ids: VecDeque::new(),
            epochs: Vec::new(),
        });
        self.kt_track_restored(&id, &kdf::random()?, crate::translog::KtRole::Inviter, Vec::new(), Vec::new())?;
        self.ensure_epoch(&group_id, &group)?;
        self.provider.keep(group);
        Ok(Conversation {
            group_id,
            conversation: ConversationId::from_text(&id)?,
            device,
            peers: others,
            joined,
        })
    }

    /// Groups kept decoded between messages (0: decoded every time).
    pub fn bench_group_cache(&self, capacity: usize) {
        self.provider.set_group_cache(capacity);
    }

    /// The MLS work of one received application message: the group load
    /// of the receive path, the message decrypted, the group kept.
    pub fn bench_receive(&mut self, group_id: &[u8], mls: &[u8]) -> Result<()> {
        let mut group = Group::load(&self.provider, group_id)?;
        group.process(&self.provider, mls, Members::Certified)?;
        self.provider.keep(group);
        Ok(())
    }

    /// One received text stored, then the changed pages exported as the
    /// vault does after every message.
    pub fn bench_store_message(&mut self, conversation: ConversationId, n: u64) -> Result<usize> {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        self.messages.push(MessageRecord {
            id: MessageId::from_bytes(id),
            conversation,
            author: Author::Me,
            content: StoredContent::Text {
                body: "x".repeat(100),
                format: TextFormat::Plain,
                reply_to: None,
                thread_root: None,
                mentions: Vec::new(),
                everyone: false,
            },
            sent_at_ms: n,
            seq: Some(Seq(n)),
            status: MessageStatus::Received,
            committed_at_ms: Some(n),
            edits: Vec::new(),
            reactions: Vec::new(),
            expires_at_ms: None,
            extras: Default::default(),
        })?;
        Ok(self.export_message_pages()?.iter().filter_map(|p| p.bytes.as_ref()).map(Vec::len).sum())
    }
}

/// A signed checkpoint body and its key.
pub fn checkpoint() -> Result<(Vec<u8>, crate::sig::MlDsa65Public)> {
    let signer = crate::checkpoint::CheckpointSigner::new(crate::sig::MlDsa65Key::from_seed(&[7; 32]));
    let body = signer.sign(1, 7, 100, 42, [9; 32], NOW_MS)?.encode()?.to_vec();
    Ok((body, crate::sig::MlDsa65Public::from_bytes(&signer.public())?))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    use super::*;
    use crate::mls::Incoming;

    struct World {
        client: Client,
        conversations: Vec<Conversation>,
        rounds: u64,
    }

    /// One random step: `(kind, conversation, offset)`.
    fn step(world: &mut World, (kind, c, offset): (u8, usize, u64)) -> Result<()> {
        let count = world.conversations.len();
        let conv = &mut world.conversations[c % count];
        let gid = conv.group_id.clone();
        let client = &mut world.client;
        match kind % 8 {
            // A message of the joined peer, received as the inbox does.
            0..=2 => {
                let mls = conv.peer_message()?;
                client.bench_receive(&gid, &mls)?;
            }
            // A message of ours; the peer reads it.
            3 => {
                let mut group = Group::load(&client.provider, &gid)?;
                let mls = group.encrypt(&client.provider, &conv.device, b"ours")?;
                client.provider.keep(group);
                let (provider, _) = conv.peers.last().ok_or(CoreError::Invalid)?;
                assert!(matches!(conv.joined.process(provider, &mls, Members::Certified)?, Incoming::Application { .. }));
            }
            // Our self update: the epoch changes, the joined peer follows.
            4 => {
                let mut group = Group::load(&client.provider, &gid)?;
                let commit = group.self_update(&client.provider, &conv.device)?;
                group.merge_pending(&client.provider)?;
                client.on_epoch_change(&gid, &group)?;
                client.provider.keep(group);
                let (provider, _) = conv.peers.last().ok_or(CoreError::Invalid)?;
                assert!(matches!(conv.joined.process(provider, &commit, Members::Certified)?, Incoming::CommitMerged { .. }));
            }
            // Bytes MLS refuses: a failed operation leaves its group unkept.
            5 => {
                let mut group = Group::load(&client.provider, &gid)?;
                let mut mls = conv.peer_message()?;
                let at = usize::try_from(offset).unwrap_or(0) % mls.len();
                mls[at] ^= 0x5a;
                assert!(group.process(&client.provider, &mls, Members::Certified).is_err());
                client.provider.keep(group);
            }
            // A restart: the storage read back, nothing cached.
            6 => {
                let blob = client.export_state()?;
                let config = client.config.clone();
                *client = Client::new(config, Box::new(Offline(NOW_MS)), Some(&blob))?;
            }
            // Fewer or more groups kept.
            _ => client.provider.set_group_cache(usize::try_from(offset % 3).unwrap_or(0)),
        }
        Ok(())
    }

    /// After every step the cached groups are the stored ones, and the
    /// state blob written in place is the one written through copies.
    fn check(world: &mut World) -> Result<()> {
        let client = &mut world.client;
        let fresh = Provider::from_bytes(&client.provider.to_bytes()?)?;
        fresh.set_group_cache(0);
        let large = client.slots.large_class_devices();
        for conv in &world.conversations {
            let cached = Group::load(&client.provider, &conv.group_id)?;
            let stored = Group::load(&fresh, &conv.group_id)?;
            assert_eq!(cached.epoch(), stored.epoch());
            assert_eq!(cached.leaves(), stored.leaves());
            assert!(cached.epoch_keys(&client.provider, large)? == stored.epoch_keys(&fresh, large)?, "a cached group differs from the stored one");
            client.provider.keep(cached);
        }
        world.rounds += 1;
        if world.rounds.is_multiple_of(10) {
            assert_eq!(client.export_state()?, client.export_state_copy()?);
        }
        Ok(())
    }

    /// 10 000 random steps (release builds) over two conversations (3 and 1 peer devices):
    /// received and sent messages, epoch changes, refused messages,
    /// restarts and cache sizes. The groups the cache hands out are those
    /// the storage holds, and the state blobs are those of the code before
    /// the in-place export.
    #[test]
    fn cached_groups_and_in_place_blobs_match_the_stored_state() {
        let mut client = client().unwrap();
        let conversations = vec![client.bench_conversation(3).unwrap(), client.bench_conversation(1).unwrap()];
        let world = RefCell::new(World { client, conversations, rounds: 0 });
        check(&mut world.borrow_mut()).unwrap();
        let decodes = world.borrow().client.provider.group_decodes();
        // Debug builds decode OpenMLS types unoptimized: the release suite
        // runs all 10 000 steps.
        let cases = if cfg!(debug_assertions) { 1_000 } else { 10_000 };
        let mut runner = TestRunner::new(Config { cases, failure_persistence: None, ..Config::default() });
        let strategy = (any::<u8>(), any::<usize>(), any::<u64>());
        runner
            .run(&strategy, |op| {
                let mut world = world.borrow_mut();
                step(&mut world, op).map_err(|e| TestCaseError::fail(format!("step {op:?}: {e}")))?;
                check(&mut world).map_err(|e| TestCaseError::fail(format!("check {op:?}: {e}")))?;
                Ok(())
            })
            .unwrap();
        let world = world.into_inner();
        // Hits and misses both occurred (a restart resets the count).
        let loads = 3 * world.rounds;
        let misses = world.client.provider.group_decodes().max(decodes);
        assert!(misses > 0 && misses < loads, "{misses} decodes for about {loads} loads");
        eprintln!("rounds {}, decodes since the last restart {misses}", world.rounds);
    }
}
