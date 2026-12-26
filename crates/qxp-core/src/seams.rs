//! Core seams: the traits through which the tracks plug
//! in without editing each other. A feature module talks to the network
//! only through [`Poste`] and [`Wallet`]; group and 1:1 code only see
//! [`LeafSigner`]; content features register a [`ContentHandler`]; proofs of
//! work and token schemes are replaceable ([`PowScheme`];
//! [`TokenScheme`], PQT).

use async_trait::async_trait;

use crate::bundle::SealedChunk;
use crate::client::Client;
use crate::envelope::SealedObject;
use crate::feed::VerifiedItem;
use crate::model::{AppContent, Author, ContactKeyId, ContentType, ConversationId, ConversationKind, DeleteCap, Epoch, Generation, Label, MessageId, ObjectId, ReadCap, Seq};
use crate::tokens::Context;
use crate::{pow, Result};

/// Body of an ephemeral signal (typing, TYP): not stored by the Poste.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalBody(pub Vec<u8>);

/// Anonymous Poste operations used by feature modules.
#[async_trait(?Send)]
pub trait Poste {
    async fn object_put(&mut self, object: &SealedObject, ttl_hours: u16, reads: u16) -> Result<()>;
    /// Stores one chunk of a bundle (its content is already sealed).
    async fn chunk_put(&mut self, chunk: &SealedChunk, ttl_hours: u16) -> Result<()>;
    /// Object class and content.
    async fn object_get(&mut self, id: ObjectId, cap: ReadCap) -> Result<(u8, Vec<u8>)>;
    async fn object_delete(&mut self, id: ObjectId, cap: DeleteCap) -> Result<()>;
    /// Ephemeral signal (`SIGNAL 0x17`).
    async fn signal(&mut self, label: Label, body: SignalBody) -> Result<()>;
}

/// Objects by id: class and content.
#[cfg(test)]
type Shelf = std::collections::BTreeMap<[u8; 32], (u8, Vec<u8>)>;
#[cfg(test)]
thread_local! {
    /// Objects a test puts on a Poste it does not run.
    pub(crate) static SHELF: std::cell::RefCell<Shelf> = const { std::cell::RefCell::new(Shelf::new()) };
}

#[async_trait(?Send)]
impl Poste for Client {
    async fn object_put(&mut self, object: &SealedObject, ttl_hours: u16, reads: u16) -> Result<()> {
        Client::object_put(self, object, ttl_hours, reads).await
    }
    async fn chunk_put(&mut self, chunk: &SealedChunk, ttl_hours: u16) -> Result<()> {
        Client::put_object(self, &chunk.upload(), ttl_hours, chunk.max_reads).await
    }
    async fn object_get(&mut self, id: ObjectId, cap: ReadCap) -> Result<(u8, Vec<u8>)> {
        #[cfg(test)]
        if let Some(object) = SHELF.with_borrow(|s| s.get(id.as_bytes()).cloned()) {
            return Ok(object);
        }
        Client::object_get(self, id.as_bytes(), cap.as_bytes()).await
    }
    async fn object_delete(&mut self, id: ObjectId, cap: DeleteCap) -> Result<()> {
        Client::object_delete(self, id.as_bytes(), cap.as_bytes()).await
    }
    async fn signal(&mut self, label: Label, body: SignalBody) -> Result<()> {
        Client::send_signal(self, label.as_bytes(), &body.0).await
    }
}

/// Token wallet: refilled in the background only, never inline.
pub trait Wallet {
    /// Tokens held for `context`.
    fn reserve(&self, context: Context) -> u32;
}

impl Wallet for Client {
    fn reserve(&self, context: Context) -> u32 {
        u32::try_from(self.token_count(context)).unwrap_or(u32::MAX)
    }
}

/// A member of a conversation as the group code sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Contact key certified by the identity key.
    pub contact_key: ContactKeyId,
    pub display_name: String,
}

/// Credential put in a leaf: the per-conversation contact key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberCredential {
    pub contact_key: ContactKeyId,
    pub certificate: Vec<u8>,
}

/// Generations a device may use in a shared leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationRange {
    pub first: Generation,
    pub count: u32,
}

/// Who signs a leaf: one device today, a virtual client (household).
pub trait LeafSigner {
    fn credential(&self, conversation: ConversationId) -> MemberCredential;
    fn generation_range(&self) -> GenerationRange;
}

/// A deposit ready to send: label and fixed-size envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingDeposit {
    pub label: Label,
    pub envelope: Vec<u8>,
}

/// What processing one verified feed item produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Processed {
    Content { content: AppContent },
    EpochChanged { epoch: Epoch },
    Ignored,
}

/// A staged commit as policy validation sees it, or an Add proposal
/// judged as the commit that would carry it ([`Self::proposal`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedCommitView {
    pub epoch: Epoch,
    pub added: Vec<ContactKeyId>,
    /// One entry per device removed by another member.
    pub removed: Vec<ContactKeyId>,
    /// One entry per device that left: removed by reference to its own
    /// Remove proposal.
    pub left: Vec<ContactKeyId>,
    pub committer: ContactKeyId,
    pub committer_leaf: u32,
    /// Set when the commit replaces the group context extensions.
    pub context_change: Option<ContextChange>,
    /// The commit's authenticated data (the ban changes of a group). A
    /// proposal carries none.
    pub aad: Vec<u8>,
    /// `true` for a queued proposal, which carries no authenticated data:
    /// what a commit's data authorises is judged at the commit.
    pub proposal: bool,
}

/// The group context a commit installs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextChange {
    /// Bytes of the group policy extension.
    pub policy: Vec<u8>,
}

/// Why a commit is refused (roles, bans).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyViolation {
    NotAllowed,
    Banned(ContactKeyId),
    Rule(crate::group::policy::PolicyRule),
}

/// Conversation engine shared by direct, group and household
/// conversations (one MLS group each).
pub trait Conversation {
    fn id(&self) -> ConversationId;
    fn kind(&self) -> ConversationKind;
    fn epoch(&self) -> Epoch;
    fn members(&self) -> Vec<Member>;
    fn encrypt(&mut self, content: &AppContent) -> Result<OutgoingDeposit>;
    /// Only items covered by a verified checkpoint reach this.
    fn process(&mut self, item: &VerifiedItem) -> Result<Vec<Processed>>;
    fn validate_commit(&self, commit: &StagedCommitView) -> core::result::Result<(), PolicyViolation>;
    fn labels_to_watch(&self) -> Vec<Label>;
}

/// Decoded content of a received message, covered by a verified
/// checkpoint, from a one-to-one conversation or a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingContent {
    pub conversation: ConversationId,
    pub author: Author,
    pub msg_id: MessageId,
    /// Sender clock, displayed only.
    pub sent_at_ms: u64,
    pub seq: Seq,
    /// Time of the checkpoint that covers it.
    pub checkpoint_ms: u64,
    pub content: AppContent,
}

/// A content feature, one file of `client/features/` (found by the build
/// script): reads the content types it claims, in feed order. It reaches
/// the network only through the client (`Client::send_content`).
pub trait ContentHandler: Sync {
    fn types(&self) -> &'static [ContentType];
    fn receive(&self, client: &mut Client, message: IncomingContent) -> Result<()>;
}

/// A proof-of-work challenge of a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowChallenge {
    pub challenge: [u8; 32],
    pub bits: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowSolution(pub Vec<u8>);

/// Proof-of-work scheme (Equi-X if it meets the browser budget,
/// else Argon2id hashcash).
pub trait PowScheme {
    fn solve(&self, challenge: &PowChallenge) -> Result<PowSolution>;
    fn verify(&self, challenge: &PowChallenge, solution: &PowSolution) -> bool;
}

/// Argon2id hashcash of [`crate::pow`] (the scheme in use).
#[derive(Clone, Copy, Debug, Default)]
pub struct Argon2Hashcash;

impl PowScheme for Argon2Hashcash {
    fn solve(&self, c: &PowChallenge) -> Result<PowSolution> {
        Ok(PowSolution(pow::solve(&c.challenge, c.bits)?.to_vec()))
    }
    fn verify(&self, c: &PowChallenge, s: &PowSolution) -> bool {
        pow::verify(&c.challenge, c.bits, &s.0)
    }
}

/// Anonymous token scheme: RFC 9578 blind RSA today (`crate::tokens`), a
/// post-quantum scheme later (PQT, ePrint 2026/453).
pub trait TokenScheme {
    /// Token type of the wire format.
    fn token_type(&self) -> u16;
}

/// RFC 9578 type 2 (blind RSA-2048).
#[derive(Clone, Copy, Debug, Default)]
pub struct BlindRsa;

impl TokenScheme for BlindRsa {
    fn token_type(&self) -> u16 {
        0x0002
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_hashcash_is_the_pow_scheme() {
        let scheme: &dyn PowScheme = &Argon2Hashcash;
        let c = PowChallenge { challenge: [3; 32], bits: 4 };
        let s = scheme.solve(&c).unwrap();
        assert!(scheme.verify(&c, &s));
        assert_eq!(BlindRsa.token_type(), 0x0002);
    }
}
