//! Control messages of the Guichet plane (accounts, OPAQUE, sessions,
//! tokens, badges).

use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub struct AccountRequest {
    #[prost(oneof = "account_request::Req", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub req: Option<account_request::Req>,
}

pub mod account_request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Req {
        #[prost(message, tag = "1")]
        RegisterStart(super::RegisterStart),
        #[prost(message, tag = "2")]
        RegisterFinish(super::RegisterFinish),
        #[prost(message, tag = "3")]
        Delete(super::DeleteAccount),
        /// Badges of the authenticated account.
        #[prost(message, tag = "4")]
        Badges(super::BadgesRequest),
        /// New password record; needs a fresh OPAQUE login on the
        /// channel, then `RegisterFinish`.
        #[prost(message, tag = "5")]
        ChangePassword(super::ChangePassword),
        /// Recovery record; needs a fresh OPAQUE login
        /// on the channel, then `RegisterFinish`.
        #[prost(message, tag = "6")]
        RecoverySetup(super::RecoverySetup),
        /// What the account still has to set up.
        #[prost(message, tag = "7")]
        Status(super::StatusRequest),
    }
}

/// Lists the badges of the account authenticated on this channel.
#[derive(Clone, PartialEq, Message)]
pub struct BadgesRequest {}

/// Badge ids (`[a-z0-9_-]{1,32}`), sorted, at most 17 (`early` + 16).
#[derive(Clone, PartialEq, Message)]
pub struct BadgeList {
    #[prost(string, repeated, tag = "1")]
    pub badges: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterStart {
    #[prost(string, tag = "1")]
    pub login: String,
    #[prost(bytes = "vec", tag = "2")]
    pub registration_request: Vec<u8>,
    /// Proof of work (`pow`), when the Guichet asked for one.
    #[prost(bytes = "vec", tag = "3")]
    pub pow: Vec<u8>,
    /// Single-use invite (32 bytes) when the server registers by invite
    /// only; empty otherwise.
    #[prost(bytes = "vec", tag = "4")]
    pub invite: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterFinish {
    #[prost(bytes = "vec", tag = "1")]
    pub upload: Vec<u8>,
}

/// Requires a fresh OPAQUE login in the same channel.
#[derive(Clone, PartialEq, Message)]
pub struct DeleteAccount {}

/// OPAQUE registration request of the new password.
#[derive(Clone, PartialEq, Message)]
pub struct ChangePassword {
    #[prost(bytes = "vec", tag = "1")]
    pub registration_request: Vec<u8>,
}

/// OPAQUE registration request whose password is the OPAQUE input derived
/// from the recovery words (never the words themselves).
#[derive(Clone, PartialEq, Message)]
pub struct RecoverySetup {
    #[prost(bytes = "vec", tag = "1")]
    pub registration_request: Vec<u8>,
    /// [`AccountStatus::words_version`] of the words the user agreed to
    /// replace; absent: the first words. When the account has another
    /// version at `RegisterFinish`, that answers `Conflict` and nothing
    /// changes: a late request never overwrites newer words.
    #[prost(uint32, tag = "2")]
    pub replaces: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct StatusRequest {}

/// State of the authenticated account.
#[derive(Clone, PartialEq, Message)]
pub struct AccountStatus {
    /// A recovery record exists.
    #[prost(bool, tag = "1")]
    pub recovery: bool,
    // Tag 2: the changes that wait 72 hours.
    /// 1 for the first words, one more each time they are replaced; 0
    /// without words.
    #[prost(uint32, tag = "3")]
    pub words_version: u32,
    /// [`crate::recovery::words_id`] of the recovery record (16 bytes);
    /// empty without words.
    #[prost(bytes = "vec", tag = "4")]
    pub words_id: Vec<u8>,
}

/// `RECOVERY`: OPAQUE login against the recovery record. `Start` is
/// answered by `OPAQUE_KE2`, `Finish` by `SESSION_REPLY`; a successful
/// recovery login revokes every session of the account.
#[derive(Clone, PartialEq, Message)]
pub struct RecoveryRequest {
    #[prost(oneof = "recovery_request::Req", tags = "1, 2")]
    pub req: Option<recovery_request::Req>,
}

pub mod recovery_request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Req {
        #[prost(message, tag = "1")]
        Start(super::LoginStart),
        #[prost(message, tag = "2")]
        Finish(super::LoginFinish),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct AccountReply {
    #[prost(oneof = "account_reply::Rep", tags = "1, 2, 3, 4")]
    pub rep: Option<account_reply::Rep>,
}

pub mod account_reply {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Rep {
        #[prost(bytes, tag = "1")]
        RegistrationResponse(Vec<u8>),
        #[prost(message, tag = "2")]
        Done(super::Done),
        #[prost(message, tag = "3")]
        Badges(super::BadgeList),
        #[prost(message, tag = "4")]
        Status(super::AccountStatus),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Done {
    #[prost(bool, tag = "1")]
    pub ok: bool,
}

/// `OPAQUE_KE1`.
#[derive(Clone, PartialEq, Message)]
pub struct LoginStart {
    #[prost(string, tag = "1")]
    pub login: String,
    #[prost(bytes = "vec", tag = "2")]
    pub ke1: Vec<u8>,
    /// Proof of work after repeated failures.
    #[prost(bytes = "vec", tag = "3")]
    pub pow: Vec<u8>,
}

/// `OPAQUE_KE2`.
#[derive(Clone, PartialEq, Message)]
pub struct LoginResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub ke2: Vec<u8>,
}

/// `OPAQUE_KE3`: finalization plus the device-bound session key,
/// authenticated by a MAC under the OPAQUE session key and bound to the
/// Noise handshake hash. An empty `session_public_key` authenticates the
/// channel only (fresh login before `ACCOUNT` changes): no
/// session is created and `SESSION_REPLY` carries an empty id.
#[derive(Clone, PartialEq, Message)]
pub struct LoginFinish {
    #[prost(bytes = "vec", tag = "1")]
    pub ke3: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub session_public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub binding_mac: Vec<u8>,
}

/// `SESSION_PROOF`: ML-DSA-44 signature over the Noise handshake hash.
#[derive(Clone, PartialEq, Message)]
pub struct SessionProof {
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// `SESSION_ROTATE`: both signatures cover
/// `"qxp/session-rotate/v1" ‖ handshake hash ‖ session_id ‖ new_public_key`.
#[derive(Clone, PartialEq, Message)]
pub struct SessionRotate {
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub new_public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub old_signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub new_signature: Vec<u8>,
}

/// `SESSION_END`: the signature covers
/// `"qxp/session-end/v1" ‖ handshake hash ‖ session_id`.
#[derive(Clone, PartialEq, Message)]
pub struct SessionEnd {
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// `SESSION_REPLY`.
#[derive(Clone, PartialEq, Message)]
pub struct SessionReply {
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub expires_at_ms: u64,
}

/// `TOKENS_REQ`.
#[derive(Clone, PartialEq, Message)]
pub struct TokensRequest {
    #[prost(uint32, tag = "1")]
    pub context: u32,
    #[prost(uint32, tag = "2")]
    pub day: u32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub requests: Vec<Vec<u8>>,
    /// Proof of work, asked beyond the free daily quota: over
    /// [`crate::pow::tokens_challenge`] of these requests.
    #[prost(bytes = "vec", tag = "4")]
    pub pow: Vec<u8>,
}

/// `BADGE_ISSUE`: blinded requests for proofs of `badge` under its key of
/// `month` ([`crate::badge`]), answered with [`TokensResponse`].
#[derive(Clone, PartialEq, Message)]
pub struct BadgeIssueRequest {
    #[prost(string, tag = "1")]
    pub badge: String,
    #[prost(uint32, tag = "2")]
    pub month: u32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub requests: Vec<Vec<u8>>,
}

/// `TOKENS`.
#[derive(Clone, PartialEq, Message)]
pub struct TokensResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub responses: Vec<Vec<u8>>,
}
