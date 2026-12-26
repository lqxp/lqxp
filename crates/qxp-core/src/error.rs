use thiserror::Error;

/// Errors of the shared core. Messages are static: no peer-controlled data is
/// ever interpolated (they may reach logs or the UI).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("wire: {0}")]
    Wire(#[from] qxp_wire::WireError),
    #[error("invalid input")]
    Invalid,
    #[error("signature verification failed")]
    BadSignature,
    #[error("authentication failed")]
    AuthFailed,
    #[error("merkle verification failed")]
    MerkleMismatch,
    #[error("key not trusted")]
    UntrustedKey,
    #[error("token invalid")]
    BadToken,
    #[error("mls: {0}")]
    Mls(&'static str),
    #[error("noise handshake failed")]
    Noise,
    #[error("opaque protocol failed")]
    Opaque,
    #[error("serialization failed")]
    Serialization,
    #[error("random generator failed")]
    Random,
    #[error("state error: {0}")]
    State(&'static str),
    /// The request conflicts with the state the user can see (a change
    /// already waiting, a right the user does not hold).
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("not found")]
    NotFound,
    #[error("message too large")]
    TooLarge,
    #[error("server error code {0}")]
    Remote(u16),
    /// The server asks for a proof of work of this many bits.
    #[error("proof of work required")]
    PowRequired(u8),
    #[error("network: {0}")]
    Network(&'static str),
    #[error("timeout")]
    Timeout,
    #[error("no token available")]
    NoToken,
    #[error("not logged in")]
    NotLoggedIn,
    /// The contact is blocked on this device.
    #[error("contact blocked")]
    Blocked,
    /// The contact was verified, its key changed since, and the user has
    /// not confirmed the new one: nothing leaves. Both ids are what
    /// `Client::confirm_key` takes, neither is shown or logged.
    #[error("contact key not confirmed")]
    KeyUnconfirmed { contact: crate::model::ConversationId, key: crate::model::ContactKeyId },
    /// Not one of our text messages, older than the edit window, or
    /// edited the most times allowed.
    #[error("message cannot be edited")]
    NotEditable,
    /// The signed configuration was refused.
    #[error("configuration refused")]
    Config(crate::signedconfig::ConfigFault),
    /// A format version this core does not know.
    #[error("unsupported version")]
    Unsupported,
    /// The server served an older backup than one this device saw.
    #[error("backup rolled back")]
    Rollback,
    /// The persisted client state is damaged: it cannot be opened and
    /// must be restored from a backup or the recovery words.
    #[error("client state corrupted")]
    StateCorrupted,
    /// The Studio refused to let this device into a call.
    #[error("call refused")]
    CallRefused(qxp_wire::body::RefusalReason),
    /// A restore kept this device's own identity key: the household
    /// conversations of the backup belong to another one, whose contact
    /// keys this device cannot derive (the contact would refuse the leaf
    /// as a foreign device).
    #[error("household conversation of another identity key")]
    ForeignIdentity,
}

pub type Result<T> = core::result::Result<T, CoreError>;
