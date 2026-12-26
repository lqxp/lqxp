//! Opaque identifiers and units: never raw bytes or integers across
//! modules. Byte identifiers serialize as unpadded base64url strings (the
//! form contact ids already have), units as numbers.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{CoreError, Result};

macro_rules! bytes_id {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Unpadded base64url form.
            #[must_use]
            pub fn to_text(&self) -> String {
                B64URL.encode(self.0)
            }

            /// Parses the unpadded base64url form (exact length only).
            pub fn from_text(text: &str) -> Result<Self> {
                let bytes = B64URL.decode(text).map_err(|_| CoreError::Invalid)?;
                Ok(Self(bytes.try_into().map_err(|_| CoreError::Invalid)?))
            }

            /// From a slice of exactly the right length.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                Ok(Self(bytes.try_into().map_err(|_| CoreError::Invalid)?))
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.to_text())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_text())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                Self::from_text(&text).map_err(|_| serde::de::Error::custom(concat!("invalid ", stringify!($name))))
            }
        }
    };
}

bytes_id!(
    /// A conversation (today: a contact), local and random; never sent to
    /// a server.
    ConversationId, 16
);
bytes_id!(
    /// An application message, as every device names it and every reference
    /// on the wire: derived by [`crate::message_id::message_id`], never
    /// the id its sender chose.
    MessageId, 16
);
bytes_id!(
    /// The id a sender draws and writes in `AppMessage.msg_id`. Only the
    /// [`MessageId`] derived from it names the message.
    SentId, 16
);
bytes_id!(
    /// A device (Concordia certificate `appareil`).
    DeviceId, 16
);
bytes_id!(
    /// SHA-256 of a per-conversation contact key.
    ContactKeyId, 32
);
bytes_id!(
    /// SHA-256 of an identity public key.
    IdentityKeyId, 32
);
bytes_id!(
    /// Capability label of a deposit.
    Label, 32
);
bytes_id!(
    /// Write-once object id.
    ObjectId, 32
);
bytes_id!(
    /// Read capability of an object.
    ReadCap, 32
);
bytes_id!(
    /// Delete capability of an object.
    DeleteCap, 32
);
bytes_id!(
    /// Entry of the media cache, local and random: the key of its blob in
    /// the vault. Never sent.
    MediaId, 16
);
bytes_id!(
    /// A call: its reference (a hash of the call capability), the value
    /// the Studio sees.
    CallId, 32
);
bytes_id!(
    /// A group invitation link, chosen by its creator.
    InviteId, 16
);
bytes_id!(
    /// Secret of a group invitation link (shared with the group's admins).
    InviteSecret, 32
);
bytes_id!(
    /// Secret of one group invite link, as its holder has it (sent to a
    /// contact in a direct invitation).
    GroupLinkSecret, 32
);
bytes_id!(
    /// A Kêr: `SHA-256("qxp/ker-id/v1" ‖ Kêr root public key)`
    /// ([`KerId::of_root`]).
    KerId, 32
);

/// Domain prefix of the Kêr id.
pub const KER_ID_DOMAIN: &[u8] = b"qxp/ker-id/v1";

impl KerId {
    /// The id of the Kêr whose SLH-DSA-SHA2-128s root key is `root` (the
    /// construction of the channel id, under its own label).
    #[must_use]
    pub fn of_root(root: &[u8; crate::sig::SLHDSA_PK_LEN]) -> Self {
        Self(crate::kdf::sha256(&[KER_ID_DOMAIN, root]))
    }
}

/// TypeScript of the byte identifiers: branded strings, so that one kind
/// of id cannot be passed for another.
#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_IDS: &'static str = r#"
/** Unpadded base64url identifiers (16 or 32 bytes), branded per kind. */
export type ConversationId = string & { readonly __brand: "ConversationId" };
export type MessageId = string & { readonly __brand: "MessageId" };
export type DeviceId = string & { readonly __brand: "DeviceId" };
export type ContactKeyId = string & { readonly __brand: "ContactKeyId" };
export type IdentityKeyId = string & { readonly __brand: "IdentityKeyId" };
export type Label = string & { readonly __brand: "Label" };
export type ObjectId = string & { readonly __brand: "ObjectId" };
export type ReadCap = string & { readonly __brand: "ReadCap" };
export type DeleteCap = string & { readonly __brand: "DeleteCap" };
export type MediaId = string & { readonly __brand: "MediaId" };
export type CallId = string & { readonly __brand: "CallId" };
export type KerId = string & { readonly __brand: "KerId" };
export type InviteId = string & { readonly __brand: "InviteId" };
export type InviteSecret = string & { readonly __brand: "InviteSecret" };
export type GroupLinkSecret = string & { readonly __brand: "GroupLinkSecret" };
"#;

macro_rules! unit {
    ($(#[$doc:meta])* $name:ident, $inner:ty) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
        #[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
        #[serde(transparent)]
        pub struct $name(pub $inner);
    };
}

unit!(
    /// Position in the feed.
    Seq, u64
);
unit!(
    /// Index of a time slot of the feed labels (server time / slot length).
    Slot, u64
);
unit!(
    /// Feed epoch, or MLS epoch of a conversation.
    Epoch, u64
);
unit!(
    /// Generation of a key (rotations).
    Generation, u32
);
unit!(
    /// Days since 1970-01-01 UTC: the only server-visible time unit.
    Day, u32
);
unit!(
    /// Number of a member in one call, drawn at random by the Studio for
    /// each join; says nothing about who the member is.
    CallPeer, u32
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_refuse_other_lengths() {
        let id = ConversationId::from_bytes([7; 16]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"BwcHBwcHBwcHBwcHBwcHBw\"");
        assert_eq!(serde_json::from_str::<ConversationId>(&json).unwrap(), id);
        // A 32-byte id is not a conversation id; padding and other alphabets are refused.
        assert!(serde_json::from_str::<ConversationId>(&serde_json::to_string(&Label::from_bytes([1; 32])).unwrap()).is_err());
        assert!(ConversationId::from_text("BwcHBwcHBwcHBwcHBwcHBw==").is_err());
        assert!(ConversationId::from_text("Bwc+BwcHBwcHBwcHBwcHBw").is_err());
        assert_eq!(serde_json::to_string(&Seq(5)).unwrap(), "5");
    }
}
