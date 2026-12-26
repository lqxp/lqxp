//! A closed call: one whose media only some members of the group may
//! take (a waiting room, or a call a member was removed from).
//!
//! The MLS exporter alone cannot close a call: a removed participant is
//! still a member of the group and derives every exported key. A closed
//! call therefore has a random 32-byte capability drawn by a host, and
//! each member allowed in receives it sealed to a key of its own:
//!
//! ```text
//! grant      = HPKE-Base(X-Wing, HKDF-SHA-256, ChaCha20-Poly1305)
//!              .Seal(pk_member, info, aad = "", capability)
//! info       = "qxp/call-grant/v1" || call_id || u64 rotation || SHA-256(pk_member)
//! closed     = HKDF-SHA-256(ikm = capability, salt = "", "qxp/call-closed/v1")
//! export'    = HKDF-SHA-256(ikm = MLS-Exporter(label, context, 32),
//!                           salt = closed, info = label)
//! ```
//!
//! The grant is RFC 9180 base mode with the X-Wing KEM
//! (draft-connolly-cfrg-xwing-kem), the construction and crates the group
//! invitations already use (`group::invite`); the request key travels in
//! an MLS message, so it is signed by its sender's leaf. Every key of the
//! call (`call::keys`, `call::auth`) is then taken from `export'` instead
//! of the exporter. Mixing two secrets with HKDF-Extract, one as the salt
//! and one as the input key, is how MLS itself joins the commit secret
//! and a pre-shared key into the epoch (RFC 9420 §8 and §8.4:
//! `Extract(joiner_secret, psk_secret)`) and how TLS 1.3 chains its
//! secrets (RFC 8446 §7.1); RFC 5869 §3.1 covers a secret salt. The result
//! is unknown to whoever lacks either input: an outsider lacks the
//! exporter, a removed member lacks the capability.
//!
//! The Studio names a call by `SHA-256(capability)`, so the members of a
//! closed call also meet under a call reference the others do not know,
//! and the relay forwards nothing between the two.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::{CallCap, CallError, CallGroup};
use crate::household::pairing::{XWING_ENC_LEN, XWING_PK_LEN};
use crate::mls::Provider;
use crate::model::CallId;
use crate::{kdf, CoreError, Result};

const GRANT_INFO: &[u8] = b"qxp/call-grant/v1";
const CLOSED_INFO: &[u8] = b"qxp/call-closed/v1";
/// Public key of a key request.
pub const REQUEST_KEY_LEN: usize = XWING_PK_LEN;
/// A sealed capability: the KEM ciphertext, the capability, the tag.
pub const GRANT_LEN: usize = XWING_ENC_LEN + 32 + 16;

/// Names a request key in the grant that answers it.
#[must_use]
pub fn request_id(public: &[u8; REQUEST_KEY_LEN]) -> [u8; 32] {
    kdf::sha256(&[GRANT_INFO, public])
}

fn info(call: &CallId, rotation: u64, public: &[u8; REQUEST_KEY_LEN]) -> Vec<u8> {
    [GRANT_INFO, call.as_bytes(), &rotation.to_be_bytes(), &request_id(public)].concat()
}

/// The key pair of one key request, used once.
pub struct RequestKey {
    secret: <XWing as hpke::Kem>::PrivateKey,
    public: [u8; REQUEST_KEY_LEN],
}

impl RequestKey {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(kdf::random::<32>()?);
        let (secret, public) = XWing::derive_keypair(&seed[..]);
        let public = public.to_bytes().as_slice().try_into().map_err(|_| CoreError::Invalid)?;
        Ok(Self { secret, public })
    }

    #[must_use]
    pub fn public(&self) -> &[u8; REQUEST_KEY_LEN] {
        &self.public
    }

    /// Opens the grant of `call` at `rotation` sealed to this key.
    pub fn open(&self, call: &CallId, rotation: u64, grant: &[u8]) -> core::result::Result<CallCap, CallError> {
        if grant.len() != GRANT_LEN {
            return Err(CallError::Malformed);
        }
        let (enc, ct) = grant.split_at(XWING_ENC_LEN);
        let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| CallError::Malformed)?;
        let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.secret,
            &enc,
            &info(call, rotation, &self.public),
        )
        .map_err(|_| CallError::AuthFailed)?;
        let plain = Zeroizing::new(ctx.open(ct, b"").map_err(|_| CallError::AuthFailed)?);
        let cap: [u8; 32] = plain.as_slice().try_into().map_err(|_| CallError::Malformed)?;
        Ok(CallCap::from_bytes(cap))
    }
}

/// Seals `cap` to the request key `public` for `call` at `rotation`.
pub fn seal_grant(cap: &CallCap, call: &CallId, rotation: u64, public: &[u8; REQUEST_KEY_LEN]) -> Result<Vec<u8>> {
    let pk = <XWing as hpke::Kem>::PublicKey::from_bytes(public).map_err(|_| CoreError::Invalid)?;
    let (enc, mut ctx) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, &info(call, rotation, public))
            .map_err(|_| CoreError::Invalid)?;
    let ct = ctx.seal(cap.as_bytes(), b"").map_err(|_| CoreError::Invalid)?;
    let mut grant = enc.to_bytes().to_vec();
    grant.extend_from_slice(&ct);
    Ok(grant)
}

/// The group of a closed call: what it exports also needs the call's
/// capability.
pub struct ClosedGroup<'a> {
    group: &'a dyn CallGroup,
    secret: Zeroizing<[u8; 32]>,
}

impl<'a> ClosedGroup<'a> {
    pub fn new(group: &'a dyn CallGroup, cap: &CallCap) -> Result<Self> {
        Ok(Self { group, secret: Zeroizing::new(kdf::hkdf(cap.as_bytes(), b"", CLOSED_INFO)?) })
    }
}

impl CallGroup for ClosedGroup<'_> {
    fn epoch(&self) -> u64 {
        self.group.epoch()
    }

    fn own_leaf(&self) -> u32 {
        self.group.own_leaf()
    }

    fn export_with(&self, provider: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
        let exported = Zeroizing::new(self.group.export_with(provider, label, suffix)?);
        kdf::hkdf(exported.as_slice(), self.secret.as_slice(), label.as_bytes())
    }

    fn leaf_signature_key(&self, leaf: u32) -> Option<Vec<u8>> {
        self.group.leaf_signature_key(leaf)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A group whose exporter every member computes: the member a host
    /// removed from the call included.
    struct Shared;

    impl CallGroup for Shared {
        fn epoch(&self) -> u64 {
            7
        }
        fn own_leaf(&self) -> u32 {
            1
        }
        fn export_with(&self, _: &Provider, label: &str, suffix: &[u8]) -> Result<[u8; 32]> {
            Ok(kdf::sha256(&[b"exporter", label.as_bytes(), suffix]))
        }
        fn leaf_signature_key(&self, _: u32) -> Option<Vec<u8>> {
            None
        }
    }

    #[test]
    fn a_grant_opens_only_for_its_key_call_and_rotation() {
        let call = CallId::from_bytes([3; 32]);
        let cap = CallCap::random().unwrap();
        let (mine, other) = (RequestKey::generate().unwrap(), RequestKey::generate().unwrap());
        let grant = seal_grant(&cap, &call, 9, mine.public()).unwrap();
        assert_eq!(grant.len(), GRANT_LEN);
        assert!(mine.open(&call, 9, &grant).unwrap() == cap);
        // Another member's key, another call, an older rotation.
        assert_eq!(other.open(&call, 9, &grant).err(), Some(CallError::AuthFailed));
        assert_eq!(mine.open(&CallId::from_bytes([4; 32]), 9, &grant).err(), Some(CallError::AuthFailed));
        assert_eq!(mine.open(&call, 8, &grant).err(), Some(CallError::AuthFailed));
        let mut bent = grant.clone();
        *bent.last_mut().unwrap() ^= 1;
        assert_eq!(mine.open(&call, 9, &bent).err(), Some(CallError::AuthFailed));
        assert_eq!(mine.open(&call, 9, &grant[1..]).err(), Some(CallError::Malformed));
    }

    /// The removed member still has the group's exporter, the label, the
    /// context and the old capability: none of them gives the keys of the
    /// call once it is closed under a new capability.
    #[test]
    fn the_exporter_alone_gives_no_key_of_a_closed_call() {
        let provider = Provider::default();
        let (old, new) = (CallCap::random().unwrap(), CallCap::random().unwrap());
        let open = Shared.export_with(&provider, "qxp sframe", b"ctx").unwrap();
        let closed = ClosedGroup::new(&Shared, &new).unwrap().export_with(&provider, "qxp sframe", b"ctx").unwrap();
        let again = ClosedGroup::new(&Shared, &new).unwrap().export_with(&provider, "qxp sframe", b"ctx").unwrap();
        let stale = ClosedGroup::new(&Shared, &old).unwrap().export_with(&provider, "qxp sframe", b"ctx").unwrap();
        assert_eq!(closed, again);
        assert_ne!(closed, open);
        assert_ne!(closed, stale);
        // Labels stay apart under one capability.
        let other = ClosedGroup::new(&Shared, &new).unwrap().export_with(&provider, "qxp call cap", b"ctx").unwrap();
        assert_ne!(closed, other);
    }
}
