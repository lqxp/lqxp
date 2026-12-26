//! Fixed-size envelopes and objects.
//!
//! Envelope: `salt (16) ‖ ChaCha20-Poly1305(k, nonce
//! = 0, aad = label, u16 len ‖ MLS message ‖ zero padding)` with
//! `k = HKDF(k_env, salt)`, exactly 4 096 bytes. The MLS framing (group id,
//! epoch) is therefore never visible in the feed. `k_env` is derived for a
//! single `(epoch, sender leaf, counter)`; the random salt additionally keeps
//! keys unique if a counter is ever reused (state rollback) and when several
//! senders share a key (invitation replies).
//!
//! Objects: MLS handshake messages that do not
//! fit an envelope travel as write-once objects of a fixed size class,
//! encrypted under a fresh single-use key with the same construction.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use qxp_wire::body::{object_class_for, object_class_len, ENVELOPE_LEN, OBJECT_LARGE_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{kdf, CoreError, Result};

const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;
/// Largest MLS message carried by one envelope.
pub const ENVELOPE_PAYLOAD_MAX: usize = ENVELOPE_LEN - SALT_LEN - TAG_LEN - 2;
/// Largest payload of one sealed object (large class, `u32` length prefix).
pub const OBJECT_PAYLOAD_MAX: usize = OBJECT_LARGE_LEN - 4 - TAG_LEN;

fn envelope_key(key: &[u8; 32], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(kdf::hkdf::<32>(key, salt, b"qxp/envelope/v1")?))
}

fn aead(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

/// Seals `payload` into a 4 096-byte envelope under a single-use key.
pub fn seal_envelope(key: &[u8; 32], label: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > ENVELOPE_PAYLOAD_MAX {
        return Err(CoreError::TooLarge);
    }
    let mut plain = Zeroizing::new(vec![0u8; ENVELOPE_LEN - SALT_LEN - TAG_LEN]);
    let len = u16::try_from(payload.len()).map_err(|_| CoreError::TooLarge)?;
    plain[..2].copy_from_slice(&len.to_be_bytes());
    plain[2..2 + payload.len()].copy_from_slice(payload);
    let salt = kdf::random::<SALT_LEN>()?;
    let k = envelope_key(key, &salt)?;
    let ct = aead(&k)
        .encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: label })
        .map_err(|_| CoreError::Invalid)?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), ENVELOPE_LEN);
    Ok(out)
}

/// Opens an envelope; the padding must be all zeros.
pub fn open_envelope(key: &[u8; 32], label: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() != ENVELOPE_LEN {
        return Err(CoreError::Invalid);
    }
    let k = envelope_key(key, &envelope[..SALT_LEN])?;
    let plain = Zeroizing::new(
        aead(&k)
            .decrypt(&[0u8; 12].into(), Payload { msg: &envelope[SALT_LEN..], aad: label })
            .map_err(|_| CoreError::AuthFailed)?,
    );
    let len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
    if len > ENVELOPE_PAYLOAD_MAX || plain[2 + len..].iter().any(|&b| b != 0) {
        return Err(CoreError::Invalid);
    }
    Ok(plain[2..2 + len].to_vec())
}

/// Reference to an encrypted object, sent inside an MLS message or an
/// invitation reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub id: [u8; 32],
    pub read_cap: [u8; 32],
    pub key: [u8; 32],
    pub class: u8,
    /// SHA-256 of the sealed content (checked before decryption).
    pub digest: [u8; 32],
}

/// A sealed object ready for `OBJECT_PUT`.
pub struct SealedObject {
    pub reference: ObjectRef,
    pub delete_cap: [u8; 32],
    pub content: Vec<u8>,
}

/// What `OBJECT_PUT` carries: everything the Poste sees of an object.
pub struct ObjectUpload<'a> {
    pub id: &'a [u8; 32],
    pub class: u8,
    pub read_cap_hash: [u8; 32],
    pub delete_cap_hash: [u8; 32],
    pub content: &'a [u8],
}

impl SealedObject {
    #[must_use]
    pub fn upload(&self) -> ObjectUpload<'_> {
        ObjectUpload {
            id: &self.reference.id,
            class: self.reference.class,
            read_cap_hash: self.read_cap_hash(),
            delete_cap_hash: self.delete_cap_hash(),
            content: &self.content,
        }
    }

    /// `SHA-256(read_cap)` as stored by the Poste.
    #[must_use]
    pub fn read_cap_hash(&self) -> [u8; 32] {
        cap_hash(&self.reference.read_cap)
    }

    #[must_use]
    pub fn delete_cap_hash(&self) -> [u8; 32] {
        cap_hash(&self.delete_cap)
    }
}

/// Hash of a capability as stored server-side (the store never holds the
/// capability itself).
#[must_use]
pub fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    kdf::sha256(&[b"qxp/capability/v1", cap])
}

/// Seals `data` into the smallest object class, with fresh random id,
/// capabilities and key.
pub fn seal_object(data: &[u8]) -> Result<SealedObject> {
    let keys = ObjectKeys {
        id: kdf::random()?,
        read_cap: kdf::random()?,
        delete_cap: kdf::random()?,
        key: kdf::random()?,
    };
    seal_object_with(&keys, data)
}

/// Identifiers and keys of an object (random, or derived from an
/// invitation secret).
pub struct ObjectKeys {
    pub id: [u8; 32],
    pub read_cap: [u8; 32],
    pub delete_cap: [u8; 32],
    pub key: [u8; 32],
}

/// Seals `data` with explicit keys.
pub fn seal_object_with(keys: &ObjectKeys, data: &[u8]) -> Result<SealedObject> {
    let class = object_class_for(data.len() + 4 + TAG_LEN).ok_or(CoreError::TooLarge)?;
    let class_len = object_class_len(class).ok_or(CoreError::TooLarge)?;
    let mut plain = Zeroizing::new(vec![0u8; class_len - TAG_LEN]);
    let len = u32::try_from(data.len()).map_err(|_| CoreError::TooLarge)?;
    plain[..4].copy_from_slice(&len.to_be_bytes());
    plain[4..4 + data.len()].copy_from_slice(data);
    let content = aead(&keys.key)
        .encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: &keys.id })
        .map_err(|_| CoreError::Invalid)?;
    Ok(SealedObject {
        reference: ObjectRef {
            id: keys.id,
            read_cap: keys.read_cap,
            key: keys.key,
            class,
            digest: kdf::sha256(&[&content]),
        },
        delete_cap: keys.delete_cap,
        content,
    })
}

/// Opens an object fetched with `OBJECT_GET`; the digest of the reference
/// is checked first (the reference travels inside an authenticated MLS
/// message or invitation reply).
pub fn open_object(reference: &ObjectRef, class: u8, content: &[u8]) -> Result<Vec<u8>> {
    if class != reference.class {
        return Err(CoreError::Invalid);
    }
    if !kdf::ct_eq(&kdf::sha256(&[content]), &reference.digest) {
        return Err(CoreError::AuthFailed);
    }
    open_object_content(&reference.id, &reference.key, class, content)
}

/// Opens an invitation object, whose keys derive from the link secret (no
/// digest is known in advance; the AEAD tag under the derived key
/// authenticates the content).
pub fn open_invite_object(keys: &ObjectKeys, class: u8, content: &[u8]) -> Result<Vec<u8>> {
    open_object_content(&keys.id, &keys.key, class, content)
}

fn open_object_content(id: &[u8; 32], key: &[u8; 32], class: u8, content: &[u8]) -> Result<Vec<u8>> {
    if Some(content.len()) != object_class_len(class) {
        return Err(CoreError::Invalid);
    }
    let plain = Zeroizing::new(
        aead(key)
            .decrypt(&[0u8; 12].into(), Payload { msg: content, aad: id })
            .map_err(|_| CoreError::AuthFailed)?,
    );
    let len = usize::try_from(u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]))
        .map_err(|_| CoreError::Invalid)?;
    if len > plain.len() - 4 || plain[4 + len..].iter().any(|&b| b != 0) {
        return Err(CoreError::Invalid);
    }
    Ok(plain[4..4 + len].to_vec())
}

/// Everything an invitation link derives from its 32-byte secret (the link
/// fragment, never sent to the server).
pub struct InviteKeys {
    pub object: ObjectKeys,
    /// Label keys of the reply (`label.rs`): the invitee deposits it under
    /// a slot label of these keys, the inviter watches one entry per slot.
    pub reply: crate::label::EpochKeys,
    /// MLS group id of the conversation the invitation starts, fixed
    /// before any certificate is bound to it.
    pub group_id: [u8; 32],
    /// Key of the conversation's key-transparency labels and commitments;
    /// only the two contacts hold it.
    pub kt_key: [u8; 32],
}

/// Derives the invitation keys (HKDF-SHA-256, one label per purpose).
pub fn invite_keys(secret: &[u8; 32]) -> Result<InviteKeys> {
    let derive = |purpose: &[u8]| kdf::hkdf::<32>(secret, b"qxp/invite/v1", purpose);
    Ok(InviteKeys {
        object: ObjectKeys {
            id: derive(b"object-id")?,
            read_cap: derive(b"read-cap")?,
            delete_cap: derive(b"delete-cap")?,
            key: derive(b"object-key")?,
        },
        reply: crate::label::EpochKeys::from_secrets(
            0,
            crate::label::Class::Small,
            derive(b"reply-bucket")?,
            derive(b"reply-mac")?,
            derive(b"reply-key")?,
        ),
        group_id: derive(b"group-id")?,
        kt_key: derive(b"kt-key")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trip_fixed_size_and_tamper() {
        let key = [1u8; 32];
        let label = [2u8; 32];
        for size in [0usize, 1, 2508, ENVELOPE_PAYLOAD_MAX] {
            let payload = vec![7u8; size];
            let env = seal_envelope(&key, &label, &payload).unwrap();
            assert_eq!(env.len(), ENVELOPE_LEN);
            assert_eq!(open_envelope(&key, &label, &env).unwrap(), payload);
        }
        assert!(seal_envelope(&key, &label, &vec![0; ENVELOPE_PAYLOAD_MAX + 1]).is_err());
        let env = seal_envelope(&key, &label, b"hi").unwrap();
        assert!(open_envelope(&key, &[3u8; 32], &env).is_err(), "label is authenticated");
        assert!(open_envelope(&[9u8; 32], &label, &env).is_err());
        let mut bad = env.clone();
        bad[100] ^= 1;
        assert!(open_envelope(&key, &label, &bad).is_err());
        let mut bad_salt = env.clone();
        bad_salt[0] ^= 1;
        assert!(open_envelope(&key, &label, &bad_salt).is_err());
    }

    #[test]
    fn same_key_twice_never_reuses_the_aead_key() {
        // Two invitees replying under the same invitation key (or a counter
        // reused after a state rollback) must not produce related ciphertexts.
        let key = [5u8; 32];
        let label = [6u8; 32];
        let a = seal_envelope(&key, &label, &[0u8; 100]).unwrap();
        let b = seal_envelope(&key, &label, &[0u8; 100]).unwrap();
        assert_ne!(a[..16], b[..16]);
        assert_ne!(a[16..], b[16..]);
    }

    #[test]
    fn objects_use_size_classes_and_verify_digest() {
        let small = seal_object(&vec![5u8; 15_000]).unwrap();
        assert_eq!(small.reference.class, qxp_wire::body::OBJECT_CLASS_SMALL);
        assert_eq!(open_object(&small.reference, small.reference.class, &small.content).unwrap().len(), 15_000);
        let large = seal_object(&vec![5u8; 30_000]).unwrap();
        assert_eq!(large.reference.class, qxp_wire::body::OBJECT_CLASS_LARGE);
        assert!(seal_object(&vec![0u8; 60_000]).is_err());
        // A server substituting content is detected before decryption.
        let mut swapped = large.content.clone();
        swapped[0] ^= 1;
        assert_eq!(open_object(&large.reference, 2, &swapped), Err(CoreError::AuthFailed));
        assert!(open_object(&large.reference, 1, &small.content).is_err());
    }

    #[test]
    fn invite_keys_are_independent() {
        let k = invite_keys(&[4u8; 32]).unwrap();
        let label = k.reply.make_label(9, 14).unwrap();
        let all = [k.object.id, k.object.read_cap, k.object.delete_cap, k.object.key, *k.reply.envelope_key(&label).unwrap(), k.group_id, k.kt_key];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
        assert!(k.reply.matches(&label));
        assert!(!invite_keys(&[5u8; 32]).unwrap().reply.matches(&label), "another invitation");
    }
}
