//! Encrypted local vault of the native apps (Android and desktop): the
//! client state and the message pages, sealed on the device's disk.
//!
//! * A random 256-bit data key seals every record with XChaCha20-Poly1305
//!   and a random 192-bit nonce, so no nonce counter has to survive a
//!   crash. A random vault id is bound into every record's AAD: a record
//!   copied from another vault does not open.
//! * The data key is never stored in clear. A passphrase slot wraps it
//!   under Argon2id of the passphrase ([`Vault::seal_passphrase_slot`]);
//!   the platform key store (Android Keystore) wraps it otherwise, from
//!   [`Vault::export_key`].
//!
//! Formats, each starting with its format byte so a later version can add
//! a decoder beside this one:
//!
//!   state (1)  1 ‖ nonce(24) ‖ AEAD(envelope, aad "qxp-app-vault/state" ‖ 1 ‖ vault id)
//!   page (1)   1 ‖ nonce(24) ‖ AEAD(page blob, aad "qxp-app-vault/page" ‖ 1 ‖ vault id
//!              ‖ conversation(16) ‖ index(u32 LE))
//!   slot (1)   1 ‖ vault id(16) ‖ m KiB(u32 LE) ‖ passes(u32 LE) ‖ lanes(u32 LE) ‖ salt(16)
//!              ‖ nonce(24) ‖ AEAD(data key, aad "qxp-app-vault/passphrase-slot" ‖ all before the nonce)
//!
//! The envelope is the one of the web vault (format 2 and 3):
//! `version(1)=1 ‖ { tag(u16 LE) ‖ length(u32 LE) ‖ value }*`, tags unique,
//! the core state (tag 1) mandatory. Unknown tags are returned to the
//! caller, who writes them back on the next seal: a field added by a later
//! version survives a rewrite by this one.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::kdf;
use crate::model::ConversationId;

pub const STATE_FORMAT: u8 = 1;
pub const PAGE_FORMAT: u8 = 1;
pub const SLOT_FORMAT: u8 = 1;
const ENVELOPE_VERSION: u8 = 1;

const STATE_DOMAIN: &[u8] = b"qxp-app-vault/state";
const PAGE_DOMAIN: &[u8] = b"qxp-app-vault/page";
const SLOT_DOMAIN: &[u8] = b"qxp-app-vault/passphrase-slot";

pub const VAULT_ID_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;
const SLOT_HEADER_LEN: usize = 1 + VAULT_ID_LEN + 12 + SALT_LEN;
pub const SLOT_LEN: usize = SLOT_HEADER_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;

/// Envelope tags. Never reuse a number.
pub const TAG_CORE_STATE: u16 = 1;
/// Last save on this device, ms since the epoch (u64 LE); display only.
pub const TAG_SAVED_AT_MS: u16 = 2;
/// Login of the account (UTF-8).
pub const TAG_LABEL: u16 = 3;
const MAX_LABEL_BYTES: usize = 1024;

/// Argon2id cost of new slots: 64 MiB, 3 passes, one lane, as the web
/// vault's passphrase wraps. Stored per slot so it can be raised later.
pub const ARGON2_M_KIB: u32 = 64 * 1024;
pub const ARGON2_PASSES: u32 = 3;
pub const ARGON2_LANES: u32 = 1;
/// Costs (m KiB, passes, lanes) a stored slot may name. The costs are read
/// before anything is authenticated and every slot is written by this
/// code, so only sets it ever wrote are run: a rewritten slot cannot make
/// each unlock allocate a gigabyte or spin for minutes. Raising the cost
/// appends the new set here and keeps the old one.
pub const ACCEPTED_COSTS: &[(u32, u32, u32)] = &[(ARGON2_M_KIB, ARGON2_PASSES, ARGON2_LANES)];

/// Shortest passphrase accepted for a new slot, in characters after NFKC.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
/// Floor of the estimate of [`passphrase_bits`] for a new slot.
pub const MIN_PASSPHRASE_BITS: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("unknown record format")]
    UnknownFormat,
    /// Written by a newer version of the app.
    #[error("newer record format")]
    NewerFormat,
    #[error("record truncated")]
    Truncated,
    #[error("malformed envelope")]
    Envelope,
    /// The record failed authentication: changed, moved or from another vault.
    #[error("record does not open")]
    Tampered,
    /// The passphrase does not open the slot (or the slot was changed).
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// Too short or too guessable for a new slot.
    #[error("passphrase too weak")]
    WeakPassphrase,
    /// Argon2id costs this code never writes.
    #[error("slot parameters refused")]
    Parameters,
    #[error("random generator failed")]
    Random,
}

type Result<T> = core::result::Result<T, VaultError>;

/// One envelope field.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EnvelopeField {
    pub tag: u16,
    pub value: Vec<u8>,
}

/// What a state record holds.
#[derive(Clone, PartialEq, Eq)]
pub struct StateContents {
    pub core_state: Zeroizing<Vec<u8>>,
    pub saved_at_ms: Option<u64>,
    pub label: Option<String>,
    /// Fields of a newer version, kept as they were.
    pub extra: Vec<EnvelopeField>,
}

impl core::fmt::Debug for StateContents {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StateContents")
            .field("core_state", &self.core_state.len())
            .field("saved_at_ms", &self.saved_at_ms)
            .field("extra", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// An opened vault: its id and its data key.
pub struct Vault {
    id: [u8; VAULT_ID_LEN],
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl Vault {
    /// A new vault with a fresh id and data key.
    pub fn create() -> Result<Self> {
        Ok(Self {
            id: kdf::random().map_err(|_| VaultError::Random)?,
            key: Zeroizing::new(kdf::random().map_err(|_| VaultError::Random)?),
        })
    }

    /// The vault whose key the platform key store unwrapped.
    #[must_use]
    pub fn from_parts(id: [u8; VAULT_ID_LEN], key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self { id, key }
    }

    #[must_use]
    pub fn id(&self) -> [u8; VAULT_ID_LEN] {
        self.id
    }

    /// The data key, for the platform key store to wrap. Nothing else may
    /// store it.
    #[must_use]
    pub fn export_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.key.clone()
    }

    fn seal(&self, format: u8, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let nonce: [u8; NONCE_LEN] = kdf::random().map_err(|_| VaultError::Random)?;
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
            .map_err(|_| VaultError::Envelope)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(format);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, body) = sealed[1..].split_at(NONCE_LEN);
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Tampered)
    }

    fn state_aad(&self, format: u8) -> Vec<u8> {
        [STATE_DOMAIN, &[format], &self.id].concat()
    }

    fn page_aad(&self, format: u8, conversation: ConversationId, index: u32) -> Vec<u8> {
        [PAGE_DOMAIN, &[format], &self.id, conversation.as_bytes(), &index.to_le_bytes()].concat()
    }

    /// Seals a state record in the current format.
    pub fn seal_state(&self, contents: &StateContents) -> Result<Vec<u8>> {
        let envelope = encode_envelope(&contents_to_fields(contents)?)?;
        self.seal(STATE_FORMAT, &self.state_aad(STATE_FORMAT), &envelope)
    }

    /// Opens a state record of any format this version reads.
    pub fn open_state(&self, sealed: &[u8]) -> Result<StateContents> {
        let format = record_format(sealed, STATE_FORMAT)?;
        let plain = self.open(&self.state_aad(format), sealed)?;
        fields_to_contents(decode_envelope(&plain)?)
    }

    /// Seals one message page blob of the core for its place.
    pub fn seal_page(&self, conversation: ConversationId, index: u32, blob: &[u8]) -> Result<Vec<u8>> {
        self.seal(PAGE_FORMAT, &self.page_aad(PAGE_FORMAT, conversation, index), blob)
    }

    /// Opens a page record; fails if it was moved to another place.
    pub fn open_page(&self, conversation: ConversationId, index: u32, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let format = record_format(sealed, PAGE_FORMAT)?;
        self.open(&self.page_aad(format, conversation, index), sealed)
    }

    /// Wraps the data key under a new passphrase (a fresh salt each time).
    pub fn seal_passphrase_slot(&self, passphrase: &[u8]) -> Result<Vec<u8>> {
        let passphrase = normalized(passphrase)?;
        if !acceptable(&passphrase) {
            return Err(VaultError::WeakPassphrase);
        }
        let salt: [u8; SALT_LEN] = kdf::random().map_err(|_| VaultError::Random)?;
        let mut header = Vec::with_capacity(SLOT_LEN);
        header.push(SLOT_FORMAT);
        header.extend_from_slice(&self.id);
        for n in [ARGON2_M_KIB, ARGON2_PASSES, ARGON2_LANES] {
            header.extend_from_slice(&n.to_le_bytes());
        }
        header.extend_from_slice(&salt);
        let kek = argon2id(passphrase.as_bytes(), &salt, ARGON2_M_KIB, ARGON2_PASSES, ARGON2_LANES)?;
        let nonce: [u8; NONCE_LEN] = kdf::random().map_err(|_| VaultError::Random)?;
        let aad = [SLOT_DOMAIN, &header].concat();
        let sealed = XChaCha20Poly1305::new((&*kek).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &self.key[..], aad: &aad })
            .map_err(|_| VaultError::Envelope)?;
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&sealed);
        Ok(header)
    }

    /// Opens a passphrase slot. A wrong passphrase and a changed slot are
    /// the same failure.
    pub fn open_passphrase_slot(slot: &[u8], passphrase: &[u8]) -> Result<Self> {
        let format = *slot.first().ok_or(VaultError::Truncated)?;
        if format != SLOT_FORMAT {
            return Err(if format > SLOT_FORMAT { VaultError::NewerFormat } else { VaultError::UnknownFormat });
        }
        if slot.len() != SLOT_LEN {
            return Err(VaultError::Truncated);
        }
        let (header, rest) = slot.split_at(SLOT_HEADER_LEN);
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        let id: [u8; VAULT_ID_LEN] = header[1..1 + VAULT_ID_LEN].try_into().map_err(|_| VaultError::Truncated)?;
        let n = |at: usize| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]);
        let at = 1 + VAULT_ID_LEN;
        let (m_kib, passes, lanes) = (n(at), n(at + 4), n(at + 8));
        if !ACCEPTED_COSTS.contains(&(m_kib, passes, lanes)) {
            return Err(VaultError::Parameters);
        }
        let salt = &header[at + 12..];
        let kek = argon2id(normalized(passphrase)?.as_bytes(), salt, m_kib, passes, lanes)?;
        let aad = [SLOT_DOMAIN, header].concat();
        let key = Zeroizing::new(
            XChaCha20Poly1305::new((&*kek).into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: &aad })
                .map_err(|_| VaultError::WrongPassphrase)?,
        );
        let key: [u8; KEY_LEN] = key.as_slice().try_into().map_err(|_| VaultError::WrongPassphrase)?;
        Ok(Self { id, key: Zeroizing::new(key) })
    }
}

fn record_format(sealed: &[u8], current: u8) -> Result<u8> {
    if sealed.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(VaultError::Truncated);
    }
    match sealed[0] {
        f if f == current => Ok(f),
        f if f > current => Err(VaultError::NewerFormat),
        _ => Err(VaultError::UnknownFormat),
    }
}

fn argon2id(passphrase: &[u8], salt: &[u8], m_kib: u32, passes: u32, lanes: u32) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(m_kib, passes, lanes, Some(KEY_LEN)).map_err(|_| VaultError::Parameters)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|_| VaultError::Parameters)?;
    Ok(out)
}

/// NFKC form of a UTF-8 passphrase, so the same text typed on two
/// keyboards gives the same key.
fn normalized(passphrase: &[u8]) -> Result<Zeroizing<String>> {
    let text = core::str::from_utf8(passphrase).map_err(|_| VaultError::WrongPassphrase)?;
    Ok(Zeroizing::new(text.nfkc().collect()))
}

/// A floor, not a strength meter: the alphabet size of the character
/// classes in use raised to the length, a run of one character counted
/// once. Same rule as the web client's `passphraseBits`.
#[must_use]
pub fn passphrase_bits(passphrase: &str) -> u32 {
    let chars: Zeroizing<Vec<char>> = Zeroizing::new(passphrase.nfkc().collect());
    let mut alphabet = 0u32;
    if chars.iter().any(char::is_ascii_lowercase) {
        alphabet += 26;
    }
    if chars.iter().any(char::is_ascii_uppercase) {
        alphabet += 26;
    }
    if chars.iter().any(char::is_ascii_digit) {
        alphabet += 10;
    }
    if chars.iter().any(|c| matches!(c, ' '..='/' | ':'..='@' | '['..='`' | '{'..='~')) {
        alphabet += 33;
    }
    if chars.iter().any(|c| u32::from(*c) > 0x7f) {
        alphabet += 100;
    }
    if alphabet == 0 {
        return 0;
    }
    let runs = chars.iter().enumerate().filter(|(i, c)| *i == 0 || chars[i - 1] != **c).count();
    let bits = f64::from(u32::try_from(runs).unwrap_or(u32::MAX)) * f64::from(alphabet).log2();
    // Truncation is the intent: a floor.
    bits.floor() as u32
}

fn acceptable(normalized: &str) -> bool {
    normalized.chars().count() >= MIN_PASSPHRASE_CHARS && passphrase_bits(normalized) >= MIN_PASSPHRASE_BITS
}

/// True when `passphrase` (UTF-8) may protect a new slot.
#[must_use]
pub fn passphrase_acceptable(passphrase: &[u8]) -> bool {
    normalized(passphrase).is_ok_and(|p| acceptable(&p))
}

pub fn encode_envelope(fields: &[EnvelopeField]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![ENVELOPE_VERSION]);
    let mut seen = std::collections::BTreeSet::new();
    for field in fields {
        if field.tag == 0 || !seen.insert(field.tag) {
            return Err(VaultError::Envelope);
        }
        let len = u32::try_from(field.value.len()).map_err(|_| VaultError::Envelope)?;
        out.extend_from_slice(&field.tag.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&field.value);
    }
    Ok(out)
}

pub fn decode_envelope(bytes: &[u8]) -> Result<Vec<EnvelopeField>> {
    let (&version, mut rest) = bytes.split_first().ok_or(VaultError::Envelope)?;
    if version != ENVELOPE_VERSION {
        return Err(VaultError::Envelope);
    }
    let mut fields = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while !rest.is_empty() {
        if rest.len() < 6 {
            return Err(VaultError::Truncated);
        }
        let tag = u16::from_le_bytes([rest[0], rest[1]]);
        let len = usize::try_from(u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]])).map_err(|_| VaultError::Truncated)?;
        let body = &rest[6..];
        if len > body.len() {
            return Err(VaultError::Truncated);
        }
        if tag == 0 || !seen.insert(tag) {
            return Err(VaultError::Envelope);
        }
        fields.push(EnvelopeField { tag, value: body[..len].to_vec() });
        rest = &body[len..];
    }
    Ok(fields)
}

fn contents_to_fields(contents: &StateContents) -> Result<Vec<EnvelopeField>> {
    let mut fields = vec![EnvelopeField { tag: TAG_CORE_STATE, value: contents.core_state.to_vec() }];
    if let Some(ms) = contents.saved_at_ms {
        fields.push(EnvelopeField { tag: TAG_SAVED_AT_MS, value: ms.to_le_bytes().to_vec() });
    }
    if let Some(label) = &contents.label {
        if label.len() > MAX_LABEL_BYTES {
            return Err(VaultError::Envelope);
        }
        fields.push(EnvelopeField { tag: TAG_LABEL, value: label.as_bytes().to_vec() });
    }
    for field in &contents.extra {
        if matches!(field.tag, TAG_CORE_STATE | TAG_SAVED_AT_MS | TAG_LABEL) {
            return Err(VaultError::Envelope);
        }
        fields.push(field.clone());
    }
    Ok(fields)
}

fn fields_to_contents(fields: Vec<EnvelopeField>) -> Result<StateContents> {
    let mut core_state = None;
    let mut saved_at_ms = None;
    let mut label = None;
    let mut extra = Vec::new();
    for field in fields {
        match field.tag {
            TAG_CORE_STATE => core_state = Some(Zeroizing::new(field.value)),
            TAG_SAVED_AT_MS => {
                let ms: [u8; 8] = field.value.as_slice().try_into().map_err(|_| VaultError::Envelope)?;
                saved_at_ms = Some(u64::from_le_bytes(ms));
            }
            TAG_LABEL => {
                if field.value.len() > MAX_LABEL_BYTES {
                    return Err(VaultError::Envelope);
                }
                label = Some(String::from_utf8(field.value).map_err(|_| VaultError::Envelope)?);
            }
            _ => extra.push(field),
        }
    }
    Ok(StateContents {
        core_state: core_state.ok_or(VaultError::Envelope)?,
        saved_at_ms,
        label,
        extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &[u8] = b"correct horse battery staple 7";

    fn contents() -> StateContents {
        StateContents {
            core_state: Zeroizing::new(b"core state".to_vec()),
            saved_at_ms: Some(1_761_264_000_000),
            label: Some("alice".into()),
            extra: vec![EnvelopeField { tag: 900, value: vec![1, 2, 3] }],
        }
    }

    #[test]
    fn state_round_trip_keeps_unknown_fields() {
        let vault = Vault::create().unwrap();
        let opened = vault.open_state(&vault.seal_state(&contents()).unwrap()).unwrap();
        assert_eq!(opened, contents());
    }

    #[test]
    fn records_do_not_open_in_another_vault_or_place() {
        let a = Vault::create().unwrap();
        let b = Vault::from_parts(kdf::random().unwrap(), a.export_key());
        assert_eq!(b.open_state(&a.seal_state(&contents()).unwrap()), Err(VaultError::Tampered));
        let c1 = ConversationId::from_bytes([1; 16]);
        let c2 = ConversationId::from_bytes([2; 16]);
        let page = a.seal_page(c1, 0, b"page").unwrap();
        assert_eq!(&a.open_page(c1, 0, &page).unwrap()[..], b"page");
        assert_eq!(a.open_page(c1, 1, &page), Err(VaultError::Tampered));
        assert_eq!(a.open_page(c2, 0, &page), Err(VaultError::Tampered));
        // A page is not a state record, even with the same key and id.
        assert_eq!(a.open_state(&page), Err(VaultError::Tampered));
    }

    #[test]
    fn every_flipped_bit_is_refused() {
        let vault = Vault::create().unwrap();
        let sealed = vault.seal_state(&contents()).unwrap();
        for i in 1..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(vault.open_state(&bad), Err(VaultError::Tampered), "byte {i}");
        }
        let mut newer = sealed.clone();
        newer[0] = STATE_FORMAT + 1;
        assert_eq!(vault.open_state(&newer), Err(VaultError::NewerFormat));
        newer[0] = 0;
        assert_eq!(vault.open_state(&newer), Err(VaultError::UnknownFormat));
        assert_eq!(vault.open_state(&sealed[..40]), Err(VaultError::Truncated));
    }

    #[test]
    fn passphrase_slot_opens_only_with_its_passphrase() {
        let vault = Vault::create().unwrap();
        let slot = vault.seal_passphrase_slot(PASSPHRASE).unwrap();
        let opened = Vault::open_passphrase_slot(&slot, PASSPHRASE).unwrap();
        assert_eq!(opened.id(), vault.id());
        assert_eq!(*opened.export_key(), *vault.export_key());
        assert!(matches!(Vault::open_passphrase_slot(&slot, b"correct horse battery staple 8"), Err(VaultError::WrongPassphrase)));
        // Same text in another Unicode form: the fullwidth digit is NFKC "7".
        let fullwidth = "correct horse battery staple \u{ff17}";
        assert!(Vault::open_passphrase_slot(&slot, fullwidth.as_bytes()).is_ok());
    }

    #[test]
    fn hostile_slots_are_refused_before_argon2() {
        let vault = Vault::create().unwrap();
        let slot = vault.seal_passphrase_slot(PASSPHRASE).unwrap();
        let mut huge = slot.clone();
        huge[17..21].copy_from_slice(&(4u32 << 20).to_le_bytes());
        assert!(matches!(Vault::open_passphrase_slot(&huge, PASSPHRASE), Err(VaultError::Parameters)));
        let mut passes = slot.clone();
        passes[21..25].copy_from_slice(&1000u32.to_le_bytes());
        assert!(matches!(Vault::open_passphrase_slot(&passes, PASSPHRASE), Err(VaultError::Parameters)));
        // Costs Argon2 would accept but this code never writes, cheaper or
        // dearer, are refused too.
        for (at, value) in [(17, ARGON2_M_KIB * 2), (17, 8 * 1024), (21, 16), (21, 1), (25, 8), (25, 2)] {
            let mut other = slot.clone();
            other[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
            assert!(matches!(Vault::open_passphrase_slot(&other, PASSPHRASE), Err(VaultError::Parameters)), "{at} {value}");
        }
        // A changed id or salt fails as a wrong passphrase would.
        let mut moved = slot.clone();
        moved[1] ^= 1;
        assert!(matches!(Vault::open_passphrase_slot(&moved, PASSPHRASE), Err(VaultError::WrongPassphrase)));
        assert!(matches!(Vault::open_passphrase_slot(&slot[..slot.len() - 1], PASSPHRASE), Err(VaultError::Truncated)));
        let mut newer = slot;
        newer[0] = 2;
        assert!(matches!(Vault::open_passphrase_slot(&newer, PASSPHRASE), Err(VaultError::NewerFormat)));
    }

    #[test]
    fn weak_passphrases_are_refused() {
        let vault = Vault::create().unwrap();
        assert!(matches!(vault.seal_passphrase_slot(b"short"), Err(VaultError::WeakPassphrase)));
        assert!(matches!(vault.seal_passphrase_slot(b"aaaaaaaaaaaaaaaaaaaa"), Err(VaultError::WeakPassphrase)));
        assert!(!passphrase_acceptable(&[0xff, 0xfe]));
        assert!(passphrase_acceptable(PASSPHRASE));
        // 12 lowercase letters: 12 * log2(26) = 56.4 bits, under the floor.
        assert_eq!(passphrase_bits("abcdefghijkl"), 56);
    }

    #[test]
    fn envelopes_reject_duplicates_and_overruns() {
        let field = |tag| EnvelopeField { tag, value: vec![0] };
        assert_eq!(encode_envelope(&[field(1), field(1)]), Err(VaultError::Envelope));
        assert_eq!(encode_envelope(&[field(0)]), Err(VaultError::Envelope));
        let mut bytes = encode_envelope(&[field(1)]).unwrap().to_vec();
        bytes[3] = 9;
        assert_eq!(decode_envelope(&bytes), Err(VaultError::Truncated));
        assert_eq!(decode_envelope(&[ENVELOPE_VERSION, 1, 0, 0]), Err(VaultError::Truncated));
        assert_eq!(decode_envelope(&[2]), Err(VaultError::Envelope));
        assert_eq!(fields_to_contents(vec![field(2)]).err(), Some(VaultError::Envelope));
    }
}
