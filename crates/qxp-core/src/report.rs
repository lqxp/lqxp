//! Reports to the server's admins: a message, a person, a room or a bug.
//!
//! The reporter's app shows a pile of texts and seals exactly those, once
//! for each admin device that reads reports. Every report has the same
//! size, so the server cannot tell a bug from a threat.
//!
//! ```text
//! text  = version 1 ‖ number 16 ‖ kind u8 ‖ reason u8 ‖ place u8
//!         ‖ name (u8 ≤ 64) ‖ @name (u8 ≤ 32) ‖ room (u8 ≤ 64)
//!         ‖ post (u8 0, or 1 ‖ channel id 32 ‖ position u64)
//!         ‖ count u8 ≤ 3 ‖ count × (flags u8 ‖ u16 ≤ 900)
//!         ‖ words (u16 ≤ 1000) ‖ diagnostics (u16 ≤ 1000) ‖ zeros
//!         4 096 bytes, a length before each text
//! part  = HPKE base mode (X-Wing, HKDF-SHA-256, ChaCha20-Poly1305), no AAD,
//!         info = "qxp/report/v1" ‖ server 32 ‖ list 32
//! list  = SHA-256("qxp/report-readers/v1" ‖ the keys in order)
//! page  = waiting u32 ‖ count u8 ≤ 10 ‖ count × (id u64 ‖ day u32
//!         ‖ last day u32 ‖ done u8 ‖ list 32 ‖ part)
//! ```
//!
//! Nothing here proves who wrote a quoted message, or that it was written.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use qxp_wire::body::{REPORT_KEY_LEN, REPORT_MAX_READERS, REPORT_PART_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::noise::StaticPublic;
use crate::sig::MlDsa65Key;
use crate::{kdf, CoreError, Result};

pub const VERSION: u8 = 1;
pub const TEXT_LEN: usize = 4_096;
pub const MAX_NAME: usize = 64;
pub const MAX_AT_NAME: usize = 32;
pub const MAX_MESSAGES: usize = 3;
pub const MAX_MESSAGE: usize = 900;
pub const MAX_WORDS: usize = 1_000;
/// Error codes listed in a bug report.
pub const MAX_CODES: usize = 8;

const ENC_LEN: usize = 1_120;
const INFO: &[u8] = b"qxp/report/v1";
const LIST_DOMAIN: &[u8] = b"qxp/report-readers/v1";
const KEY_INFO: &[u8] = b"qxp/admin-report-key/v1";
const _: () = assert!(REPORT_PART_LEN == ENC_LEN + TEXT_LEN + 16);
/// The longest report of a person: every field full.
const _: () = assert!(1 + 16 + 3 + 2 * (1 + MAX_NAME) + 1 + MAX_AT_NAME + 41 + 1 + MAX_MESSAGES * (3 + MAX_MESSAGE) + 2 + MAX_WORDS + 2 <= TEXT_LEN);

macro_rules! codes {
    ($(#[$doc:meta])* $name:ident { $($variant:ident = $code:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
        #[serde(rename_all = "camelCase")]
        #[repr(u8)]
        pub enum $name { $($variant = $code),+ }

        impl $name {
            /// A code of a newer app is `Unsupported`: the reader says to
            /// update, and never hides the report.
            fn from_code(code: u8) -> Result<Self> {
                match code {
                    $($code => Ok(Self::$variant),)+
                    _ => Err(CoreError::Unsupported),
                }
            }
        }
    };
}

codes!(
    /// What is reported. A contest is the message of a suspended person: it
    /// comes through the Guichet, never as a report.
    ReportKind { Message = 1, Person = 2, Room = 3, Bug = 4, Contest = 5 }
);
codes!(
    /// Why; `None` for a bug and a contest only.
    ReportReason { None = 0, Spam = 1, Harassment = 2, Illegal = 3, Other = 4, Impersonation = 5 }
);
codes!(
    /// Where it happened.
    ReportPlace { None = 0, Private = 1, Group = 2, Ker = 3, PublicChannel = 4 }
);

const FLAG_CUT: u8 = 1;
const FLAG_EDITED: u8 = 2;
const FLAG_ATTACHMENT: u8 = 4;

/// A message quoted in a report, as the reporter's app had it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub struct ReportedMessage {
    pub text: String,
    /// The end is missing: too long.
    pub cut: bool,
    pub edited: bool,
    /// It had a photo or a file, which is not sent.
    pub attachment: bool,
}

/// A post of a public channel, which the admin's app can open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Post {
    pub channel: [u8; 32],
    pub position: u64,
}

/// One report, as shown before it is sent and as an admin reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Drawn once for each report: two admins, or one admin given the same
    /// report twice, can tell it is the same.
    pub number: [u8; 16],
    pub kind: ReportKind,
    pub reason: ReportReason,
    pub place: ReportPlace,
    /// The name the person shows, never the reporter's nickname for them.
    pub name: String,
    pub at_name: String,
    pub room: String,
    pub post: Option<Post>,
    pub messages: Vec<ReportedMessage>,
    pub words: String,
    pub diagnostics: String,
}

/// `text` with every control, direction and invisible character replaced
/// by a visible mark; line breaks stay, and so do the joiners of emoji and
/// of Persian or Indic words.
#[must_use]
pub fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| match c {
            '\n' => '\n',
            '\r' | '\u{2028}' | '\u{2029}' | '\u{85}' => '\n',
            '\t' => ' ',
            _ if c.is_control() => char::REPLACEMENT_CHARACTER,
            '\u{61c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' => {
                char::REPLACEMENT_CHARACTER
            }
            // Letters without a shape: blank names, and names that look the
            // same and are not.
            '\u{ad}' | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{3164}' | '\u{ffa0}' => char::REPLACEMENT_CHARACTER,
            // Tags, and variation selectors past those of emoji.
            '\u{e0000}'..='\u{e01ef}' => char::REPLACEMENT_CHARACTER,
            _ => c,
        })
        .collect()
}

/// The longest start of `text` in `max` bytes that ends between two
/// characters.
fn cut(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `text`, already clean, in `max` bytes; one that is too long ends with
/// "…": two long names must not pass for the same one.
fn fit(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    format!("{}…", cut(text, max - '…'.len_utf8()))
}

/// [`clean`] for a name, which has one line.
fn clean_line(text: &str) -> String {
    clean(text).replace('\n', " ")
}

impl Report {
    /// The report the person reads and sends: texts cleaned, then cut to
    /// their bounds, what is cut marked so. A second pass changes nothing.
    #[must_use]
    pub fn prepare(mut self) -> Self {
        self.name = fit(&clean_line(&self.name), MAX_NAME);
        self.at_name = fit(&clean_line(&self.at_name), MAX_AT_NAME);
        self.room = fit(&clean_line(&self.room), MAX_NAME);
        self.words = fit(&clean(&self.words), MAX_WORDS);
        self.diagnostics = fit(&clean(&self.diagnostics), MAX_WORDS);
        for m in &mut self.messages {
            let text = clean(&m.text);
            let kept = cut(&text, MAX_MESSAGE);
            m.cut |= kept.len() < text.len();
            m.text = kept.to_owned();
        }
        self
    }

    /// A field that its kind does not have would leave without being
    /// shown.
    fn fits_its_kind(&self) -> bool {
        let quoted = self.messages.len() <= MAX_MESSAGES;
        let about_people = self.reason != ReportReason::None && self.diagnostics.is_empty();
        let post = self.post.is_none() || self.place == ReportPlace::PublicChannel;
        let about_nobody = self.reason == ReportReason::None
            && self.place == ReportPlace::None
            && self.messages.is_empty()
            && self.post.is_none()
            && [&self.name, &self.at_name, &self.room].into_iter().all(String::is_empty);
        match self.kind {
            ReportKind::Message => quoted && about_people && post && !self.messages.is_empty(),
            ReportKind::Person => quoted && about_people && post,
            ReportKind::Room => {
                quoted && about_people && post && !self.room.is_empty() && self.name.is_empty() && self.at_name.is_empty()
            }
            ReportKind::Bug => about_nobody && !(self.words.is_empty() && self.diagnostics.is_empty()),
            ReportKind::Contest => about_nobody && self.diagnostics.is_empty() && !self.words.is_empty(),
        }
    }

    /// The bytes to seal. `Invalid` for a report that is not
    /// [`Self::prepare`]d: what was shown would not be what is sent.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.fits_its_kind() || self.clone().prepare() != *self {
            return Err(CoreError::Invalid);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(TEXT_LEN));
        out.push(VERSION);
        out.extend_from_slice(&self.number);
        out.extend_from_slice(&[self.kind as u8, self.reason as u8, self.place as u8]);
        for text in [&self.name, &self.at_name, &self.room] {
            out.push(u8::try_from(text.len()).map_err(|_| CoreError::TooLarge)?);
            out.extend_from_slice(text.as_bytes());
        }
        out.push(u8::from(self.post.is_some()));
        if let Some(post) = &self.post {
            out.extend_from_slice(&post.channel);
            out.extend_from_slice(&post.position.to_be_bytes());
        }
        let long = |out: &mut Vec<u8>, text: &str| -> Result<()> {
            out.extend_from_slice(&u16::try_from(text.len()).map_err(|_| CoreError::TooLarge)?.to_be_bytes());
            out.extend_from_slice(text.as_bytes());
            Ok(())
        };
        out.push(u8::try_from(self.messages.len()).map_err(|_| CoreError::TooLarge)?);
        for m in &self.messages {
            let flag = |on: bool, bit: u8| if on { bit } else { 0 };
            out.push(flag(m.cut, FLAG_CUT) | flag(m.edited, FLAG_EDITED) | flag(m.attachment, FLAG_ATTACHMENT));
            long(&mut out, &m.text)?;
        }
        long(&mut out, &self.words)?;
        long(&mut out, &self.diagnostics)?;
        if out.len() > TEXT_LEN {
            return Err(CoreError::TooLarge);
        }
        out.resize(TEXT_LEN, 0);
        Ok(out)
    }

    /// Reads a report another app wrote. Its characters never refuse it:
    /// they are cleaned again here. `Unsupported`: written by a newer app;
    /// `Invalid`: not a report.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TEXT_LEN {
            return Err(CoreError::Invalid);
        }
        let mut r = Fields(bytes);
        if r.u8()? != VERSION {
            return Err(CoreError::Unsupported);
        }
        let number = r.array()?;
        let kind = ReportKind::from_code(r.u8()?)?;
        let reason = ReportReason::from_code(r.u8()?)?;
        let place = ReportPlace::from_code(r.u8()?)?;
        let mut short = |max: usize| -> Result<String> {
            let len = usize::from(r.u8()?);
            Ok(clean_line(&r.text(len, max)?))
        };
        let (name, at_name, room) = (short(MAX_NAME)?, short(MAX_AT_NAME)?, short(MAX_NAME)?);
        let post = match r.u8()? {
            0 => None,
            1 => Some(Post { channel: r.array()?, position: u64::from_be_bytes(r.array()?) }),
            _ => return Err(CoreError::Invalid),
        };
        let count = usize::from(r.u8()?);
        if count > MAX_MESSAGES {
            return Err(CoreError::Invalid);
        }
        let mut messages = Vec::with_capacity(count);
        for _ in 0..count {
            let flags = r.u8()?;
            if flags & !(FLAG_CUT | FLAG_EDITED | FLAG_ATTACHMENT) != 0 {
                return Err(CoreError::Unsupported);
            }
            let len = usize::from(u16::from_be_bytes(r.array()?));
            messages.push(ReportedMessage {
                text: r.text(len, MAX_MESSAGE)?,
                cut: flags & FLAG_CUT != 0,
                edited: flags & FLAG_EDITED != 0,
                attachment: flags & FLAG_ATTACHMENT != 0,
            });
        }
        let mut long = || -> Result<String> {
            let len = usize::from(u16::from_be_bytes(r.array()?));
            r.text(len, MAX_WORDS)
        };
        let (words, diagnostics) = (long()?, long()?);
        if r.0.iter().any(|b| *b != 0) {
            return Err(CoreError::Invalid);
        }
        Ok(Self { number, kind, reason, place, name, at_name, room, post, messages, words, diagnostics })
    }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(CoreError::Invalid)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| CoreError::Invalid)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn text(&mut self, len: usize, max: usize) -> Result<String> {
        if len > max {
            return Err(CoreError::Invalid);
        }
        Ok(clean(&String::from_utf8_lossy(self.take(len)?)))
    }
}

/// What a report's seal names the server by: its pinned identity key.
#[must_use]
pub fn server_hash(guichet: &StaticPublic) -> [u8; 32] {
    kdf::sha256(&[&guichet.to_bytes()])
}

#[must_use]
pub fn list_hash<'a>(keys: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let parts: Vec<&[u8]> = std::iter::once(LIST_DOMAIN).chain(keys).collect();
    kdf::sha256(&parts)
}

fn info(server: &[u8; 32], list: &[u8; 32]) -> Vec<u8> {
    [INFO, server, list].concat()
}

fn seal_to(key: &[u8], text: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    let key = <XWing as hpke::Kem>::PublicKey::from_bytes(key).map_err(|_| CoreError::Invalid)?;
    let (enc, mut ctx) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &key, info).map_err(|_| CoreError::Invalid)?;
    let mut part = enc.to_bytes().to_vec();
    part.extend_from_slice(&ctx.seal(text, b"").map_err(|_| CoreError::Invalid)?);
    if part.len() != REPORT_PART_LEN {
        return Err(CoreError::Invalid);
    }
    Ok(part)
}

/// Whether something can be sealed for `key`: the server refuses any other
/// key of an admin device.
#[must_use]
pub fn usable_key(key: &[u8]) -> bool {
    seal_to(key, &[0; TEXT_LEN], b"").is_ok()
}

/// `text` sealed for each of `keys`, in their order, and the hash of the
/// list. A key nothing can be sealed for gets random bytes of the same
/// length: one bad key must not keep the others from reading. `Invalid`
/// when none can be used.
pub fn seal(text: &[u8], keys: &[&[u8]], server: &[u8; 32]) -> Result<([u8; 32], Vec<u8>)> {
    if text.len() != TEXT_LEN || keys.is_empty() || keys.len() > REPORT_MAX_READERS {
        return Err(CoreError::Invalid);
    }
    let list = list_hash(keys.iter().copied());
    let info = info(server, &list);
    let mut parts = Vec::with_capacity(keys.len() * REPORT_PART_LEN);
    let mut sealed = false;
    for key in keys {
        match seal_to(key, text, &info) {
            Ok(part) => {
                sealed = true;
                parts.extend_from_slice(&part);
            }
            Err(_) => parts.extend_from_slice(&kdf::random::<REPORT_PART_LEN>()?),
        }
    }
    if !sealed {
        return Err(CoreError::Invalid);
    }
    Ok((list, parts))
}

/// The key with which one admin device reads reports, derived from its
/// admin key: nothing more to store.
pub struct ReaderKey {
    secret: <XWing as hpke::Kem>::PrivateKey,
    public: [u8; REPORT_KEY_LEN],
}

impl ReaderKey {
    pub fn derive(admin: &MlDsa65Key) -> Result<Self> {
        let seed = Zeroizing::new(kdf::hkdf::<32>(admin.seed(), b"", KEY_INFO)?);
        let (secret, public) = XWing::derive_keypair(&seed[..]);
        Ok(Self { secret, public: public.to_bytes().as_slice().try_into().map_err(|_| CoreError::Invalid)? })
    }

    #[must_use]
    pub const fn public(&self) -> &[u8; REPORT_KEY_LEN] {
        &self.public
    }

    /// Opens this device's part of a report. `list`: the hash kept with
    /// it, of the readers when it was sealed. `Invalid` for a contest,
    /// which never comes as a report. The fields may be foreign to the
    /// kind: a modified app wrote what it wanted, so show each one filled.
    pub fn open(&self, part: &[u8], list: &[u8; 32], server: &[u8; 32]) -> Result<Report> {
        let (enc, sealed) = part.split_at_checked(ENC_LEN).ok_or(CoreError::Invalid)?;
        let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| CoreError::Invalid)?;
        let mut ctx =
            hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeR::Base, &self.secret, &enc, &info(server, list))
                .map_err(|_| CoreError::AuthFailed)?;
        let text = Zeroizing::new(ctx.open(sealed, b"").map_err(|_| CoreError::AuthFailed)?);
        let report = Report::decode(&text)?;
        if report.kind == ReportKind::Contest {
            return Err(CoreError::Invalid);
        }
        Ok(report)
    }
}

/// Short code of a reader's key, for admins to compare.
#[must_use]
pub fn reader_code(key: &[u8]) -> String {
    let h = hex::encode(&kdf::sha256(&[KEY_INFO, key])[..4]).to_uppercase();
    format!("{} {}", &h[..4], &h[4..])
}

/// Reports in one page of the admins' list.
pub const PAGE: usize = 10;
const ENTRY_LEN: usize = 8 + 4 + 4 + 1 + 32 + REPORT_PART_LEN;

/// One report of the list, still sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedReport {
    pub id: u64,
    /// UTC day it arrived, the only time the server keeps.
    pub day: u32,
    /// Day after which it is erased.
    pub last_day: u32,
    /// Marked by this admin device, for itself.
    pub done: bool,
    pub list: [u8; 32],
    pub part: Vec<u8>,
}

/// Newest first; the next page is asked for before the last id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportPage {
    /// Reports this device has not marked done, on every page.
    pub waiting: u32,
    pub reports: Vec<SealedReport>,
}

impl ReportPage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.reports.len() > PAGE || self.reports.iter().any(|r| r.part.len() != REPORT_PART_LEN) {
            return Err(CoreError::Invalid);
        }
        let mut out = Vec::with_capacity(5 + self.reports.len() * ENTRY_LEN);
        out.extend_from_slice(&self.waiting.to_be_bytes());
        out.push(u8::try_from(self.reports.len()).map_err(|_| CoreError::TooLarge)?);
        for r in &self.reports {
            out.extend_from_slice(&r.id.to_be_bytes());
            out.extend_from_slice(&r.day.to_be_bytes());
            out.extend_from_slice(&r.last_day.to_be_bytes());
            out.push(u8::from(r.done));
            out.extend_from_slice(&r.list);
            out.extend_from_slice(&r.part);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Fields(bytes);
        let waiting = u32::from_be_bytes(r.array()?);
        let count = usize::from(r.u8()?);
        if count > PAGE || r.0.len() != count * ENTRY_LEN {
            return Err(CoreError::Invalid);
        }
        let mut reports = Vec::with_capacity(count);
        for _ in 0..count {
            reports.push(SealedReport {
                id: u64::from_be_bytes(r.array()?),
                day: u32::from_be_bytes(r.array()?),
                last_day: u32::from_be_bytes(r.array()?),
                done: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(CoreError::Invalid),
                },
                list: r.array()?,
                part: r.take(REPORT_PART_LEN)?.to_vec(),
            });
        }
        Ok(Self { waiting, reports })
    }
}

/// System an app runs on, as a bug report names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum System {
    Android,
    Ios,
    Linux,
    Windows,
    Macos,
    Web,
}

impl System {
    const fn name(self) -> &'static str {
        match self {
            Self::Android => "Android",
            Self::Ios => "iOS",
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::Macos => "macOS",
            Self::Web => "Web",
        }
    }
}

/// What a bug report adds to the person's words. Every field is a number,
/// a choice or a code of a closed list: no name, address or text of an
/// error has a way in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub version: String,
    pub system: System,
    /// Major version of the system, 0 when unknown.
    pub system_major: u16,
    pub maximum: bool,
    pub tor: bool,
    /// Last errors, newest first, and how often each came.
    pub errors: Vec<(crate::model::ErrorCode, u32)>,
}

impl Diagnostics {
    /// The text the person reads before it leaves.
    pub fn text(&self) -> Result<String> {
        let version = self.version.as_bytes();
        // "1.0.0-alpha.3": digits and lower-case words between dots.
        if !(1..=24).contains(&version.len())
            || !version[0].is_ascii_digit()
            || !version.iter().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || matches!(b, b'.' | b'-'))
        {
            return Err(CoreError::Invalid);
        }
        let mut out = format!("QxChat {}\n{}", self.version, self.system.name());
        if self.system_major != 0 {
            out.push_str(&format!(" {}", self.system_major));
        }
        out.push_str(if self.maximum { "\nMaximum" } else { "\nStandard" });
        out.push_str(if self.tor { ", Tor" } else { ", no Tor" });
        for (code, n) in self.errors.iter().take(MAX_CODES) {
            out.push_str(&format!("\n{} x{n}", code.name()));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    const SERVER: [u8; 32] = [9; 32];

    fn admin(n: u8) -> ReaderKey {
        ReaderKey::derive(&MlDsa65Key::from_seed(&[n; 32])).unwrap()
    }

    fn threat() -> Report {
        Report {
            number: [3; 16],
            kind: ReportKind::Message,
            reason: ReportReason::Harassment,
            place: ReportPlace::Private,
            name: "Yann Le Bihan".into(),
            at_name: "yann.lb".into(),
            room: String::new(),
            post: None,
            messages: vec![ReportedMessage { text: "Give me your password.\nTonight.".into(), edited: true, ..ReportedMessage::default() }],
            words: "He writes to my sister too".into(),
            diagnostics: String::new(),
        }
    }

    fn bug() -> Report {
        Report {
            kind: ReportKind::Bug,
            reason: ReportReason::None,
            place: ReportPlace::None,
            name: String::new(),
            at_name: String::new(),
            messages: Vec::new(),
            words: "The camera stays black".into(),
            diagnostics: "QxChat 1.0.0".into(),
            ..threat()
        }
    }

    #[test]
    fn a_hidden_mark_never_blocks_a_report() {
        // The person reported chose these characters.
        let hostile = "I will\u{202e} find\u{200b} you\u{0}\u{7}\r\nto\u{2066}day\u{2028}bye\u{e0041}";
        let mut r = threat();
        r.messages[0].text = hostile.into();
        r.name = "Ya\u{202e}nn\nadmin".into();
        assert_eq!(r.encode().unwrap_err(), CoreError::Invalid, "what was shown is what is sent");
        let r = r.prepare();
        assert_eq!(r.messages[0].text, "I will\u{fffd} find\u{fffd} you\u{fffd}\u{fffd}\nto\u{fffd}day\nbye\u{fffd}");
        assert_eq!(r.name, "Ya\u{fffd}nn admin");
        assert_eq!(Report::decode(&r.encode().unwrap()).unwrap(), r);
        // Ordinary writing keeps its letters: Hebrew, Persian with a
        // joiner, a family of emoji.
        for text in ["\u{5e9}\u{5dc}\u{5d5}\u{5dd}", "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}", "\u{1f469}\u{200d}\u{1f467}"] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn a_line_break_in_a_name_never_blocks_a_report() {
        // The person reported chose their name, and the title of a room.
        for c in ['\u{2028}', '\u{2029}', '\u{85}', '\n', '\r'] {
            let hostile = format!("Ya{c}nn");
            let mut r = threat();
            (r.name, r.at_name, r.room) = (hostile.clone(), hostile.clone(), hostile);
            let r = r.prepare();
            assert_eq!([&r.name, &r.at_name, &r.room], ["Ya nn"; 3], "{c:?}");
            assert_eq!(r.clone().prepare(), r, "{c:?}");
            assert_eq!(Report::decode(&r.encode().unwrap()).unwrap(), r, "{c:?}");
        }
    }

    #[test]
    fn a_modified_app_adds_no_line_to_a_name() {
        let mut bytes = threat().encode().unwrap();
        let at = bytes.windows(4).position(|w| w == b"Yann").unwrap();
        bytes[at + 4] = b'\n';
        bytes[at + 7..at + 10].copy_from_slice("\u{2028}".as_bytes());
        assert_eq!(Report::decode(&bytes).unwrap().name, "Yann Le han");
    }

    #[test]
    fn invisible_characters_are_shown() {
        for c in [
            '\u{ad}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{180e}', '\u{3164}', '\u{ffa0}', '\u{e0100}', '\u{e01ef}', '\u{200b}',
        ] {
            assert_eq!(clean(&format!("a{c}b")), "a\u{fffd}b", "{:x}", u32::from(c));
        }
    }

    #[test]
    fn a_cut_name_says_so() {
        // Two people whose names differ after the bound only.
        let long = "я".repeat(MAX_NAME);
        let r = Report { name: long.clone(), room: long.clone(), words: "я".repeat(MAX_WORDS), ..threat() }.prepare();
        for (text, max) in [(&r.name, MAX_NAME), (&r.room, MAX_NAME), (&r.words, MAX_WORDS)] {
            assert!(text.ends_with("я…") && (max - 1..=max).contains(&text.len()), "{text}");
        }
        assert_eq!(r.clone().prepare(), r);
        assert!(r.encode().is_ok());
        // One that fits exactly is whole.
        let whole = "я".repeat(MAX_NAME / 2);
        assert_eq!(Report { name: whole.clone(), ..threat() }.prepare().name, whole);
    }

    #[test]
    fn a_contest_is_never_read_as_a_report() {
        let a = admin(1);
        let contest = Report { kind: ReportKind::Contest, diagnostics: String::new(), ..bug() };
        let (list, part) = seal(&contest.encode().unwrap(), &[a.public()], &SERVER).unwrap();
        assert_eq!(a.open(&part, &list, &SERVER).unwrap_err(), CoreError::Invalid);
    }

    #[test]
    fn an_admin_reads_a_report_whose_app_cleaned_nothing() {
        // Written by a modified app: a hidden mark, then bytes that are not text.
        let good = threat();
        let mut bytes = good.encode().unwrap();
        let at = bytes.windows(4).position(|w| w == b"Give").unwrap();
        bytes[at..at + 3].copy_from_slice("\u{202e}".as_bytes());
        bytes[at + 5] = 0xff;
        let read = Report::decode(&bytes).unwrap();
        assert_eq!(read.messages[0].text, "\u{fffd}e \u{fffd}e your password.\nTonight.");
    }

    #[test]
    fn long_texts_are_cut_between_characters_and_marked() {
        let mut r = threat();
        r.messages = vec![ReportedMessage { text: "é".repeat(MAX_MESSAGE), ..ReportedMessage::default() }; 3];
        // One byte of offset, so a bound falls inside a character.
        r.messages[1].text.insert(0, 'x');
        r.words = "w".repeat(MAX_WORDS + 1);
        r.name = "€".repeat(MAX_NAME);
        r.at_name = "n".repeat(MAX_AT_NAME + 1);
        r.room = "r".repeat(MAX_NAME + 1);
        r.place = ReportPlace::PublicChannel;
        r.post = Some(Post { channel: [1; 32], position: u64::MAX });
        let r = r.prepare();
        assert!(r.messages.iter().all(|m| m.cut && m.text.len() <= MAX_MESSAGE));
        assert_eq!(r.messages[1].text.len(), MAX_MESSAGE - 1);
        assert_eq!(r.clone().prepare(), r);
        assert_eq!(Report::decode(&r.encode().unwrap()).unwrap(), r, "the longest report fits");
        // Cleaning lengthens a text: it is cut after.
        let r = Report { words: "\u{61c}".repeat(MAX_WORDS / 2), ..threat() }.prepare();
        assert!(r.encode().is_ok() && r.words.len() <= MAX_WORDS);
    }

    #[test]
    fn a_report_of_a_newer_app_says_so_and_damage_is_refused() {
        let good = threat().encode().unwrap();
        let with = |at: usize, value: u8| {
            let mut b = good.to_vec();
            b[at] = value;
            Report::decode(&b).unwrap_err()
        };
        // Version, kind, reason, place, then the flags of the message.
        for (at, value) in [(0, 2), (17, 6), (18, 6), (19, 5), (20 + 14 + 8 + 1 + 1 + 1, 8)] {
            assert_eq!(with(at, value), CoreError::Unsupported, "byte {at}");
        }
        assert_eq!(with(20, 65), CoreError::Invalid, "a name past its bound");
        assert_eq!(with(20 + 14 + 8 + 1 + 1, 4), CoreError::Invalid, "four messages");
        assert_eq!(with(TEXT_LEN - 1, 1), CoreError::Invalid, "padding");
        assert_eq!(Report::decode(&good[1..]).unwrap_err(), CoreError::Invalid);
        assert_eq!(Report::decode(&[]).unwrap_err(), CoreError::Invalid);
    }

    #[test]
    fn a_field_foreign_to_its_kind_does_not_leave() {
        assert!(bug().encode().is_ok());
        let contest = Report { kind: ReportKind::Contest, diagnostics: String::new(), ..bug() };
        assert_eq!(Report::decode(&contest.encode().unwrap()).unwrap(), contest);
        let room = Report { kind: ReportKind::Room, name: String::new(), at_name: String::new(), room: "Korriganed".into(), ..threat() };
        assert!(room.encode().is_ok());
        let post = Some(Post { channel: [1; 32], position: 1 });
        for (why, r) in [
            ("a bug with a name", Report { name: "Yann".into(), ..bug() }),
            ("a bug with a message", Report { messages: threat().messages, ..bug() }),
            ("a bug with a place", Report { place: ReportPlace::Group, ..bug() }),
            ("a contest with diagnostics", Report { kind: ReportKind::Contest, ..bug() }),
            ("a contest with a reason", Report { reason: ReportReason::Other, ..contest.clone() }),
            ("a contest that names somebody", Report { name: "Yann".into(), ..contest.clone() }),
            ("an empty contest", Report { words: String::new(), ..contest }),
            ("an empty bug", Report { words: String::new(), diagnostics: String::new(), ..bug() }),
            ("a person with diagnostics", Report { diagnostics: "QxChat 1".into(), ..threat() }),
            ("a person for a bug", Report { reason: ReportReason::None, ..threat() }),
            ("a message report without one", Report { messages: Vec::new(), ..threat() }),
            ("four messages", Report { messages: vec![ReportedMessage::default(); 4], ..threat() }),
            ("a room without a name", Report { room: String::new(), ..room.clone() }),
            ("a room with a person", Report { name: "Yann".into(), ..room }),
            ("a post outside a public channel", Report { post, ..threat() }),
        ] {
            assert_eq!(r.encode().unwrap_err(), CoreError::Invalid, "{why}");
        }
    }

    #[test]
    fn every_reader_opens_its_part_and_nobody_else() {
        let (a, b, stranger) = (admin(1), admin(2), admin(3));
        let text = threat().encode().unwrap();
        let (list, parts) = seal(&text, &[a.public(), b.public()], &SERVER).unwrap();
        assert_eq!(parts.len(), 2 * REPORT_PART_LEN);
        let (first, second) = parts.split_at(REPORT_PART_LEN);
        assert_eq!(a.open(first, &list, &SERVER).unwrap(), threat());
        assert_eq!(b.open(second, &list, &SERVER).unwrap(), threat());
        assert!(a.open(second, &list, &SERVER).is_err() && stranger.open(first, &list, &SERVER).is_err());
        // Another server, another list, or a damaged part.
        assert!(a.open(first, &list, &[8; 32]).is_err());
        assert!(a.open(first, &list_hash([&b.public()[..], a.public()]), &SERVER).is_err(), "the order counts");
        let mut damaged = first.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(a.open(&damaged, &list, &SERVER).is_err());
        assert!(a.open(&first[1..], &list, &SERVER).is_err() && a.open(&[], &list, &SERVER).is_err());
        // The same size whatever is reported.
        assert_eq!(seal(&bug().encode().unwrap(), &[a.public()], &SERVER).unwrap().1.len(), REPORT_PART_LEN);
    }

    #[test]
    fn a_report_opens_after_the_readers_changed() {
        let (a, b) = (admin(1), admin(2));
        let (list, parts) = seal(&threat().encode().unwrap(), &[a.public()], &SERVER).unwrap();
        // An admin was added: only the hash kept with the report opens it.
        let now = list_hash([&a.public()[..], b.public()]);
        assert!(a.open(&parts, &now, &SERVER).is_err());
        assert_eq!(a.open(&parts, &list, &SERVER).unwrap(), threat());
    }

    #[test]
    fn one_bad_key_does_not_stop_a_report() {
        let (a, b) = (admin(1), admin(2));
        // An ML-KEM key with a coefficient past the modulus; no key at all.
        for bad in [vec![0xff; REPORT_KEY_LEN], Vec::new(), vec![1; REPORT_KEY_LEN - 1]] {
            assert!(!usable_key(&bad));
            let (list, parts) = seal(&threat().encode().unwrap(), &[a.public(), &bad, b.public()], &SERVER).unwrap();
            assert_eq!(parts.len(), 3 * REPORT_PART_LEN);
            assert!(a.open(&parts[..REPORT_PART_LEN], &list, &SERVER).is_ok());
            assert!(b.open(&parts[2 * REPORT_PART_LEN..], &list, &SERVER).is_ok());
            let filler = &parts[REPORT_PART_LEN..2 * REPORT_PART_LEN];
            assert!(filler.iter().any(|x| *x != filler[0]), "random bytes, not a mark the server reads");
            // Nobody could read it: it does not pretend to leave.
            assert_eq!(seal(&threat().encode().unwrap(), &[&bad], &SERVER).unwrap_err(), CoreError::Invalid);
        }
        assert!(usable_key(a.public()));
        assert!(seal(&threat().encode().unwrap(), &[], &SERVER).is_err());
        assert!(seal(&threat().encode().unwrap(), &[&a.public()[..]; 11], &SERVER).is_err());
        assert!(seal(b"short", &[a.public()], &SERVER).is_err(), "a length would tell the kind");
    }

    #[test]
    fn a_page_of_ten_fits_an_admin_reply() {
        let entry = SealedReport { id: 7, day: 20_800, last_day: 20_830, done: true, list: [4; 32], part: vec![5; REPORT_PART_LEN] };
        let page = ReportPage { waiting: 41, reports: vec![entry.clone(); PAGE] };
        let bytes = page.encode().unwrap();
        // The admin plane answers in the 61 440 tier: 60 000 bytes at most.
        assert!(bytes.len() <= 59_998, "{}", bytes.len());
        assert_eq!(ReportPage::decode(&bytes).unwrap(), page);
        assert_eq!(ReportPage::decode(&ReportPage::default().encode().unwrap()).unwrap(), ReportPage::default());
        for bad in [&bytes[..4], &bytes[..bytes.len() - 1], &[&bytes[..], &[0]].concat(), &[]] {
            assert!(ReportPage::decode(bad).is_err());
        }
        assert!(ReportPage { waiting: 0, reports: vec![entry; PAGE + 1] }.encode().is_err());
    }

    #[test]
    fn diagnostics_take_no_free_text() {
        let d = Diagnostics {
            version: "1.0.0-alpha.3".into(),
            system: System::Android,
            system_major: 16,
            maximum: false,
            tor: false,
            errors: vec![((&CoreError::Network("alice@example.org")).into(), 2), ((&CoreError::NotFound).into(), 1)],
        };
        assert_eq!(d.text().unwrap(), "QxChat 1.0.0-alpha.3\nAndroid 16\nStandard, no Tor\noffline x2\nnotFound x1");
        for version in ["", "alice", "1.0 https://a.example", "1.0/alice", "1.0\nalice", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0"] {
            assert_eq!(Diagnostics { version: version.into(), ..d.clone() }.text().unwrap_err(), CoreError::Invalid, "{version:?}");
        }
        // A code that names a contact and its key gives neither.
        let held = crate::model::ErrorCode::KeyUnconfirmed {
            contact: crate::model::ConversationId::from_bytes([1; 16]),
            key: crate::model::ContactKeyId::from_bytes([2; 32]),
        };
        let text = Diagnostics { errors: vec![(held, 1)], ..d.clone() }.text().unwrap();
        assert_eq!(text.lines().last(), Some("keyUnconfirmed x1"));
        let many = Diagnostics { errors: vec![(crate::model::ErrorCode::Internal, u32::MAX); 50], ..d };
        assert_eq!(many.text().unwrap().lines().count(), 3 + MAX_CODES);
    }
}
