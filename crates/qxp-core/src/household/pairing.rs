//! Pairing a new device with an authority device of the household
//! (hardened).
//!
//! One device displays (`A`), the other scans (`S`). The QR carries a 256-bit
//! pairing secret `ps` and `h_A = SHA-256(PS_A)`; without a camera the
//! authority device displays a short code and `ps` comes from Argon2id over
//! it, with no `h_A`. `ps` only names the objects and wraps them; secrecy
//! comes from X-Wing:
//!
//! ```text
//! O1  S -> A  epk_S, c_S = H(commit ‖ session ‖ H(PS_S) ‖ r_S)
//! O2  A -> S  HPKE(epk_S; PS_A ‖ r_A)          S checks h_A (QR mode)
//! O3  S -> A  HPKE(epk_A; PS_S ‖ r_S)          A checks c_S and epk_S
//!     SAS = 6 digits of H(sas ‖ session ‖ H(PS_A) ‖ H(PS_S) ‖ r_A ‖ r_S)
//!     K   = HKDF(ss_2 ‖ ss_3, transcript with both encapsulations)
//! O4  E -> N  K: IK_pub, household certificate of N's signature key
//! O5  N -> E  K: household KeyPackage carrying that certificate
//! O6  E -> N  K: household Welcome, or the manifest of its chunks
//! ```
//!
//! The SAS covers only values fixed before the other side's random is
//! known (commitment order): a man in the middle, the server
//! included, wins with probability 10^-6 per attempt. Statements never
//! carry `IK_pub`: even with the short code guessed, nothing that names the
//! user leaves either device before both confirmations. Each object is
//! keyed by `ps`, so objects of another attempt never open.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, PskBundle, Serializable};
use zeroize::Zeroizing;

use crate::bundle::{self, Audience, BundleKind, Carried, ReplicaCount, ReplicaIndex, SealedBundle};
use crate::envelope::{ObjectKeys, OBJECT_PAYLOAD_MAX};
use crate::identity::{DeviceCertificate, CERT_LEN};
use crate::mls::Provider;
use crate::sig::{MLDSA44_PK_LEN, SLHDSA_PK_LEN};
use crate::{kdf, CoreError, Result};

pub const XWING_PK_LEN: usize = 1216;
pub const XWING_ENC_LEN: usize = 1120;
/// Longest device name in a statement, in bytes.
pub const MAX_NAME_LEN: usize = 64;
/// Digits of the confirmation code.
pub const SAS_DIGITS: usize = 6;
/// Longest pairing, from its start to the choice of the code; the objects
/// live as long.
pub const PAIRING_TTL_MS: u64 = 10 * 60 * 1000;
/// Pairings one authority device starts per [`PAIRING_TTL_MS`].
pub const MAX_ATTEMPTS: usize = 3;
/// Codes offered on the authority device, the right one among them.
pub const CODE_CHOICES: usize = 3;

const QR_PREFIX: &[u8] = b"qxp:pair:v1";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"qxp/household/pair/v1";
const CODE_DOMAIN: &[u8] = b"qxp/household/pair/code/v1";
const R_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;
/// Largest Welcome sent inside O6 itself (nonce, tag and the `Carried`
/// tag byte around it); a larger one goes as chunks.
pub const INLINE_WELCOME_MAX: usize = OBJECT_PAYLOAD_MAX - NONCE_LEN - AEAD_TAG_LEN - 1;
/// Lifetime of the Welcome chunks; the new device fetches them within the
/// minutes of the pairing.
pub const WELCOME_CHUNK_TTL_HOURS: u16 = 1;

/// An HPKE exported secret.
type Secret = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    New,
    Authority,
}

impl Side {
    fn code(self) -> u8 {
        match self {
            Self::New => 1,
            Self::Authority => 2,
        }
    }

    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Self::New),
            2 => Ok(Self::Authority),
            _ => Err(CoreError::Invalid),
        }
    }

    fn other(self) -> Self {
        match self {
            Self::New => Self::Authority,
            Self::Authority => Self::New,
        }
    }
}

/// Objects written during a pairing, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Commit = 1,
    DisplayerReveal = 2,
    ScannerReveal = 3,
    Grant = 4,
    KeyPackage = 5,
    Welcome = 6,
}

impl Step {
    /// Who writes the steps sealed under `K`.
    fn sealed_by(self) -> Option<Side> {
        match self {
            Self::Grant | Self::Welcome => Some(Side::Authority),
            Self::KeyPackage => Some(Side::New),
            _ => None,
        }
    }
}

/// A device's statement: its ephemeral X-Wing key, and for the new device
/// the household signature key it asks to have certified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub side: Side,
    pub ephemeral: [u8; XWING_PK_LEN],
    pub device_key: Option<Vec<u8>>,
    pub name: String,
}

impl Statement {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION, self.side.code()];
        out.extend_from_slice(&self.ephemeral);
        if let Some(key) = &self.device_key {
            out.extend_from_slice(key);
        }
        out.push(u8::try_from(self.name.len()).unwrap_or(0));
        out.extend_from_slice(self.name.as_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let [version, side, rest @ ..] = bytes else {
            return Err(CoreError::Invalid);
        };
        if *version != VERSION {
            return Err(CoreError::Invalid);
        }
        let side = Side::from_code(*side)?;
        let (ephemeral, rest) = rest.split_at_checked(XWING_PK_LEN).ok_or(CoreError::Invalid)?;
        let (device_key, rest) = match side {
            Side::New => {
                let (key, rest) = rest.split_at_checked(MLDSA44_PK_LEN).ok_or(CoreError::Invalid)?;
                (Some(key.to_vec()), rest)
            }
            Side::Authority => (None, rest),
        };
        let [len, name @ ..] = rest else {
            return Err(CoreError::Invalid);
        };
        if usize::from(*len) != name.len() || name.len() > MAX_NAME_LEN {
            return Err(CoreError::Invalid);
        }
        Ok(Self {
            side,
            ephemeral: ephemeral.try_into().map_err(|_| CoreError::Invalid)?,
            device_key,
            name: String::from_utf8(name.to_vec()).map_err(|_| CoreError::Invalid)?,
        })
    }
}

struct Ephemeral {
    secret: <XWing as hpke::Kem>::PrivateKey,
    public: [u8; XWING_PK_LEN],
}

impl Ephemeral {
    fn generate() -> Result<Self> {
        // Derived from OS randomness drawn here, so a failing RNG is an
        // error and not a panic inside the KEM.
        let seed = Zeroizing::new(kdf::random::<32>()?);
        let (secret, public) = XWing::derive_keypair(&seed[..]);
        let public = public.to_bytes().as_slice().try_into().map_err(|_| CoreError::Invalid)?;
        Ok(Self { secret, public })
    }
}

/// Keys derived from the pairing secret.
struct Session {
    ps: Zeroizing<[u8; 32]>,
    id: [u8; 32],
}

impl Session {
    fn new(ps: Zeroizing<[u8; 32]>) -> Result<Self> {
        let id = kdf::hkdf::<32>(&ps[..], DOMAIN, b"session")?;
        Ok(Self { ps, id })
    }

    fn object(&self, step: Step) -> Result<ObjectKeys> {
        let derive = |purpose: &[u8]| {
            let mut info = vec![step as u8];
            info.extend_from_slice(purpose);
            kdf::hkdf::<32>(&self.ps[..], DOMAIN, &info)
        };
        Ok(ObjectKeys {
            id: derive(b"object-id")?,
            read_cap: derive(b"read-cap")?,
            delete_cap: derive(b"delete-cap")?,
            key: derive(b"object-key")?,
        })
    }

    fn psk(&self) -> Result<Zeroizing<[u8; 32]>> {
        Ok(Zeroizing::new(kdf::hkdf::<32>(&self.ps[..], DOMAIN, b"hpke-psk")?))
    }

    fn info(&self, step: Step, recipient: &[u8]) -> Vec<u8> {
        let mut info = DOMAIN.to_vec();
        info.push(step as u8);
        info.extend_from_slice(&self.id);
        info.extend_from_slice(recipient);
        info
    }

    /// HPKE (X-Wing, PSK mode keyed by `ps`): returns `enc ‖ ct` and the
    /// exported secret.
    fn seal(&self, step: Step, recipient: &[u8; XWING_PK_LEN], aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let pk = <XWing as hpke::Kem>::PublicKey::from_bytes(recipient).map_err(|_| CoreError::Invalid)?;
        let psk = self.psk()?;
        let bundle = PskBundle::new(&psk[..], DOMAIN).map_err(|_| CoreError::Invalid)?;
        let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Psk(bundle), &pk, &self.info(step, recipient))
            .map_err(|_| CoreError::Invalid)?;
        let ct = ctx.seal(plain, aad).map_err(|_| CoreError::Invalid)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        ctx.export(b"qxp pair key", &mut secret[..]).map_err(|_| CoreError::Invalid)?;
        let mut out = enc.to_bytes().to_vec();
        out.extend_from_slice(&ct);
        Ok((out, secret))
    }

    fn open(&self, step: Step, me: &Ephemeral, aad: &[u8], sealed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Secret)> {
        let (enc, ct) = sealed.split_at_checked(XWING_ENC_LEN).ok_or(CoreError::Invalid)?;
        let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| CoreError::Invalid)?;
        let psk = self.psk()?;
        let bundle = PskBundle::new(&psk[..], DOMAIN).map_err(|_| CoreError::Invalid)?;
        let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeR::Psk(bundle), &me.secret, &enc, &self.info(step, &me.public))
            .map_err(|_| CoreError::AuthFailed)?;
        let plain = Zeroizing::new(ctx.open(ct, aad).map_err(|_| CoreError::AuthFailed)?);
        let mut secret = Zeroizing::new([0u8; 32]);
        ctx.export(b"qxp pair key", &mut secret[..]).map_err(|_| CoreError::Invalid)?;
        Ok((plain, secret))
    }
}

fn reveal(statement: &[u8], r: &[u8; R_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + statement.len() + R_LEN);
    out.extend_from_slice(&u16::try_from(statement.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(statement);
    out.extend_from_slice(r);
    out
}

fn parse_reveal(bytes: &[u8]) -> Result<(Vec<u8>, [u8; R_LEN])> {
    let (len, rest) = bytes.split_at_checked(2).ok_or(CoreError::Invalid)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if rest.len() != len + R_LEN {
        return Err(CoreError::Invalid);
    }
    let (statement, r) = rest.split_at(len);
    Ok((statement.to_vec(), r.try_into().map_err(|_| CoreError::Invalid)?))
}

fn commitment(session: &Session, statement: &[u8], r: &[u8; R_LEN]) -> [u8; 32] {
    kdf::sha256(&[b"qxp/household/pair/commit/v1", &session.id, &kdf::sha256(&[statement]), r])
}

/// What the displaying device shows: QR bytes, or a short code without a
/// camera.
pub struct Invitation {
    ps: Zeroizing<[u8; 32]>,
    displayer: Side,
    displayer_hash: Option<[u8; 32]>,
}

impl Invitation {
    /// `qxp:pair:v1 ‖ side ‖ ps ‖ h_A`.
    #[must_use]
    pub fn to_qr(&self) -> Option<Zeroizing<Vec<u8>>> {
        let hash = self.displayer_hash?;
        let mut out = Zeroizing::new(QR_PREFIX.to_vec());
        out.push(self.displayer.code());
        out.extend_from_slice(&self.ps[..]);
        out.extend_from_slice(&hash);
        Some(out)
    }

    pub fn from_qr(bytes: &[u8]) -> Result<Self> {
        let rest = bytes.strip_prefix(QR_PREFIX).ok_or(CoreError::Invalid)?;
        let [side, rest @ ..] = rest else {
            return Err(CoreError::Invalid);
        };
        if rest.len() != 64 {
            return Err(CoreError::Invalid);
        }
        let mut ps = Zeroizing::new([0u8; 32]);
        ps.copy_from_slice(&rest[..32]);
        Ok(Self {
            ps,
            displayer: Side::from_code(*side)?,
            displayer_hash: Some(rest[32..].try_into().map_err(|_| CoreError::Invalid)?),
        })
    }

    /// The short code typed on the new device (authority displays, no `h_A`).
    pub fn from_code(code: &str, window: u64) -> Result<Self> {
        Ok(Self {
            ps: crate::invitecode::stretch(code, CODE_DOMAIN, window)?,
            displayer: Side::Authority,
            displayer_hash: None,
        })
    }
}

/// Displaying device before the scanner's commitment.
pub struct Displayer {
    session: Session,
    me: Ephemeral,
    statement: Vec<u8>,
    r: [u8; R_LEN],
}

/// Scanning device after its commitment.
pub struct Scanner {
    session: Session,
    me: Ephemeral,
    statement: Vec<u8>,
    r: [u8; R_LEN],
    commitment: [u8; 32],
    expected: Side,
    displayer_hash: Option<[u8; 32]>,
}

/// Displaying device waiting for the scanner's reveal.
pub struct DisplayerWaiting {
    inner: Displayer,
    peer_ephemeral: [u8; XWING_PK_LEN],
    peer_commitment: [u8; 32],
    sent: Vec<u8>,
    secret: Zeroizing<[u8; 32]>,
}

fn statement_for(side: Side, me: &Ephemeral, device_key: Option<&[u8]>, name: &str) -> Result<Vec<u8>> {
    if name.len() > MAX_NAME_LEN || (side == Side::New) != device_key.is_some() {
        return Err(CoreError::Invalid);
    }
    if device_key.is_some_and(|k| k.len() != MLDSA44_PK_LEN) {
        return Err(CoreError::Invalid);
    }
    Ok(Statement {
        side,
        ephemeral: me.public,
        device_key: device_key.map(<[u8]>::to_vec),
        name: name.to_owned(),
    }
    .encode())
}

impl Displayer {
    /// QR mode: `device_key` is the household signature key of a new
    /// device, `None` on the authority device.
    pub fn new(side: Side, device_key: Option<&[u8]>, name: &str) -> Result<(Self, Invitation)> {
        let ps = Zeroizing::new(kdf::random::<32>()?);
        let me = Ephemeral::generate()?;
        let statement = statement_for(side, &me, device_key, name)?;
        let invitation = Invitation {
            ps: ps.clone(),
            displayer: side,
            displayer_hash: Some(kdf::sha256(&[&statement])),
        };
        Ok((
            Self {
                session: Session::new(ps)?,
                me,
                statement,
                r: kdf::random()?,
            },
            invitation,
        ))
    }

    /// No-camera mode on the authority device: returns the code to show.
    pub fn with_code(name: &str, window: u64) -> Result<(Self, String)> {
        let code = crate::invitecode::generate()?;
        let invitation = Invitation::from_code(&code, window)?;
        let me = Ephemeral::generate()?;
        let statement = statement_for(Side::Authority, &me, None, name)?;
        Ok((
            Self {
                session: Session::new(invitation.ps)?,
                me,
                statement,
                r: kdf::random()?,
            },
            code,
        ))
    }

    /// Someone who learnt `ps` (a photographed QR, a guessed code) posing
    /// as the displaying device.
    #[cfg(test)]
    pub(super) fn impersonating(invitation: &Invitation, side: Side, device_key: Option<&[u8]>, name: &str) -> Result<Self> {
        let me = Ephemeral::generate()?;
        let statement = statement_for(side, &me, device_key, name)?;
        Ok(Self {
            session: Session::new(invitation.ps.clone())?,
            me,
            statement,
            r: kdf::random()?,
        })
    }

    pub fn object(&self, step: Step) -> Result<ObjectKeys> {
        self.session.object(step)
    }

    /// Reads O1, writes O2.
    pub fn receive_commit(self, o1: &[u8]) -> Result<(DisplayerWaiting, Vec<u8>)> {
        let [version, rest @ ..] = o1 else {
            return Err(CoreError::Invalid);
        };
        if *version != VERSION || rest.len() != XWING_PK_LEN + 32 {
            return Err(CoreError::Invalid);
        }
        let peer_ephemeral: [u8; XWING_PK_LEN] = rest[..XWING_PK_LEN].try_into().map_err(|_| CoreError::Invalid)?;
        let peer_commitment: [u8; 32] = rest[XWING_PK_LEN..].try_into().map_err(|_| CoreError::Invalid)?;
        let (o2, secret) = self.session.seal(
            Step::DisplayerReveal,
            &peer_ephemeral,
            &peer_commitment,
            &reveal(&self.statement, &self.r),
        )?;
        Ok((
            DisplayerWaiting {
                inner: self,
                peer_ephemeral,
                peer_commitment,
                sent: o2.clone(),
                secret,
            },
            o2,
        ))
    }
}

impl DisplayerWaiting {
    pub fn object(&self, step: Step) -> Result<ObjectKeys> {
        self.inner.session.object(step)
    }

    /// Reads O3: the scanner's statement must match its commitment and its
    /// ephemeral key from O1.
    pub fn receive_reveal(self, o3: &[u8]) -> Result<Confirming> {
        let me = &self.inner;
        let aad = [kdf::sha256(&[&me.statement]).as_slice(), &me.r].concat();
        let (plain, secret) = me.session.open(Step::ScannerReveal, &me.me, &aad, o3)?;
        let (peer_statement, peer_r) = parse_reveal(&plain)?;
        if !kdf::ct_eq(&commitment(&me.session, &peer_statement, &peer_r), &self.peer_commitment) {
            return Err(CoreError::AuthFailed);
        }
        let peer = Statement::decode(&peer_statement)?;
        let my_side = Statement::decode(&me.statement)?.side;
        if peer.side != my_side.other() || peer.ephemeral != self.peer_ephemeral {
            return Err(CoreError::AuthFailed);
        }
        Confirming::new(
            &me.session,
            my_side,
            peer,
            Transcript {
                displayer: &me.statement,
                scanner: &peer_statement,
                r_displayer: &me.r,
                r_scanner: &peer_r,
                enc_displayer: &self.sent,
                enc_scanner: o3,
            },
            [&self.secret[..], &secret[..]].concat(),
        )
    }
}

impl Scanner {
    /// Scans the QR (or uses the typed code) and writes O1.
    pub fn scan(invitation: &Invitation, side: Side, device_key: Option<&[u8]>, name: &str) -> Result<(Self, Vec<u8>)> {
        if side != invitation.displayer.other() {
            return Err(CoreError::Invalid);
        }
        let session = Session::new(invitation.ps.clone())?;
        let me = Ephemeral::generate()?;
        let statement = statement_for(side, &me, device_key, name)?;
        let r = kdf::random()?;
        let c = commitment(&session, &statement, &r);
        let mut o1 = vec![VERSION];
        o1.extend_from_slice(&me.public);
        o1.extend_from_slice(&c);
        Ok((
            Self {
                session,
                me,
                statement,
                r,
                commitment: c,
                expected: invitation.displayer,
                displayer_hash: invitation.displayer_hash,
            },
            o1,
        ))
    }

    pub fn object(&self, step: Step) -> Result<ObjectKeys> {
        self.session.object(step)
    }

    /// Reads O2 (checks `h_A` when the QR carried it), writes O3.
    pub fn receive_reveal(self, o2: &[u8]) -> Result<(Confirming, Vec<u8>)> {
        let (plain, secret_2) = self.session.open(Step::DisplayerReveal, &self.me, &self.commitment, o2)?;
        let (peer_statement, peer_r) = parse_reveal(&plain)?;
        if let Some(h) = self.displayer_hash {
            if !kdf::ct_eq(&kdf::sha256(&[&peer_statement]), &h) {
                return Err(CoreError::AuthFailed);
            }
        }
        let peer = Statement::decode(&peer_statement)?;
        if peer.side != self.expected {
            return Err(CoreError::AuthFailed);
        }
        let aad = [kdf::sha256(&[&peer_statement]).as_slice(), &peer_r].concat();
        let (o3, secret_3) = self
            .session
            .seal(Step::ScannerReveal, &peer.ephemeral, &aad, &reveal(&self.statement, &self.r))?;
        let my_side = self.expected.other();
        let confirming = Confirming::new(
            &self.session,
            my_side,
            peer,
            Transcript {
                displayer: &peer_statement,
                scanner: &self.statement,
                r_displayer: &peer_r,
                r_scanner: &self.r,
                enc_displayer: o2,
                enc_scanner: &o3,
            },
            [&secret_2[..], &secret_3[..]].concat(),
        )?;
        Ok((confirming, o3))
    }
}

struct Transcript<'a> {
    displayer: &'a [u8],
    scanner: &'a [u8],
    r_displayer: &'a [u8; R_LEN],
    r_scanner: &'a [u8; R_LEN],
    enc_displayer: &'a [u8],
    enc_scanner: &'a [u8],
}

/// Both reveals checked; the user compares the codes.
pub struct Confirming {
    sas: String,
    paired: Paired,
}

impl Confirming {
    fn new(session: &Session, me: Side, peer: Statement, t: Transcript<'_>, secrets: Vec<u8>) -> Result<Self> {
        let secrets = Zeroizing::new(secrets);
        let hd = kdf::sha256(&[t.displayer]);
        let hs = kdf::sha256(&[t.scanner]);
        let digest = kdf::sha256(&[b"qxp/household/pair/sas/v1", &session.id, &hd, &hs, t.r_displayer, t.r_scanner]);
        let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
        let transcript = kdf::sha256(&[
            &session.id,
            &hd,
            &hs,
            t.r_displayer,
            t.r_scanner,
            &kdf::sha256(&[t.enc_displayer]),
            &kdf::sha256(&[t.enc_scanner]),
        ]);
        let mut info = b"qxp/household/pair/key/v1".to_vec();
        info.extend_from_slice(&transcript);
        let key = Zeroizing::new(kdf::hkdf::<32>(&secrets[..], &session.id, &info)?);
        Ok(Self {
            sas: format!("{n:0SAS_DIGITS$}"),
            paired: Paired {
                key,
                session_id: session.id,
                me,
                peer,
                objects: [
                    session.object(Step::Grant)?,
                    session.object(Step::KeyPackage)?,
                    session.object(Step::Welcome)?,
                ],
            },
        })
    }

    /// The 6-digit code both screens show.
    #[must_use]
    pub fn sas(&self) -> &str {
        &self.sas
    }

    /// The user saw the same code on both devices.
    #[must_use]
    pub fn confirm(self) -> Paired {
        self.paired
    }
}

/// Why the authority device stops a pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairingRefusal {
    /// [`MAX_ATTEMPTS`] pairings started in the last [`PAIRING_TTL_MS`].
    TooManyAttempts,
    /// The code was chosen after the deadline.
    Expired,
    /// The user picked a code the new device does not show.
    WrongCode,
}

/// The authority device's record of pairings it started, so that a guess
/// of the short code or of the confirmation code gets
/// [`MAX_ATTEMPTS`] tries per [`PAIRING_TTL_MS`] and no more.
#[derive(Clone, Debug, Default)]
pub struct Attempts {
    started_ms: Vec<u64>,
}

/// When a started pairing stops being accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline(u64);

impl Attempts {
    /// Counts a new pairing at `now_ms`, or refuses it.
    pub fn start(&mut self, now_ms: u64) -> std::result::Result<Deadline, PairingRefusal> {
        // Starts "in the future" stay counted: setting the clock back frees
        // nothing.
        self.started_ms.retain(|&t| now_ms < t.saturating_add(PAIRING_TTL_MS));
        if self.started_ms.len() >= MAX_ATTEMPTS {
            return Err(PairingRefusal::TooManyAttempts);
        }
        self.started_ms.push(now_ms);
        Ok(Deadline(now_ms.saturating_add(PAIRING_TTL_MS)))
    }
}

impl Confirming {
    /// The authority side: the right code among [`CODE_CHOICES`], the
    /// others random and distinct, so that a confirmation given without
    /// reading the new device's screen fails two times out of three.
    pub fn offer_codes(self, deadline: Deadline) -> Result<Choosing> {
        let mut codes: Vec<String> = vec![self.sas.clone()];
        while codes.len() < CODE_CHOICES {
            let n = kdf::random_below(1_000_000)?;
            let code = format!("{n:0SAS_DIGITS$}");
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        let right = usize::try_from(kdf::random_below(CODE_CHOICES as u64)?).map_err(|_| CoreError::Invalid)?;
        codes.swap(0, right);
        Ok(Choosing {
            codes,
            right,
            deadline,
            paired: self.paired,
        })
    }
}

/// The codes shown on the authority device, waiting for the user's pick.
pub struct Choosing {
    codes: Vec<String>,
    right: usize,
    deadline: Deadline,
    paired: Paired,
}

impl Choosing {
    #[must_use]
    pub fn codes(&self) -> &[String] {
        &self.codes
    }

    /// The user's pick; any wrong pick ends the pairing.
    pub fn choose(self, index: usize, now_ms: u64) -> std::result::Result<Paired, PairingRefusal> {
        if now_ms >= self.deadline.0 {
            return Err(PairingRefusal::Expired);
        }
        if index != self.right {
            return Err(PairingRefusal::WrongCode);
        }
        Ok(self.paired)
    }
}

/// Confirmed pairing: objects 4-6 sealed under `K`.
pub struct Paired {
    key: Zeroizing<[u8; 32]>,
    session_id: [u8; 32],
    me: Side,
    peer: Statement,
    objects: [ObjectKeys; 3],
}

impl Paired {
    #[must_use]
    pub fn peer(&self) -> &Statement {
        &self.peer
    }

    pub fn object(&self, step: Step) -> Result<&ObjectKeys> {
        match step {
            Step::Grant => Ok(&self.objects[0]),
            Step::KeyPackage => Ok(&self.objects[1]),
            Step::Welcome => Ok(&self.objects[2]),
            _ => Err(CoreError::Invalid),
        }
    }

    fn aead(&self, step: Step) -> Result<chacha20poly1305::ChaCha20Poly1305> {
        use chacha20poly1305::KeyInit;
        let key = Zeroizing::new(kdf::hkdf::<32>(&self.key[..], &self.session_id, &[step as u8])?);
        Ok(chacha20poly1305::ChaCha20Poly1305::new((&*key).into()))
    }

    /// Seals a post-confirmation object: `nonce ‖ ct`. Each step has its own
    /// key; the nonce is random because a step may be sealed again on retry.
    /// The Welcome goes through [`Self::seal_welcome`].
    pub fn seal(&self, step: Step, plain: &[u8]) -> Result<Vec<u8>> {
        if step == Step::Welcome {
            return Err(CoreError::State("the Welcome is sealed with seal_welcome"));
        }
        self.seal_step(step, plain)
    }

    pub fn open(&self, step: Step, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if step == Step::Welcome {
            return Err(CoreError::State("the Welcome is opened with open_welcome"));
        }
        self.open_step(step, sealed)
    }

    pub(super) fn seal_step(&self, step: Step, plain: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        if step.sealed_by() != Some(self.me) {
            return Err(CoreError::State("not this device's step"));
        }
        let nonce: [u8; NONCE_LEN] = kdf::random()?;
        let ct = self
            .aead(step)?
            .encrypt(&nonce.into(), Payload { msg: plain, aad: &self.session_id })
            .map_err(|_| CoreError::Invalid)?;
        Ok([&nonce[..], &ct].concat())
    }

    fn open_step(&self, step: Step, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use chacha20poly1305::aead::{Aead, Payload};
        if step.sealed_by() != Some(self.me.other()) {
            return Err(CoreError::State("not the peer's step"));
        }
        let (nonce, ct) = sealed.split_first_chunk::<NONCE_LEN>().ok_or(CoreError::Invalid)?;
        self.aead(step)?
            .decrypt(nonce.into(), Payload { msg: ct, aad: &self.session_id })
            .map(Zeroizing::new)
            .map_err(|_| CoreError::AuthFailed)
    }

    /// O6 on the authority device. A Welcome up to [`INLINE_WELCOME_MAX`]
    /// travels in O6; a larger one (a household of ten devices carries a
    /// 139 KB tree) is returned as a bundle to upload before O6, and O6
    /// holds its manifest. The bundle key is then known only to the two
    /// devices, like `K`.
    pub fn seal_welcome(&self, welcome: &[u8], now_ms: u64) -> Result<(Vec<u8>, Option<SealedBundle>)> {
        if welcome.len() <= INLINE_WELCOME_MAX {
            let o6 = self.seal_step(Step::Welcome, &Carried::Inline(welcome.to_vec()).encode())?;
            return Ok((o6, None));
        }
        let audience = Audience {
            recipients: 1,
            max_replicas: ReplicaCount::ONE,
            ttl_hours: WELCOME_CHUNK_TTL_HOURS,
        };
        let sealed = bundle::seal(BundleKind::Welcome, welcome, audience, now_ms)?;
        let o6 = self.seal_step(Step::Welcome, &sealed.carried(ReplicaIndex::new(0))?.encode())?;
        Ok((o6, Some(sealed)))
    }

    /// O6 on the new device: the Welcome, or where to fetch it
    /// ([`bundle::receive`]). A manifest of another kind is refused here.
    pub fn open_welcome(&self, o6: &[u8]) -> Result<Carried> {
        let carried = Carried::decode(&self.open_step(Step::Welcome, o6)?)?;
        if let Carried::Chunked { manifest, .. } = &carried {
            if manifest.kind != BundleKind::Welcome {
                return Err(bundle::BundleError::WrongKind.into());
            }
        }
        Ok(carried)
    }
}

impl Paired {
    /// O4 on the authority device: `IK_pub ‖ certificate` of the new
    /// device's household key, sent only now that both users confirmed.
    pub fn seal_grant(&self, identity_key: &[u8; SLHDSA_PK_LEN], certificate: &DeviceCertificate) -> Result<Vec<u8>> {
        let device_key = self.peer.device_key.as_deref().ok_or(CoreError::State("peer is not a new device"))?;
        certificate.verify(identity_key, device_key)?;
        let mut grant = identity_key.to_vec();
        grant.extend_from_slice(&certificate.encode());
        self.seal(Step::Grant, &grant)
    }

    /// O4 on the new device: the certificate must be for its own key.
    pub fn open_grant(&self, own_device_key: &[u8], o4: &[u8]) -> Result<([u8; SLHDSA_PK_LEN], DeviceCertificate)> {
        let grant = self.open(Step::Grant, o4)?;
        if grant.len() != SLHDSA_PK_LEN + CERT_LEN {
            return Err(CoreError::Invalid);
        }
        let (ik, cert) = grant.split_at(SLHDSA_PK_LEN);
        let ik: [u8; SLHDSA_PK_LEN] = ik.try_into().map_err(|_| CoreError::Invalid)?;
        let cert = DeviceCertificate::decode(cert)?;
        cert.verify(&ik, own_device_key)?;
        Ok((ik, cert))
    }

    /// O5 on the authority device: a household KeyPackage whose leaf is the
    /// key the new device stated before the confirmation.
    pub fn open_key_package(
        &self,
        provider: &Provider,
        identity_key: &[u8; SLHDSA_PK_LEN],
        o5: &[u8],
    ) -> std::result::Result<openmls::prelude::KeyPackage, super::group::HouseholdError> {
        let bytes = self.open(Step::KeyPackage, o5)?;
        let roster = super::group::Roster::Household {
            identity_key: *identity_key,
        };
        let (kp, _) = super::group::validate_key_package(provider, &bytes, roster, &[], 0)?;
        let stated = self.peer.device_key.as_deref().ok_or(CoreError::State("peer is not a new device"))?;
        if kp.leaf_node().signature_key().as_slice() != stated {
            return Err(CoreError::UntrustedKey.into());
        }
        Ok(kp)
    }
}
