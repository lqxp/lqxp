//! Privacy Pass publicly verifiable tokens (RFC 9578 §6, token type
//! `0x0002`, RSABSSA-SHA384-PSS-Deterministic).
//!
//! The cryptography is RFC 9474 blind RSA from `blind-rsa-signatures`; this
//! module only implements the RFC 9577/9578 framing (challenge, request,
//! response, token) and is checked against the Go reference vectors.
//!
//! Only public-key operations live here (blinding, finalization,
//! verification, SPKI encoding): they are what clients and the Poste run.
//! The issuer's private operation is not in this crate: the `rsa` crate
//! under `blind-rsa-signatures` is not constant time (RUSTSEC-2023-0071,
//! Marvin), so the Guichet signs with OpenSSL (`qxp-planes`,
//! `guichet::issuer`), blinded and constant time, and checks every
//! signature with the public key before returning it (RFC 9474 §4.3).
//!
//! Contexts: one issuer key per `(context, day)`; the redemption context of
//! the challenge binds `(context, day)` so a token of one context or day can
//! never be redeemed for another (exit tests). The Poste verifies with
//! public keys only and cannot mint tokens.

use blind_rsa_signatures::{BlindSignature, BlindingResult, Deterministic, PublicKey, Sha384, Signature, PSS};

use crate::{kdf, CoreError, Result};

/// RFC 9578 token type of publicly verifiable tokens.
pub const TOKEN_TYPE_PUBLIC: u16 = 0x0002;
/// RSA modulus length in bytes (2048-bit keys).
pub const NK: usize = 256;
/// `TokenRequest` length: type(2) + truncated key id(1) + blinded message.
pub const TOKEN_REQUEST_LEN: usize = 2 + 1 + NK;
/// `TokenResponse` length.
pub const TOKEN_RESPONSE_LEN: usize = NK;
/// Token length (equals `qxp_wire::body::TOKEN_LEN`).
pub const TOKEN_LEN: usize = 2 + 32 + 32 + 32 + NK;

const _: () = assert!(TOKEN_LEN == qxp_wire::body::TOKEN_LEN);

pub type TokenPublicKey = PublicKey<Sha384, PSS, Deterministic>;

/// Token contexts of the Poste and the Studio (adapted;
/// no per-room or per-call context, which would leak rooms or
/// calls to the Guichet). A call spends one token at join and one every
/// five minutes while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Context {
    Deposit,
    Subscribe,
    ObjectPut,
    ObjectGet,
    /// Ephemeral signals (typing): their own quota, so typing never eats
    /// the deposits of messages.
    Signal,
    Call,
    /// Creation of a log on the Poste (`LOG_APPEND` of a genesis), under
    /// a hard cap ([`Self::per_device_day`]).
    ChannelCreate,
    /// Relay tickets of Go Live viewers: bound to one relay and one UTC hour
    /// ([`Challenge::live_view`]), never to a broadcast. Not in [`Self::ALL`]:
    /// those are the per-day contexts every client refills.
    LiveView,
    /// A report to the server's admins, under a hard cap like
    /// [`Self::ChannelCreate`].
    Report,
}

impl Context {
    pub const ALL: [Self; 8] = [
        Self::Deposit,
        Self::Subscribe,
        Self::ObjectPut,
        Self::ObjectGet,
        Self::Signal,
        Self::Call,
        Self::ChannelCreate,
        Self::Report,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Subscribe => "subscribe",
            Self::ObjectPut => "object-put",
            Self::ObjectGet => "object-get",
            Self::Signal => "signal",
            Self::Call => "call",
            Self::LiveView => "live-view",
            Self::ChannelCreate => "channel-create",
            Self::Report => "report",
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Deposit => 1,
            Self::Subscribe => 2,
            Self::ObjectPut => 3,
            Self::ObjectGet => 4,
            Self::Signal => 5,
            Self::Call => 6,
            Self::LiveView => 7,
            Self::ChannelCreate => 8,
            Self::Report => 9,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Deposit),
            2 => Some(Self::Subscribe),
            3 => Some(Self::ObjectPut),
            4 => Some(Self::ObjectGet),
            5 => Some(Self::Signal),
            6 => Some(Self::Call),
            7 => Some(Self::LiveView),
            8 => Some(Self::ChannelCreate),
            9 => Some(Self::Report),
            _ => None,
        }
    }

    /// Tokens of a rare action each device asks for each day, whatever it
    /// has left: the request is made on the logged-in connection, so one
    /// that follows use would tell the Guichet how many channels or
    /// reports the account made. `None`: asked for by need.
    ///
    /// Two: such an action is rare, and the second covers one that failed
    /// half way.
    #[must_use]
    pub const fn per_device_day(self) -> Option<u32> {
        match self {
            Self::ChannelCreate | Self::Report => Some(2),
            _ => None,
        }
    }

    /// Most tokens of such an action the Guichet issues an account for one
    /// day, never lifted by a proof of work. A request is refused whole
    /// past it: enough for [`CAPPED_DEVICES`].
    #[must_use]
    pub const fn per_account_day(self) -> Option<u32> {
        match self.per_device_day() {
            Some(n) => Some(n * CAPPED_DEVICES),
            None => None,
        }
    }
}

/// Devices of one account that get the tokens of rare actions on the same
/// day; a fifth waits for the next. One account can therefore create eight
/// logs a day: the Poste's limit of user logs (256 by default) takes 32
/// account-days to fill, and each account costs a registration proof of
/// work.
pub const CAPPED_DEVICES: u32 = 4;

/// RFC 9577 `TokenChallenge` for one `(context, day)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    bytes: Vec<u8>,
}

impl Challenge {
    /// `issuer` and `origin` are the public host names of the Guichet and
    /// the Poste; `day` is the UTC day number (days since 1970-01-01).
    pub fn new(issuer: &str, origin: &str, context: Context, day: u32) -> Result<Self> {
        let redemption = kdf::sha256(&[
            b"qxp/token-context/v1",
            &[context.code()],
            &day.to_be_bytes(),
        ]);
        Self::from_parts(issuer.as_bytes(), &redemption, origin.as_bytes())
    }

    /// A relay ticket: `origin` is the relay's host name, `relay` its id
    /// (SHA-256 of its key in the signed relay directory), `hour` the UTC
    /// hour number (hours since 1970-01-01). The issuer only ever sees the
    /// blinded token, so it learns neither the relay nor the hour; each
    /// relay keeps its own spent set.
    pub fn live_view(issuer: &str, origin: &str, relay: &[u8; 32], hour: u32) -> Result<Self> {
        let redemption = kdf::sha256(&[
            b"qxp/token-context/v1",
            &[Context::LiveView.code()],
            relay,
            &hour.to_be_bytes(),
        ]);
        Self::from_parts(issuer.as_bytes(), &redemption, origin.as_bytes())
    }

    /// Raw constructor (vectors).
    pub fn from_parts(issuer: &[u8], redemption_context: &[u8], origin: &[u8]) -> Result<Self> {
        if issuer.is_empty()
            || issuer.len() > usize::from(u16::MAX)
            || !(redemption_context.is_empty() || redemption_context.len() == 32)
            || origin.len() > usize::from(u16::MAX)
        {
            return Err(CoreError::Invalid);
        }
        let mut bytes = Vec::with_capacity(2 + 2 + issuer.len() + 1 + 32 + 2 + origin.len());
        bytes.extend_from_slice(&TOKEN_TYPE_PUBLIC.to_be_bytes());
        bytes.extend_from_slice(&(issuer.len() as u16).to_be_bytes());
        bytes.extend_from_slice(issuer);
        bytes.push(redemption_context.len() as u8);
        bytes.extend_from_slice(redemption_context);
        bytes.extend_from_slice(&(origin.len() as u16).to_be_bytes());
        bytes.extend_from_slice(origin);
        Ok(Self { bytes })
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `challenge_digest = SHA-256(TokenChallenge)`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        kdf::sha256(&[&self.bytes])
    }
}

/// `token_key_id = SHA-256(SPKI of the issuer key)` (RFC 9578 §6.5).
pub fn token_key_id(public: &TokenPublicKey) -> Result<[u8; 32]> {
    let spki = public.to_spki().map_err(|_| CoreError::Invalid)?;
    Ok(kdf::sha256(&[&spki]))
}

/// Parses an issuer public key from its SPKI encoding, which must be the
/// one this crate writes: the parser skips the RSASSA-PSS parameters, and
/// the key id of a logged key is the hash of these exact bytes.
pub fn public_key_from_spki(spki: &[u8]) -> Result<TokenPublicKey> {
    let public = TokenPublicKey::from_spki(spki).map_err(|_| CoreError::Invalid)?;
    if public.to_spki().map_err(|_| CoreError::Invalid)? != spki {
        return Err(CoreError::Invalid);
    }
    Ok(public)
}

fn token_input(nonce: &[u8; 32], challenge_digest: &[u8; 32], key_id: &[u8; 32]) -> [u8; 98] {
    let mut out = [0u8; 98];
    out[..2].copy_from_slice(&TOKEN_TYPE_PUBLIC.to_be_bytes());
    out[2..34].copy_from_slice(nonce);
    out[34..66].copy_from_slice(challenge_digest);
    out[66..].copy_from_slice(key_id);
    out
}

/// Client state between a request and its response.
pub struct PendingToken {
    nonce: [u8; 32],
    challenge_digest: [u8; 32],
    key_id: [u8; 32],
    blinding: BlindingResult,
}

/// Builds a `TokenRequest` for `challenge` under the issuer key `public`.
pub fn request(
    public: &TokenPublicKey,
    challenge: &Challenge,
) -> Result<([u8; TOKEN_REQUEST_LEN], PendingToken)> {
    let nonce = kdf::random::<32>()?;
    let challenge_digest = challenge.digest();
    let key_id = token_key_id(public)?;
    let input = token_input(&nonce, &challenge_digest, &key_id);
    let mut rng = blind_rsa_signatures::DefaultRng;
    let blinding = public.blind(&mut rng, input).map_err(|_| CoreError::Invalid)?;
    if blinding.blind_message.len() != NK {
        return Err(CoreError::Invalid);
    }
    let mut out = [0u8; TOKEN_REQUEST_LEN];
    out[..2].copy_from_slice(&TOKEN_TYPE_PUBLIC.to_be_bytes());
    out[2] = key_id[31];
    out[3..].copy_from_slice(&blinding.blind_message);
    Ok((
        out,
        PendingToken {
            nonce,
            challenge_digest,
            key_id,
            blinding,
        },
    ))
}

/// Unblinds a `TokenResponse` into a token (the signature is verified).
pub fn finalize(
    public: &TokenPublicKey,
    pending: &PendingToken,
    response: &[u8],
) -> Result<[u8; TOKEN_LEN]> {
    if response.len() != TOKEN_RESPONSE_LEN {
        return Err(CoreError::BadToken);
    }
    let input = token_input(&pending.nonce, &pending.challenge_digest, &pending.key_id);
    let sig = public
        .finalize(&BlindSignature(response.to_vec()), &pending.blinding, input)
        .map_err(|_| CoreError::BadToken)?;
    let mut token = [0u8; TOKEN_LEN];
    token[..2].copy_from_slice(&TOKEN_TYPE_PUBLIC.to_be_bytes());
    token[2..34].copy_from_slice(&pending.nonce);
    token[34..66].copy_from_slice(&pending.challenge_digest);
    token[66..98].copy_from_slice(&pending.key_id);
    token[98..].copy_from_slice(&sig);
    Ok(token)
}

/// Checks the framing of a `TokenRequest` for the issuer key `key_id` and
/// returns its blinded message (RFC 9578 §6.2: type, truncated key id).
pub fn blinded_message<'a>(key_id: &[u8; 32], request: &'a [u8]) -> Result<&'a [u8]> {
    if request.len() != TOKEN_REQUEST_LEN
        || request[..2] != TOKEN_TYPE_PUBLIC.to_be_bytes()
        || request[2] != key_id[31]
    {
        return Err(CoreError::BadToken);
    }
    Ok(&request[3..])
}

/// A token parsed from its wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedToken<'a> {
    pub nonce: &'a [u8; 32],
    pub challenge_digest: &'a [u8; 32],
    pub key_id: &'a [u8; 32],
    pub authenticator: &'a [u8],
}

/// Parses a token; only type `0x0002` is accepted.
pub fn parse(token: &[u8]) -> Result<ParsedToken<'_>> {
    if token.len() != TOKEN_LEN || token[..2] != TOKEN_TYPE_PUBLIC.to_be_bytes() {
        return Err(CoreError::BadToken);
    }
    let field = |range: core::ops::Range<usize>| -> Result<&[u8; 32]> {
        token[range].try_into().map_err(|_| CoreError::BadToken)
    };
    Ok(ParsedToken {
        nonce: field(2..34)?,
        challenge_digest: field(34..66)?,
        key_id: field(66..98)?,
        authenticator: &token[98..],
    })
}

/// Verifies a parsed token for an expected challenge and issuer key. The
/// caller then spends `nonce` atomically.
pub fn verify(
    public: &TokenPublicKey,
    public_key_id: &[u8; 32],
    expected_challenge_digest: &[u8; 32],
    token: &ParsedToken<'_>,
) -> Result<()> {
    if !kdf::ct_eq(token.challenge_digest, expected_challenge_digest) {
        return Err(CoreError::BadToken);
    }
    if !kdf::ct_eq(token.key_id, public_key_id) {
        return Err(CoreError::BadToken);
    }
    let input = token_input(token.nonce, token.challenge_digest, token.key_id);
    public
        .verify(&Signature(token.authenticator.to_vec()), None, input)
        .map_err(|_| CoreError::BadToken)
}

/// SPKI encoding of an issuer public key (what the transparency log holds).
pub fn public_key_spki(public: &TokenPublicKey) -> Result<Vec<u8>> {
    public.to_spki().map_err(|_| CoreError::Invalid)
}

/// Parses an issuer public key from its DER encoding (SubjectPublicKeyInfo
/// with `rsaEncryption`, as OpenSSL writes it).
pub fn public_key_from_der(der: &[u8]) -> Result<TokenPublicKey> {
    TokenPublicKey::from_der(der).map_err(|_| CoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blind_rsa_signatures::KeyPair;

    /// A relay ticket binds its relay and hour and no day context: a
    /// ticket of one relay or hour is never another's, nor a day token.
    #[test]
    fn live_view_challenges_bind_relay_and_hour() {
        let at = |relay: u8, hour: u32| Challenge::live_view("guichet.example", "relay.example", &[relay; 32], hour).unwrap();
        let mut seen = std::collections::HashSet::new();
        for c in [at(1, 500_000), at(2, 500_000), at(1, 500_001)] {
            assert!(seen.insert(c.digest()));
        }
        for context in Context::ALL {
            assert!(seen.insert(Challenge::new("guichet.example", "relay.example", context, 500_000 / 24).unwrap().digest()));
        }
        assert!(!Context::ALL.contains(&Context::LiveView));
        assert_eq!(Context::from_code(7), Some(Context::LiveView));
        assert_eq!(Context::LiveView.name(), "live-view");
    }

    // Test-only issuer (local, no network observer): the production issuer
    // is OpenSSL in `qxp-planes`.
    fn generate_key() -> Result<KeyPair<Sha384, PSS, Deterministic>> {
        let mut rng = blind_rsa_signatures::DefaultRng;
        KeyPair::generate(&mut rng, 2048).map_err(|_| CoreError::Random)
    }

    fn issue(
        secret: &blind_rsa_signatures::SecretKey<Sha384, PSS, Deterministic>,
        key_id: &[u8; 32],
        request: &[u8],
    ) -> Result<[u8; NK]> {
        let sig = secret
            .blind_sign(blinded_message(key_id, request)?)
            .map_err(|_| CoreError::BadToken)?;
        sig.0.as_slice().try_into().map_err(|_| CoreError::BadToken)
    }

    #[test]
    fn issuer_keys_in_a_non_canonical_encoding_are_refused() {
        let pair = generate_key().unwrap();
        let spki = public_key_spki(&pair.pk).unwrap();
        assert!(public_key_from_spki(&spki).is_ok());
        // The MGF1 hash identifier of the RSASSA-PSS parameters replaced
        // by garbage, then the salt length changed: both were accepted.
        let at = spki.windows(4).position(|w| w == [0xa1, 0x1a, 0x30, 0x18]).unwrap() + 15;
        let mut garbage = spki.clone();
        garbage[at..at + 8].copy_from_slice(&[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(public_key_from_spki(&garbage).unwrap_err(), CoreError::Invalid);
        let salt = spki.windows(4).position(|w| w == [0xa2, 0x03, 0x02, 0x01]).unwrap() + 4;
        let mut other_salt = spki.clone();
        other_salt[salt] = 0x20;
        assert_eq!(public_key_from_spki(&other_salt).unwrap_err(), CoreError::Invalid);
    }

    #[test]
    fn request_framing_is_checked() {
        let kp = generate_key().unwrap();
        let key_id = token_key_id(&kp.pk).unwrap();
        let challenge = Challenge::new("i", "o", Context::Deposit, 1).unwrap();
        let (req, _) = request(&kp.pk, &challenge).unwrap();
        assert_eq!(blinded_message(&key_id, &req).unwrap(), &req[3..]);
        assert!(blinded_message(&key_id, &req[..req.len() - 1]).is_err());
        let mut other_type = req;
        other_type[1] = 1;
        assert!(blinded_message(&key_id, &other_type).is_err());
        let mut other_key = req;
        other_key[2] ^= 1;
        assert!(blinded_message(&key_id, &other_key).is_err());
        // DER (rsaEncryption) and SPKI (RSASSA-PSS) give the same key.
        let der = kp.pk.to_der().unwrap();
        assert_eq!(public_key_spki(&public_key_from_der(&der).unwrap()).unwrap(), public_key_spki(&kp.pk).unwrap());
    }

    #[test]
    fn round_trip_and_context_binding() {
        let kp = generate_key().unwrap();
        let key_id = token_key_id(&kp.pk).unwrap();
        let challenge = Challenge::new("guichet.test", "poste.test", Context::Deposit, 20_000).unwrap();
        let (req, pending) = request(&kp.pk, &challenge).unwrap();
        let resp = issue(&kp.sk, &key_id, &req).unwrap();
        let token = finalize(&kp.pk, &pending, &resp).unwrap();
        let parsed = parse(&token).unwrap();
        verify(&kp.pk, &key_id, &challenge.digest(), &parsed).unwrap();

        // Another day, another context: refused.
        let other_day = Challenge::new("guichet.test", "poste.test", Context::Deposit, 20_001).unwrap();
        assert!(verify(&kp.pk, &key_id, &other_day.digest(), &parsed).is_err());
        let other_ctx = Challenge::new("guichet.test", "poste.test", Context::Subscribe, 20_000).unwrap();
        assert!(verify(&kp.pk, &key_id, &other_ctx.digest(), &parsed).is_err());

        // Another issuer key: refused.
        let kp2 = generate_key().unwrap();
        let id2 = token_key_id(&kp2.pk).unwrap();
        assert!(verify(&kp2.pk, &id2, &challenge.digest(), &parsed).is_err());

        // Truncated or tampered token: refused.
        assert!(parse(&token[..TOKEN_LEN - 1]).is_err());
        let mut tampered = token;
        tampered[TOKEN_LEN - 1] ^= 1;
        let p = parse(&tampered).unwrap();
        assert!(verify(&kp.pk, &key_id, &challenge.digest(), &p).is_err());
        let mut nonce_changed = token;
        nonce_changed[5] ^= 1;
        let p = parse(&nonce_changed).unwrap();
        assert!(verify(&kp.pk, &key_id, &challenge.digest(), &p).is_err());

        // A request for another key id is refused by the issuer.
        assert!(issue(&kp.sk, &id2, &req).is_err() || id2[31] == key_id[31]);
    }

    #[test]
    fn poste_with_public_key_only_cannot_mint() {
        // The verifier only holds the public key: a "token" built from a
        // random authenticator never verifies.
        let kp = generate_key().unwrap();
        let key_id = token_key_id(&kp.pk).unwrap();
        let challenge = Challenge::new("g", "p", Context::Deposit, 1).unwrap();
        let mut forged = [0u8; TOKEN_LEN];
        forged[..2].copy_from_slice(&TOKEN_TYPE_PUBLIC.to_be_bytes());
        forged[34..66].copy_from_slice(&challenge.digest());
        forged[66..98].copy_from_slice(&key_id);
        forged[98..].copy_from_slice(&kdf::random::<256>().unwrap());
        let p = parse(&forged).unwrap();
        assert!(verify(&kp.pk, &key_id, &challenge.digest(), &p).is_err());
    }
}
