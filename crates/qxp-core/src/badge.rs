//! Anonymous badges.
//!
//! A badge proof is an RFC 9578 type 2 token under the issuer key of
//! `(badge, month)`, a key logged in the Vitrine for everyone (one per badge
//! and month). The client blinds the token input, so the
//! Guichet signs without seeing it (RFC 9474). The challenge digest of the
//! token binds where the proof is shown: the conversation (its MLS group
//! id) and the presenter's contact key in it. A proof copied into another
//! conversation, or shown by another member of the same one, does not
//! verify; the only field two proofs of one badge and month share is the
//! key id, which every holder of that badge has that month.
//!
//! Proofs expire with their key: a key's proofs are accepted during its
//! month and the next. A badge that is withdrawn is no longer issued, so it
//! disappears from every conversation within two months at most.
//!
//! RSA blind signatures are not post-quantum: a quantum computer could
//! forge proofs. The blinding hides the token input from the signer
//! whatever its computing power, so recorded proofs stay unlinkable.

use crate::tokens::{self, Challenge, PendingToken, TokenPublicKey, TOKEN_REQUEST_LEN};
use crate::translog::LogView;
use crate::{kdf, CoreError, Result};

/// Longest badge name (bytes).
pub const MAX_BADGE_LEN: usize = 32;
/// The seniority badge: issued to accounts created at least
/// [`SENIORITY_DAYS`] days ago, without any stored grant.
pub const SENIORITY: &str = "seniority";
pub const SENIORITY_DAYS: u32 = 7;
/// Badges that vouch for something: always in their own colour, whatever
/// the wearer asks, or a copy in another colour would pass for them.
pub const PROTECTED_BADGES: [&str; 11] = [
    "staff",
    "system",
    "server-admin",
    "moderator",
    "verified",
    "checked-auto",
    "key-changed",
    "ker-verified",
    "bot",
    "bot-certified",
    "golden-bug-hunter",
];
/// Colour codes of a worn badge: 0 its own, 1 to 10 the list, 11 that of
/// the profile.
pub const LAST_COLOUR: u8 = 11;

/// The colour to paint a badge in, from the code its wearer sent: its own
/// for a protected badge and for a code this version does not know.
#[must_use]
pub fn worn_colour(badge: &str, code: u8) -> u8 {
    // The drawings spell names with a hyphen, the server allows both.
    let is = |p: &&str| p.bytes().eq(badge.bytes().map(|b| if b == b'_' { b'-' } else { b }));
    if code > LAST_COLOUR || PROTECTED_BADGES.iter().any(is) { 0 } else { code }
}

/// A proof is a token.
pub const PROOF_LEN: usize = tokens::TOKEN_LEN;

const ISSUER: &[u8] = b"qxp/badge/v1";
const CONTEXT_DOMAIN: &[u8] = b"qxp/badge-context/v1";

/// Badge names are `[a-z0-9_-]{1,32}`.
#[must_use]
pub fn valid_badge(name: &str) -> bool {
    (1..=MAX_BADGE_LEN).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// Calendar month (UTC) of a day number, counted from January 1970.
#[must_use]
pub fn month_of_day(day: u32) -> u32 {
    // Proleptic Gregorian civil date from a day count (H. Hinnant,
    // "chrono-Compatible Low-Level Date Algorithms", civil_from_days).
    let z = u64::from(day) + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    u32::try_from((year - 1970) * 12 + month - 1).unwrap_or(u32::MAX)
}

/// Whether proofs under the key of `month` are still accepted on `today`.
#[must_use]
pub fn current(month: u32, today: u32) -> bool {
    let now = month_of_day(today);
    month == now || month.saturating_add(1) == now
}

/// The challenge a proof of `badge` shown in `conversation` by the holder
/// of the contact key `presenter` is issued for.
pub fn challenge(badge: &str, month: u32, conversation: &[u8], presenter: &[u8; 32]) -> Result<Challenge> {
    if !valid_badge(badge) || conversation.is_empty() {
        return Err(CoreError::Invalid);
    }
    let conversation_len = u32::try_from(conversation.len()).map_err(|_| CoreError::Invalid)?;
    let redemption = kdf::sha256(&[
        CONTEXT_DOMAIN,
        &[badge.len() as u8],
        badge.as_bytes(),
        &month.to_be_bytes(),
        &conversation_len.to_be_bytes(),
        conversation,
        presenter,
    ]);
    Challenge::from_parts(ISSUER, &redemption, b"")
}

/// A blinded request for a proof; [`tokens::finalize`] turns the Guichet's
/// answer into the proof.
pub fn request(
    public: &TokenPublicKey,
    badge: &str,
    month: u32,
    conversation: &[u8],
    presenter: &[u8; 32],
) -> Result<([u8; TOKEN_REQUEST_LEN], PendingToken)> {
    tokens::request(public, &challenge(badge, month, conversation, presenter)?)
}

/// Verifies `proof`, shown in `conversation` by the holder of `presenter`,
/// against the badge keys of `view` below `max_index`. Returns the badge
/// and the month of its key.
pub fn verify(
    view: &LogView,
    max_index: u64,
    proof: &[u8],
    conversation: &[u8],
    presenter: &[u8; 32],
    today: u32,
) -> Result<(String, u32)> {
    let parsed = tokens::parse(proof)?;
    let key = view.badge_key_by_id(parsed.key_id, max_index).ok_or(CoreError::UntrustedKey)?;
    if !current(key.month, today) {
        return Err(CoreError::BadToken);
    }
    let public = tokens::public_key_from_spki(&key.spki)?;
    let challenge = challenge(&key.badge, key.month, conversation, presenter)?;
    tokens::verify(&public, &key.key_id, &challenge.digest(), &parsed)?;
    Ok((key.badge.clone(), key.month))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::{blinded_message, finalize, public_key_spki, token_key_id};
    use blind_rsa_signatures::{Deterministic, Sha384, PSS};
    use crate::translog::KnownBadgeKey;
    use blind_rsa_signatures::KeyPair;

    // 2026-11-07 and the first days of the months around it.
    const NOV_7: u32 = 20_764;
    const OCT_1: u32 = 20_727;
    const DEC_1: u32 = 20_788;
    const JAN_1: u32 = 20_819;

    struct Issuer {
        pair: KeyPair<Sha384, PSS, Deterministic>,
        key_id: [u8; 32],
    }

    impl Issuer {
        fn new() -> Self {
            let pair = KeyPair::generate(&mut blind_rsa_signatures::DefaultRng, 2048).unwrap();
            let key_id = token_key_id(&pair.pk).unwrap();
            Self { pair, key_id }
        }

        fn known(&self, badge: &str, month: u32, index: u64) -> KnownBadgeKey {
            KnownBadgeKey {
                badge: badge.into(),
                month,
                index,
                key_id: self.key_id,
                spki: public_key_spki(&self.pair.pk).unwrap(),
            }
        }

        /// Issues one proof; returns it with the blinded message the
        /// issuer saw.
        fn prove(&self, badge: &str, month: u32, conversation: &[u8], presenter: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
            let (req, pending) = request(&self.pair.pk, badge, month, conversation, presenter).unwrap();
            let blinded = blinded_message(&self.key_id, &req).unwrap().to_vec();
            let signed = self.pair.sk.blind_sign(&blinded).unwrap();
            (finalize(&self.pair.pk, &pending, &signed.0).unwrap().to_vec(), blinded)
        }
    }

    fn view(keys: Vec<KnownBadgeKey>) -> LogView {
        LogView { badge_keys: keys, ..LogView::default() }
    }

    #[test]
    fn months_follow_the_calendar() {
        assert_eq!(month_of_day(0), 0);
        assert_eq!(month_of_day(30), 0);
        assert_eq!(month_of_day(31), 1);
        assert_eq!(month_of_day(58), 1);
        assert_eq!(month_of_day(59), 2);
        // 2000-02-29 (leap day of a century year) and 2000-03-01.
        assert_eq!(month_of_day(11_016), 361);
        assert_eq!(month_of_day(11_017), 362);
        assert_eq!(month_of_day(NOV_7), 682);
        assert_eq!(month_of_day(OCT_1), 681);
        assert_eq!(month_of_day(OCT_1 - 1), 680);
        assert_eq!(month_of_day(DEC_1), 683);
        assert_eq!(month_of_day(DEC_1 - 1), 682);
        assert_eq!(month_of_day(JAN_1), 684);
    }

    #[test]
    fn names_are_checked() {
        for good in ["early", "seniority", "a", "x_1-2", "z".repeat(32).as_str()] {
            assert!(valid_badge(good), "{good}");
        }
        for bad in ["", "Early", "a b", "é", "z".repeat(33).as_str(), "a/b"] {
            assert!(!valid_badge(bad), "{bad}");
        }
    }

    #[test]
    fn a_proof_verifies_only_where_it_was_issued_for() {
        let issuer = Issuer::new();
        let month = month_of_day(NOV_7);
        let view = view(vec![issuer.known("early", month, 3)]);
        let (alice, bob) = ([0xa1; 32], [0xb0; 32]);
        let (proof, _) = issuer.prove("early", month, b"group-g", &alice);
        assert_eq!(proof.len(), PROOF_LEN);
        assert_eq!(verify(&view, 4, &proof, b"group-g", &alice, NOV_7).unwrap(), ("early".to_owned(), month));

        // Copied into another conversation, or shown by Bob in the same
        // one: the context does not match.
        assert_eq!(verify(&view, 4, &proof, b"group-h", &alice, NOV_7).unwrap_err(), CoreError::BadToken);
        assert_eq!(verify(&view, 4, &proof, b"group-g", &bob, NOV_7).unwrap_err(), CoreError::BadToken);
        // A key the verifier has not seen witnessed, or not at all.
        assert_eq!(verify(&view, 3, &proof, b"group-g", &alice, NOV_7).unwrap_err(), CoreError::UntrustedKey);
        assert_eq!(verify(&LogView::default(), 4, &proof, b"group-g", &alice, NOV_7).unwrap_err(), CoreError::UntrustedKey);
        // Issued for "early", relabelled as another badge whose key is the
        // same RSA key: the badge name is bound too.
        let renamed = view_with(&issuer, "staff", month);
        assert_eq!(verify(&renamed, 4, &proof, b"group-g", &alice, NOV_7).unwrap_err(), CoreError::BadToken);
        // Tampered or truncated.
        let mut tampered = proof.clone();
        tampered[PROOF_LEN - 1] ^= 1;
        assert!(verify(&view, 4, &tampered, b"group-g", &alice, NOV_7).is_err());
        assert!(verify(&view, 4, &proof[..PROOF_LEN - 1], b"group-g", &alice, NOV_7).is_err());
        // Nothing is issued for an invalid name or an empty context.
        assert!(request(&issuer.pair.pk, "Early", month, b"g", &alice).is_err());
        assert!(request(&issuer.pair.pk, "early", month, b"", &alice).is_err());
    }

    fn view_with(issuer: &Issuer, badge: &str, month: u32) -> LogView {
        view(vec![issuer.known(badge, month, 3)])
    }

    #[test]
    fn proofs_expire_one_month_after_their_key() {
        let issuer = Issuer::new();
        let october = month_of_day(OCT_1);
        let view = view_with(&issuer, "early", october);
        let key = [7; 32];
        let (proof, _) = issuer.prove("early", october, b"g", &key);
        assert!(verify(&view, 4, &proof, b"g", &key, OCT_1).is_ok());
        assert!(verify(&view, 4, &proof, b"g", &key, DEC_1 - 1).is_ok());
        assert_eq!(verify(&view, 4, &proof, b"g", &key, DEC_1).unwrap_err(), CoreError::BadToken);
        // A key of a future month is not accepted early.
        assert_eq!(verify(&view, 4, &proof, b"g", &key, OCT_1 - 1).unwrap_err(), CoreError::BadToken);
        assert!(current(october, NOV_7) && !current(october, JAN_1) && !current(october + 1, OCT_1));
    }

    /// What the issuer sees and what verifiers see share nothing but the
    /// key every holder of the badge uses: two presentations of one badge,
    /// by one holder in two conversations or by two holders, cannot be
    /// told apart from each other or matched to their issuance.
    #[test]
    fn presentations_are_unlinkable() {
        let issuer = Issuer::new();
        let month = month_of_day(NOV_7);
        let view = view_with(&issuer, "early", month);
        let alice = [0xa1; 32];
        let (p1, b1) = issuer.prove("early", month, b"conversation-one", &alice);
        let (p2, b2) = issuer.prove("early", month, b"conversation-two", &alice);
        let (p3, b3) = issuer.prove("early", month, b"conversation-one", &[0xb0; 32]);
        // The same request twice is blinded differently.
        let (p4, b4) = issuer.prove("early", month, b"conversation-one", &alice);
        let proofs = [&p1, &p2, &p3, &p4];
        let blinded = [&b1, &b2, &b3, &b4];
        for (i, p) in proofs.iter().enumerate() {
            let parsed = tokens::parse(p).unwrap();
            assert_eq!(parsed.key_id, &issuer.key_id);
            for (j, q) in proofs.iter().enumerate().skip(i + 1) {
                let other = tokens::parse(q).unwrap();
                assert_ne!(parsed.nonce, other.nonce, "{i} {j}");
                assert_ne!(parsed.authenticator, other.authenticator, "{i} {j}");
                assert_ne!(blinded[i], blinded[j]);
            }
            // The issuer never saw the signature, nonce or context it
            // signed: no 16-byte window of a proof is in any blinded
            // message.
            for b in blinded {
                assert!(!p.windows(16).any(|w| b.windows(16).any(|v| v == w)), "proof {i}");
                assert!(!b.windows(16).any(|w| w == &alice[..16] || w == &b"conversation-one"[..]));
            }
        }
        // Each still verifies where it was shown.
        assert!(verify(&view, 4, &p2, b"conversation-two", &alice, NOV_7).is_ok());
        assert!(verify(&view, 4, &p3, b"conversation-one", &[0xb0; 32], NOV_7).is_ok());
    }
}
