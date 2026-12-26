//! Short invite codes: eight characters typed or read
//! aloud (`K7QM-2XAB`), valid 10 minutes, usable once. No directory and no
//! login search: the code only points to the invitation link secret,
//! stored as a short object on the Poste.
//!
//! * The object id, capabilities and key come from Argon2id over the code
//!   and its 10-minute window. The Poste only sees that id and the hash of
//!   the read capability; testing one guess costs one Argon2id run, and the
//!   window in the salt makes precomputation useless (40-bit codes, a
//!   window lives 20 minutes at most).
//! * The object is erased at its first read (single use) or at expiry
//!   (10 minutes, purged within the minute).

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::envelope::ObjectKeys;
use crate::{kdf, CoreError, Result};

/// Characters of a code (Crockford base32, 5 bits each: 40 bits).
pub const CODE_LEN: usize = 8;
/// Width of a code window.
pub const WINDOW_MS: u64 = 600_000;
/// Crockford base32 alphabet (no I, L, O, U).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Argon2id cost (OWASP 2024 minimum: 19 MiB, 2 passes), kept low enough
/// for a browser Worker to try the few candidate windows in about a second.
const M_KIB: u32 = 19_456;
const T_COST: u32 = 2;

/// A fresh random code, displayed as `XXXX-XXXX`.
pub fn generate() -> Result<String> {
    let bits: [u8; 5] = kdf::random()?;
    let mut n = bits.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let mut chars = [0u8; CODE_LEN];
    for c in chars.iter_mut().rev() {
        *c = ALPHABET[usize::try_from(n & 31).map_err(|_| CoreError::Invalid)?];
        n >>= 5;
    }
    let s = String::from_utf8(chars.to_vec()).map_err(|_| CoreError::Invalid)?;
    Ok(format!("{}-{}", &s[..4], &s[4..]))
}

/// Canonical form of a typed code: upper case, separators and spaces
/// dropped, Crockford substitutions (`O` → `0`, `I`/`L` → `1`).
pub fn normalize(code: &str) -> Result<String> {
    let mut out = String::with_capacity(CODE_LEN);
    for ch in code.chars() {
        let c = match ch.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            return Err(CoreError::Invalid);
        }
        out.push(c);
    }
    if out.len() != CODE_LEN {
        return Err(CoreError::Invalid);
    }
    Ok(out)
}

/// Window of a time in milliseconds.
#[must_use]
pub const fn window(now_ms: u64) -> u64 {
    now_ms / WINDOW_MS
}

/// Windows a joiner tries at `now_ms`: the code was made at most
/// 10 minutes (plus a minute of rounding) ago; a clock up to 10 minutes
/// off either way is tolerated.
#[must_use]
pub fn candidate_windows(now_ms: u64) -> [u64; 4] {
    let w = window(now_ms);
    [w, w.saturating_sub(1), w.saturating_sub(2), w + 1]
}

/// Argon2id seed of `code` (normalized) in `window`, under a domain of
/// its own per use of short codes.
pub(crate) fn stretch(code: &str, domain: &[u8], window: u64) -> Result<Zeroizing<[u8; 32]>> {
    let normalized = normalize(code)?;
    let params = Params::new(M_KIB, T_COST, 1, Some(32)).map_err(|_| CoreError::Invalid)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut salt = domain.to_vec();
    salt.extend_from_slice(&window.to_be_bytes());
    let mut seed = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normalized.as_bytes(), &salt, &mut seed[..])
        .map_err(|_| CoreError::Invalid)?;
    Ok(seed)
}

/// Object keys of `code` (normalized) in `window`.
pub fn keys(code: &str, window: u64) -> Result<ObjectKeys> {
    let seed = stretch(code, b"qxp/invite-code/v1", window)?;
    let derive = |purpose: &[u8]| kdf::hkdf::<32>(&seed[..], b"qxp/invite-code/v1", purpose);
    Ok(ObjectKeys {
        id: derive(b"object-id")?,
        read_cap: derive(b"read-cap")?,
        delete_cap: derive(b"delete-cap")?,
        key: derive(b"object-key")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_eight_crockford_characters_and_normalize() {
        for _ in 0..200 {
            let code = generate().unwrap();
            assert_eq!(code.len(), 9);
            assert_eq!(&code[4..5], "-");
            assert_eq!(normalize(&code).unwrap().len(), CODE_LEN);
        }
        assert_eq!(normalize(" k7qm-2xab ").unwrap(), "K7QM2XAB");
        assert_eq!(normalize("oil1-0000").unwrap(), "01110000");
        for bad in ["", "K7QM-2XA", "K7QM-2XABC", "K7QM-2XAU", "K7QM-2XA!", "K7QM-2XAé"] {
            assert_eq!(normalize(bad), Err(CoreError::Invalid), "{bad}");
        }
    }

    #[test]
    fn keys_depend_on_the_code_and_the_window_only() {
        let a = keys("K7QM-2XAB", 5).unwrap();
        let same = keys("k7qm 2xab", 5).unwrap();
        assert_eq!((a.id, a.read_cap, a.key), (same.id, same.read_cap, same.key));
        let other_window = keys("K7QM-2XAB", 6).unwrap();
        let other_code = keys("K7QM-2XAC", 5).unwrap();
        assert_ne!(a.id, other_window.id);
        assert_ne!(a.id, other_code.id);
        let all = [a.id, a.read_cap, a.delete_cap, a.key];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
    }

    #[test]
    fn the_creation_window_is_always_a_candidate_for_eleven_minutes() {
        for created in (0..3_600_000_u64).step_by(7_919) {
            for later in (0..=11 * 60_000_u64).step_by(30_000) {
                assert!(candidate_windows(created + later).contains(&window(created)));
            }
        }
    }
}
