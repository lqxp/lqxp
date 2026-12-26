//! Memory-hard proof of work of the Guichet's anonymous entry points:
//! registration always, login
//! after repeated failures for a login, with a difficulty that grows.
//!
//! Hashcash over Argon2id (the KSF already used by OPAQUE, no new
//! primitive): find `nonce` such that
//! `Argon2id(password = nonce, salt = challenge)` starts with `bits` zero
//! bits; `challenge` binds the purpose, the Noise handshake hash of the
//! channel (a solution is never reusable on another connection) and the
//! canonical login. Solving costs `2^bits` evaluations on average, each
//! touching 1 MiB; verifying costs one evaluation, and the Guichet verifies
//! at most one solution per request and before any database work.

use argon2::{Algorithm, Argon2, Params, Version};

use crate::{kdf, CoreError, Result};

/// Argon2id parameters of one evaluation (protocol constants).
pub const POW_M_KIB: u32 = 1_024;
pub const POW_T: u32 = 1;
/// Highest difficulty a client accepts to solve (and a server may ask).
pub const MAX_BITS: u8 = 20;
/// Length of a solution.
pub const NONCE_LEN: usize = 8;

/// What a proof of work unlocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Register = 1,
    Login = 2,
    /// Login with the recovery words (`RECOVERY`), after failures.
    Recovery = 3,
    /// Tokens beyond the free daily quota.
    Tokens = 4,
}

/// Challenge of a channel.
#[must_use]
pub fn challenge(purpose: Purpose, handshake_hash: &[u8; 32], login: &str) -> [u8; 32] {
    kdf::sha256(&[b"qxp/pow/v1", &[purpose as u8], handshake_hash, login.as_bytes()])
}

/// Challenge of a token request beyond the free quota: bound to the
/// channel and to the blinded requests themselves (fresh random values),
/// so a solution serves one request only.
#[must_use]
pub fn tokens_challenge(handshake_hash: &[u8; 32], context: u32, day: u32, requests: &[Vec<u8>]) -> [u8; 32] {
    let mut digest = kdf::sha256(&[b"qxp/pow/tokens/v1", &context.to_be_bytes(), &day.to_be_bytes()]);
    for request in requests {
        digest = kdf::sha256(&[&digest, request]);
    }
    kdf::sha256(&[b"qxp/pow/v1", &[Purpose::Tokens as u8], handshake_hash, &digest])
}

fn evaluate(challenge: &[u8; 32], nonce: &[u8]) -> Result<[u8; 32]> {
    let params = Params::new(POW_M_KIB, POW_T, 1, Some(32)).map_err(|_| CoreError::Invalid)?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(nonce, challenge, &mut out)
        .map_err(|_| CoreError::Invalid)?;
    Ok(out)
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        if *byte == 0 {
            bits += 8;
        } else {
            return bits + byte.leading_zeros();
        }
    }
    bits
}

/// Whether `nonce` solves `challenge` at `bits` (always true for 0).
#[must_use]
pub fn verify(challenge: &[u8; 32], bits: u8, nonce: &[u8]) -> bool {
    if bits == 0 {
        return true;
    }
    if nonce.len() != NONCE_LEN || bits > MAX_BITS {
        return false;
    }
    evaluate(challenge, nonce).is_ok_and(|h| leading_zero_bits(&h) >= u32::from(bits))
}

/// Finds a solution (`2^bits` evaluations on average).
pub fn solve(challenge: &[u8; 32], bits: u8) -> Result<[u8; NONCE_LEN]> {
    solve_reporting(challenge, bits, &mut |_| {})
}

/// As [`solve`], calling `tried` with the number of evaluations done after
/// each one. The search has no fixed end: a user interface can only compare
/// the count with the `2^bits` expected.
pub fn solve_reporting(challenge: &[u8; 32], bits: u8, tried: &mut dyn FnMut(u64)) -> Result<[u8; NONCE_LEN]> {
    if bits > MAX_BITS {
        return Err(CoreError::Invalid);
    }
    let start = u64::from_be_bytes(kdf::random::<NONCE_LEN>()?);
    for i in 0..u64::MAX {
        let nonce = start.wrapping_add(i).to_be_bytes();
        let found = bits == 0 || leading_zero_bits(&evaluate(challenge, &nonce)?) >= u32::from(bits);
        tried(i + 1);
        if found {
            return Ok(nonce);
        }
    }
    Err(CoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_counts_every_evaluation() {
        let c = challenge(Purpose::Register, &[9; 32], "carol");
        let mut seen = Vec::new();
        let nonce = solve_reporting(&c, 4, &mut |n| seen.push(n)).unwrap();
        assert!(verify(&c, 4, &nonce));
        let expected: Vec<u64> = (1..=seen.len() as u64).collect();
        assert_eq!(seen, expected);
        let mut calls = 0;
        assert!(solve_reporting(&c, MAX_BITS + 1, &mut |_| calls += 1).is_err());
        assert_eq!(calls, 0);
    }

    #[test]
    fn solutions_verify_only_for_their_channel_and_difficulty() {
        let c = challenge(Purpose::Register, &[7; 32], "alice");
        let nonce = solve(&c, 6).unwrap();
        assert!(verify(&c, 6, &nonce));
        assert!(verify(&c, 0, b""));
        // Another channel, purpose or login: another challenge.
        for other in [
            challenge(Purpose::Register, &[8; 32], "alice"),
            challenge(Purpose::Login, &[7; 32], "alice"),
            challenge(Purpose::Register, &[7; 32], "bob"),
        ] {
            assert_ne!(other, c);
        }
        // Wrong length, too hard, or simply not a solution.
        assert!(!verify(&c, 6, &nonce[..7]));
        assert!(!verify(&c, MAX_BITS + 1, &nonce));
        let misses = (0u64..64).filter(|n| !verify(&c, 6, &n.to_be_bytes())).count();
        assert!(misses > 40, "most nonces fail at 6 bits");
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
        let mut h = [0u8; 32];
        h[1] = 0x10;
        assert_eq!(leading_zero_bits(&h), 11);
    }
}
