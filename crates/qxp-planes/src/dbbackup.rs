//! Operator backups of the database.
//!
//! * At the first start of qxp.2 (`qxp db-init`, or `qxp db-backup-key`)
//!   a post-quantum hybrid key pair is drawn: HPKE (RFC 9180) with the
//!   X-Wing KEM (ML-KEM-768 + X25519) and ChaCha20-Poly1305. The private
//!   key is printed once for the operator and never written; the server
//!   keeps only the public key, so it can write backups it cannot read.
//!   The server also draws an ML-DSA-65 key that signs every backup; its
//!   public part goes into the operator's private key text, so a restore
//!   takes only files this server wrote, not one sealed by anyone holding
//!   the public encryption key.
//! * `qxp db-backup` writes one encrypted `pg_dump` per schema, each with
//!   its own plane role, and deletes backups older than 30 days. The
//!   content of `poste.objects` (files, group changes, invitations) stays
//!   out: it is gone after seven days, a backup lives thirty.
//! * `qxp db-restore` decrypts with the private key and `pg_restore`s.
//!
//! File: `QXPDBK1\n`, header length (u16) and header (schema, day), the
//! X-Wing encapsulation, then frames `len:u32 ‖ AEAD(chunk)` of one HPKE
//! context (RFC 9180 §5.2: the sequence number orders the frames); the
//! header and `last` flag are authenticated, so a truncated, reordered or
//! relabelled file does not decrypt. Last, the ML-DSA-65 signature of
//! everything before it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use qxp_core::sig::{MlDsa65Key, MlDsa65Public, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};

use crate::db::Schema;
use crate::{PlaneError, PlaneResult};

const MAGIC: &[u8] = b"QXPDBK2\n";
const INFO: &[u8] = b"qxp/db-backup/v1";
/// FIPS 204 context of the backup signature.
const SIGNATURE_CONTEXT: &[u8] = b"qxp/db-backup/v2";
const SECRET_PREFIX: &str = "QXP-DB-BACKUP-SECRET-2-";
const PUBLIC_PREFIX: &str = "qxp-db-backup-public-1:";
/// Plaintext bytes per frame.
const CHUNK: usize = 1 << 20;
/// Days a backup file is kept.
pub const RETENTION_DAYS: u32 = 30;
/// Public key file in the key directory.
pub const PUBLIC_FILE: &str = "db-backup.pub";
/// Seed of the signing key in the key directory (mode 0600).
pub const SIGNING_FILE: &str = "db-backup.sign";
/// Extension of a backup file.
pub const EXTENSION: &str = "qxpdbk";


/// A new key pair for backups signed by `signing`: (private key text,
/// public key text). The private text carries the signature key.
pub fn generate(signing: &MlDsa65Key) -> (Zeroizing<String>, String) {
    let (sk, pk) = XWing::gen_keypair();
    let mut secret_bytes = Zeroizing::new(sk.to_bytes().to_vec());
    secret_bytes.extend_from_slice(&signing.public());
    let secret = Zeroizing::new(format!("{SECRET_PREFIX}{}", B64URL.encode(&*secret_bytes)));
    let public = format!("{PUBLIC_PREFIX}{}", B64URL.encode(pk.to_bytes()));
    (secret, public)
}

fn bad(what: &'static str) -> PlaneError {
    PlaneError::State(what)
}

fn parse_public(text: &str) -> PlaneResult<<XWing as hpke::Kem>::PublicKey> {
    let b64 = text.trim().strip_prefix(PUBLIC_PREFIX).ok_or(bad("not a database backup public key"))?;
    let bytes = B64URL.decode(b64).map_err(|_| bad("database backup public key"))?;
    <XWing as hpke::Kem>::PublicKey::from_bytes(&bytes).map_err(|_| bad("database backup public key"))
}

fn parse_secret(text: &str) -> PlaneResult<(<XWing as hpke::Kem>::PrivateKey, MlDsa65Public)> {
    let b64 = text.trim().strip_prefix(SECRET_PREFIX).ok_or(bad("not a database backup private key"))?;
    let bytes = Zeroizing::new(B64URL.decode(b64).map_err(|_| bad("database backup private key"))?);
    let split = bytes.len().checked_sub(MLDSA65_PK_LEN).ok_or(bad("database backup private key"))?;
    let sk = <XWing as hpke::Kem>::PrivateKey::from_bytes(&bytes[..split]).map_err(|_| bad("database backup private key"))?;
    let signer = MlDsa65Public::from_bytes(&bytes[split..]).map_err(|_| bad("database backup private key"))?;
    Ok((sk, signer))
}

fn load_signing(key_dir: &Path, create: bool) -> PlaneResult<MlDsa65Key> {
    let seed = crate::keys::secret32(key_dir, SIGNING_FILE, create)?;
    Ok(MlDsa65Key::from_seed(&seed))
}

/// Writes the signing key (mode 0600) and the public key file (mode
/// 0644) if absent and returns the private key to print once; `None`
/// when a key exists already.
pub fn init_key(key_dir: &Path) -> PlaneResult<Option<Zeroizing<String>>> {
    let path = key_dir.join(PUBLIC_FILE);
    if path.exists() {
        if !key_dir.join(SIGNING_FILE).exists() {
            return Err(PlaneError::KeyFile(PUBLIC_FILE.into(), "from before signed backups: move it away and run `qxp db-backup-key` again"));
        }
        return Ok(None);
    }
    std::fs::create_dir_all(key_dir)?;
    let signing = load_signing(key_dir, true)?;
    let (secret, public) = generate(&signing);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
    file.write_all(public.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(Some(secret))
}

/// Reads the public key file of `key_dir`.
pub fn load_public(key_dir: &Path) -> PlaneResult<String> {
    std::fs::read_to_string(key_dir.join(PUBLIC_FILE)).map_err(|_| PlaneError::KeyFile(PUBLIC_FILE.into(), "missing: run `qxp db-backup-key`"))
}

fn header(schema: Schema, day: u32) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(schema.name().as_bytes());
    h.push(0);
    h.extend_from_slice(&day.to_be_bytes());
    h
}

fn frame_aad(header: &[u8], last: bool) -> Vec<u8> {
    let mut aad = header.to_vec();
    aad.push(u8::from(last));
    aad
}

/// Encrypts `plain` (a dump of `schema` made on `day`) to `public` and
/// signs the file with `signing`.
pub fn seal(public: &str, signing: &MlDsa65Key, schema: Schema, day: u32, plain: &[u8]) -> PlaneResult<Vec<u8>> {
    let pk = parse_public(public)?;
    let header = header(schema, day);
    let mut info = INFO.to_vec();
    info.extend_from_slice(&header);
    let (encapped, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, &info)
        .map_err(|_| bad("backup encryption"))?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&u16::try_from(header.len()).map_err(|_| bad("header"))?.to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&encapped.to_bytes());
    let chunks: Vec<&[u8]> = if plain.is_empty() { vec![&[][..]] } else { plain.chunks(CHUNK).collect() };
    for (i, chunk) in chunks.iter().enumerate() {
        let sealed = ctx
            .seal(chunk, &frame_aad(&header, i + 1 == chunks.len()))
            .map_err(|_| bad("backup encryption"))?;
        out.extend_from_slice(&u32::try_from(sealed.len()).map_err(|_| bad("frame"))?.to_be_bytes());
        out.extend_from_slice(&sealed);
    }
    let signature = signing.sign(&out, SIGNATURE_CONTEXT).map_err(|_| bad("backup signature"))?;
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Checks the signature of a backup file and decrypts it; returns its
/// schema name, day and the dump.
pub fn open(secret: &str, file: &[u8]) -> PlaneResult<(String, u32, Zeroizing<Vec<u8>>)> {
    let (sk, signer) = parse_secret(secret)?;
    let signed_len = file.len().checked_sub(MLDSA65_SIG_LEN).ok_or(bad("truncated backup"))?;
    let (file, signature) = file.split_at(signed_len);
    signer
        .verify(file, SIGNATURE_CONTEXT, signature)
        .map_err(|_| bad("backup not signed by this server, altered or truncated"))?;
    let rest = file.strip_prefix(MAGIC).ok_or(bad("not a qxp database backup"))?;
    let take = |rest: &mut &[u8], n: usize| -> PlaneResult<Vec<u8>> {
        if rest.len() < n {
            return Err(bad("truncated backup"));
        }
        let (a, b) = rest.split_at(n);
        *rest = b;
        Ok(a.to_vec())
    };
    let mut rest = rest;
    let hlen = take(&mut rest, 2)?;
    let header = take(&mut rest, usize::from(u16::from_be_bytes([hlen[0], hlen[1]])))?;
    let enc_len = <<XWing as hpke::Kem>::EncappedKey as Serializable>::size();
    let encapped = <XWing as hpke::Kem>::EncappedKey::from_bytes(&take(&mut rest, enc_len)?).map_err(|_| bad("backup"))?;
    let mut info = INFO.to_vec();
    info.extend_from_slice(&header);
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeR::Base, &sk, &encapped, &info)
        .map_err(|_| bad("backup does not decrypt with this key"))?;
    let mut plain = Zeroizing::new(Vec::new());
    loop {
        let len = take(&mut rest, 4)?;
        let sealed = take(&mut rest, usize::try_from(u32::from_be_bytes([len[0], len[1], len[2], len[3]])).map_err(|_| bad("frame"))?)?;
        let last = rest.is_empty();
        let chunk = ctx
            .open(&sealed, &frame_aad(&header, last))
            .map_err(|_| bad("backup altered, truncated or for another key"))?;
        plain.extend_from_slice(&chunk);
        if last {
            break;
        }
    }
    let nul = header.iter().position(|b| *b == 0).ok_or(bad("header"))?;
    let schema = String::from_utf8(header[..nul].to_vec()).map_err(|_| bad("header"))?;
    let day_bytes: [u8; 4] = header.get(nul + 1..).and_then(|d| d.try_into().ok()).ok_or(bad("header"))?;
    Ok((schema, u32::from_be_bytes(day_bytes), plain))
}

fn run(mut command: Command, input: Option<&[u8]>) -> PlaneResult<Vec<u8>> {
    command.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|_| bad("pg_dump / pg_restore not found"))?;
    if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(data)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        tracing::error!(stderr = %String::from_utf8_lossy(&out.stderr), "PostgreSQL tool failed");
        return Err(bad("PostgreSQL tool failed (see the log)"));
    }
    Ok(out.stdout)
}

/// Dumps each schema with its own role URL, encrypts it to the public key
/// of `key_dir` into `out_dir`, then deletes backups older than 30 days.
/// Returns the files written.
pub fn backup(urls: &[(Schema, &str)], key_dir: &Path, out_dir: &Path) -> PlaneResult<Vec<PathBuf>> {
    let public = load_public(key_dir)?;
    let signing = load_signing(key_dir, false)?;
    std::fs::create_dir_all(out_dir)?;
    let day = crate::today();
    let stamp = crate::now_ms() / 1_000;
    let mut written = Vec::new();
    for (schema, url) in urls {
        let mut dump = Command::new("pg_dump");
        dump.args(["--format=custom", "--no-owner", "--no-privileges", "--exclude-table-data=poste.objects", "--schema", schema.name(), "--dbname", url]);
        let plain = Zeroizing::new(run(dump, None)?);
        let sealed = seal(&public, &signing, *schema, day, &plain)?;
        let path = out_dir.join(format!("{}-{stamp}.{EXTENSION}", schema.name()));
        let tmp = path.with_extension("part");
        std::fs::write(&tmp, &sealed)?;
        std::fs::rename(&tmp, &path)?;
        written.push(path);
    }
    prune(out_dir, std::time::SystemTime::now())?;
    Ok(written)
}

/// Deletes the backup files of `dir` older than [`RETENTION_DAYS`] at `now`.
pub fn prune(dir: &Path, now: std::time::SystemTime) -> PlaneResult<usize> {
    let limit = std::time::Duration::from_secs(u64::from(RETENTION_DAYS) * 86_400);
    let mut removed = 0;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(EXTENSION) {
            continue;
        }
        let modified = std::fs::metadata(&path)?.modified()?;
        if now.duration_since(modified).is_ok_and(|age| age > limit) {
            std::fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Restores a backup file into its schema (the role URL of that plane),
/// replacing what is there. `secret` is the private key text.
pub fn restore(secret: &str, file: &Path, url: &str) -> PlaneResult<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(file)?.read_to_end(&mut bytes)?;
    let (schema, _day, plain) = open(secret, &bytes)?;
    let mut restore = Command::new("pg_restore");
    restore.args(["--clean", "--if-exists", "--no-owner", "--no-privileges", "--single-transaction", "--schema", &schema, "--dbname", url]);
    run(restore, Some(&plain))?;
    Ok(schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_dumps_open_only_whole_and_with_the_key() {
        let signing = MlDsa65Key::from_seed(&[1; 32]);
        let (secret, public) = generate(&signing);
        let data: Vec<u8> = (0..(2 * CHUNK + 1234)).map(|i| u8::try_from(i % 251).unwrap()).collect();
        for plain in [&data[..], &[][..], &data[..10]] {
            let file = seal(&public, &signing, Schema::Poste, 20_000, plain).unwrap();
            let (schema, day, back) = open(&secret, &file).unwrap();
            assert_eq!((schema.as_str(), day, &back[..]), ("poste", 20_000, plain));
        }
        let file = seal(&public, &signing, Schema::Guichet, 20_000, &data).unwrap();
        // Another key, a flipped byte, a truncated file, a relabelled
        // schema: refused.
        let (other, _) = generate(&signing);
        assert!(open(&other, &file).is_err());
        let mut flipped = file.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(open(&secret, &flipped).is_err());
        let frame = 4 + CHUNK + 16;
        let (body, signature) = file.split_at(file.len() - MLDSA65_SIG_LEN);
        let cut = |n: usize| {
            let mut short = body[..body.len() - n].to_vec();
            short.extend_from_slice(&signing.sign(&short, SIGNATURE_CONTEXT).unwrap());
            short
        };
        assert!(open(&secret, &file[..file.len() - (1234 + 16 + 4)]).is_err(), "unsigned cut");
        assert!(open(&secret, &cut(1234 + 16 + 4)).is_err(), "last frame dropped, signed again");
        assert!(open(&secret, &cut(1234 + 16 + 4 + frame)).is_err(), "two frames dropped, signed again");
        assert!(open(&secret, body).is_err(), "signature dropped");
        assert_eq!(signature.len(), MLDSA65_SIG_LEN);
        let mut relabelled = body.to_vec();
        relabelled[MAGIC.len() + 2] = b'p';
        let signed = signing.sign(&relabelled, SIGNATURE_CONTEXT).unwrap();
        relabelled.extend_from_slice(&signed);
        assert!(open(&secret, &relabelled).is_err());
        // The private key never appears in the public text.
        assert!(!public.contains(secret.trim_start_matches(SECRET_PREFIX)));
    }
}
