//! Byte-equal cross-target vectors of the qxp-core facade and the wire codec.
//!
//! `data/fixture.json` holds `inputs` (fixed patterns, plus the outputs of
//! randomized operations drawn once at generation: MLS states, a sealed
//! envelope, a Noise first message, backup chunks, an HPKE ciphertext, a
//! proof-of-work nonce, the hedged ML-DSA signatures) and the `outputs`
//! that [`compute`] must reproduce on every target. The file is written
//! once by `qxp-vectors-gen` and never regenerated silently: a mismatch
//! fails and names the vector.

use std::collections::BTreeMap;

use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{AeadType, HpkeCiphertext, HpkeConfig};
use openmls_traits::OpenMlsProvider;
use qxp_core::backup::BackupKeys;
use qxp_core::call::{
    frame_digest, parse_header, BaseKey, CallCap, CallRef, DigestList, FrameVerifier, LayerId, ReceiverKeys, SignalReceiver, SignedAnnouncement,
    SFRAME_SUITE,
};
#[cfg(not(target_arch = "wasm32"))]
use qxp_core::call::{SignalKind, SignalSender};
use qxp_core::channel::{
    split_into_leaves, ChannelCheckpoint, ChannelEvent, ChannelId, ChannelText,
    ChannelTrust, ChannelUpdate, ChannelVerifier, DisplayName, EntryBody, Genesis, ModeratorCert, ModeratorId, ModeratorRevoke,
    Post, Retract, RevokeReason, SignedEntry,
};
use qxp_core::call::host::HostControl;
use qxp_core::call::CallNonce;
use qxp_core::checkpoint::SignedCheckpoint;
use qxp_core::content::{CallControl, CallInvite, CallKey};
use qxp_core::model::{CallId, CallMedia, ContactKeyId, MemberRef};
use qxp_core::envelope::{cap_hash, invite_keys, open_envelope, open_object, seal_object_with, ObjectKeys};
use qxp_core::identity::{credential_identity, fingerprint, safety_number, safety_words, verify_credential, DeviceCertificate, ROLE_AUTHORITY};
use qxp_core::merkle::{empty_root, leaf_data, leaf_hash, node_hash, verify_consistency, verify_inclusion, CompactRange, ProofTree};
use qxp_core::mls::{Group, Incoming, Members, Provider, SUITE};
use qxp_core::noise::{Responder, StaticKeys};
use qxp_core::recovery::{credential_id, RecoveryPhrase};
use qxp_core::sig::{IdentityKey, MlDsa44Key, MlDsa44Public, MlDsa65Key, MlDsa65Public};
use qxp_core::ktmap::KtMap;
use qxp_core::release::{AppPlatform, Artifact, ArtifactDigest, Delegation, IndexBody, SignedIndex};
use qxp_core::translog::{
    backup_version_entry, contact_key_revocation, cosigned_message, kt_commitment, kt_device_label, kt_label, kt_member_label, kt_put_label, release_delegation_digest,
    release_delegation_entry, release_delegation_id, release_delegation_label, release_revocation_digest, release_revoked_label, sign_release_revocation,
    verify_release_revocation, KtRole, LogEntry, LogHead, KT_REVOKED,
};
use qxp_core::label::{self, Class, EpochKeys};
use qxp_core::{badge, invitecode, kdf, pow, qr, signal, signedconfig, tokens};
use qxp_wire::body::{CallSignal, MediaTransport, RelayBox, RelayKind, RELAY_PEER};
use qxp_wire::{decode_message, encode_varint, Direction, Flags, MessageBuilder};
use serde_json::Value;

use crate::Suite;

pub const SUITE_NAME: &str = "cross-target-fixture";
pub const COMMITTED: &str = include_str!("../data/fixture.json");
/// Format of `data/fixture.json`.
pub const FORMAT: u64 = 1;

const WIRE_VECTORS: &str = include_str!("../../qxp-wire/vectors.json");
const PRIVACY_PASS: &str = include_str!("../../qxp-core/tests/data/privacypass_public_go.json");
const SIGNED_CONFIG_P1: &[u8] = include_bytes!("../../qxp-core/tests/data/p1/signed-config-v1.qxcf");

type R<T> = Result<T, String>;
pub type Map = BTreeMap<String, String>;

/// `len` bytes of a fixed pattern distinct per `tag` (no hash: inputs do
/// not depend on the code under test).
#[must_use]
pub fn pattern(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(tag)).collect()
}

fn pat<const N: usize>(tag: u8) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&pattern(tag, N));
    out
}

fn e<E: std::fmt::Debug>(err: E) -> String {
    format!("{err:?}")
}

fn input(inputs: &Map, key: &str) -> R<Vec<u8>> {
    hex::decode(inputs.get(key).ok_or_else(|| format!("missing input {key}"))?).map_err(e)
}

fn input_text<'a>(inputs: &'a Map, key: &str) -> R<&'a str> {
    inputs.get(key).map(String::as_str).ok_or_else(|| format!("missing input {key}"))
}

#[cfg(not(target_arch = "wasm32"))]
fn fixed<const N: usize>(b: &[u8]) -> R<[u8; N]> {
    b.try_into().map_err(|_| format!("expected {N} bytes, got {}", b.len()))
}

fn outcome<T, E: std::fmt::Debug>(r: Result<T, E>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(err) => format!("refused {err:?}"),
    }
}

/// Collects outputs; an error becomes the value `ERROR: …` so that it shows
/// as a mismatch against the committed bytes.
struct Out(Map);

impl Out {
    fn put(&mut self, name: &str, value: R<String>) {
        self.0.insert(name.to_owned(), value.unwrap_or_else(|err| format!("ERROR: {err}")));
    }
    fn hex(&mut self, name: &str, value: R<Vec<u8>>) {
        self.put(name, value.map(hex::encode));
    }
}

/// SLH-DSA identity key from fixed seeds (FIPS 205 `slh_keygen_internal`).
fn identity_key(tag: u8) -> R<IdentityKey> {
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&pattern(tag, 16), &pattern(tag + 1, 16), &pattern(tag + 2, 16));
    IdentityKey::from_bytes(&sk.to_bytes()).map_err(e)
}

fn hpke_config() -> HpkeConfig {
    HpkeConfig(SUITE.hpke_kem_algorithm(), SUITE.hpke_kdf_algorithm(), SUITE.hpke_aead_algorithm())
}

/// Every output, computed from `inputs`.
#[must_use]
pub fn compute(inputs: &Map) -> Map {
    let mut o = Out(BTreeMap::new());
    primitives(&mut o);
    signatures(&mut o, inputs);
    feed(&mut o, inputs);
    objects(&mut o, inputs);
    recovery(&mut o, inputs);
    tokens_pow(&mut o, inputs);
    noise_hpke(&mut o, inputs);
    mls(&mut o, inputs);
    labels(&mut o, inputs);
    typing_signals(&mut o);
    wire(&mut o);
    channel(&mut o, inputs);
    call(&mut o, inputs);
    call_signal(&mut o, inputs);
    household(&mut o);
    content(&mut o);
    o.0
}

fn primitives(o: &mut Out) {
    o.hex("kdf.sha256.empty", Ok(kdf::sha256(&[]).to_vec()));
    o.hex("kdf.sha256.parts", Ok(kdf::sha256(&[b"qxp", &pattern(1, 200)]).to_vec()));
    o.hex("kdf.hkdf.32", kdf::hkdf::<32>(&pattern(2, 32), &pattern(3, 16), b"qxp/vectors/v1").map(|k| k.to_vec()).map_err(e));
    o.hex("kdf.hkdf.64", kdf::hkdf::<64>(&pattern(4, 64), b"", b"").map(|k| k.to_vec()).map_err(e));
}

/// Flips one byte of a committed value; nothing when it is too short.
fn flip(bytes: &mut [u8], at: usize) {
    if let Some(b) = bytes.get_mut(at) {
        *b ^= 1;
    }
}

/// Hedged signing on this target: `sign` twice must give two different
/// signatures and `verify` must accept both. The signatures are random, so
/// only this verdict is an output.
fn hedged<E: std::fmt::Debug>(sign: impl Fn() -> R<Vec<u8>>, verify: impl Fn(&[u8]) -> Result<(), E>) -> R<String> {
    let (first, second) = (sign()?, sign()?);
    if first == second {
        return Err("two equal signatures: signing is not hedged".into());
    }
    verify(&first).map_err(e)?;
    verify(&second).map_err(e)?;
    Ok("differ ok ok".into())
}

fn signatures(o: &mut Out, inputs: &Map) {
    // ML-DSA signing is hedged: a fresh random `rnd` per signature, so the
    // bytes of a signature cannot be recomputed. Each signature is drawn
    // once at generation, committed as an input and verified here on every
    // target (with a tampered copy); the `hedged` vectors sign on the
    // target itself.
    let k44 = MlDsa44Key::from_seed(&pat(10));
    o.hex("sig.mldsa44.public", Ok(k44.public().to_vec()));
    let p44 = MlDsa44Public::from_bytes(&k44.public()).map_err(e);
    let verify44 = |pk: &MlDsa44Public, sig: &[u8]| pk.verify(&pattern(11, 300), b"qxp.2 vectors", sig);
    o.put(
        "sig.mldsa44.verify",
        p44.as_ref().map_err(Clone::clone).and_then(|pk| {
            let sig = input(inputs, "sig.mldsa44")?;
            let mut bad = sig.clone();
            flip(&mut bad, 100);
            Ok(format!("{} {}", outcome(verify44(pk, &sig)), outcome(verify44(pk, &bad))))
        }),
    );
    o.put(
        "sig.mldsa44.hedged",
        p44.as_ref().map_err(Clone::clone).and_then(|pk| hedged(|| k44.sign(&pattern(11, 300), b"qxp.2 vectors").map(|s| s.to_vec()).map_err(e), |sig| verify44(pk, sig))),
    );
    let k65 = MlDsa65Key::from_seed(&pat(12));
    o.hex("sig.mldsa65.public", Ok(k65.public().to_vec()));
    let p65 = MlDsa65Public::from_bytes(&k65.public()).map_err(e);
    let verify65 = |pk: &MlDsa65Public, sig: &[u8]| pk.verify(&pattern(13, 77), b"", sig);
    o.put(
        "sig.mldsa65.verify",
        p65.as_ref().map_err(Clone::clone).and_then(|pk| {
            let sig = input(inputs, "sig.mldsa65")?;
            let mut bad = sig.clone();
            flip(&mut bad, 100);
            Ok(format!("{} {}", outcome(verify65(pk, &sig)), outcome(verify65(pk, &bad))))
        }),
    );
    o.put(
        "sig.mldsa65.hedged",
        p65.as_ref().map_err(Clone::clone).and_then(|pk| hedged(|| k65.sign(&pattern(13, 77), b"").map(|s| s.to_vec()).map_err(e), |sig| verify65(pk, sig))),
    );
    match identity_key(14) {
        Ok(ik) => {
            o.hex("sig.slhdsa.public", Ok(ik.public().to_vec()));
            let sig = ik.sign(&pattern(17, 99), b"qxp.2 vectors").map_err(e);
            o.hex("sig.slhdsa.sign", sig.clone());
            o.put(
                "sig.slhdsa.verify",
                sig.map(|s| outcome(qxp_core::sig::verify_identity(&ik.public(), &pattern(17, 99), b"qxp.2 vectors", &s))),
            );
            let device = MlDsa44Key::from_seed(&pat(18));
            let cert = DeviceCertificate::issue(&ik, pat(19), &device.public(), ROLE_AUTHORITY, 20_400, 7).map_err(e);
            o.hex("identity.certificate", cert.as_ref().map(DeviceCertificate::encode).map_err(Clone::clone));
            let credential = cert.map(|c| credential_identity(&ik.public(), &c));
            o.hex("identity.credential", credential.clone());
            o.put(
                "identity.verify",
                credential.map(|c| {
                    format!(
                        "{} {}",
                        outcome(verify_credential(&c, &device.public()).map(|v| v.device_id)),
                        outcome(verify_credential(&c, &MlDsa44Key::from_seed(&pat(20)).public()))
                    )
                }),
            );
            o.put("identity.fingerprint", Ok(fingerprint(&ik.public())));
            o.put("identity.safety_number", Ok(safety_number(&ik.public(), &pattern(21, 32))));
            o.put("identity.safety_words", Ok(safety_words(&ik.public(), &pattern(21, 32)).join(" ")));
            o.put("qr.safety", Ok(qr::encode_safety(&ik.public(), &pat(21))));
            o.put("qr.decode", qr::decode(&qr::encode_safety(&ik.public(), &pat(21))).map(|p| format!("{p:?}")).map_err(e));
        }
        Err(err) => o.put("sig.slhdsa.public", Err(err)),
    }
}

fn feed(o: &mut Out, inputs: &Map) {
    // RFC 9162 tree of 13 leaves (feed leaf format).
    let leaves: Vec<_> = (0..13u64).map(|i| leaf_data(i + 1000, &pat(30 + i as u8), &pattern(50 + i as u8, 64))).collect();
    o.hex("merkle.leaf_data.0", Ok(leaves[0].to_vec()));
    o.hex("merkle.leaf_hash.0", Ok(leaf_hash(&leaves[0]).to_vec()));
    o.hex("merkle.node_hash", Ok(node_hash(&pat(1), &pat(2)).to_vec()));
    o.hex("merkle.empty_root", Ok(empty_root().to_vec()));
    let mut tree: ProofTree = ProofTree::new();
    let mut range = CompactRange::new();
    for l in &leaves {
        o.put("merkle.push", tree.push(*l).map(|()| "ok".into()).map_err(e));
        o.put("merkle.range_append", range.append(leaf_hash(l)).map(|()| "ok".into()).map_err(e));
    }
    let roots: Vec<_> = (1..=13).map(|n| tree.root_at(n).map_err(e)).collect();
    o.put(
        "merkle.roots",
        roots.iter().map(|r| r.as_ref().map(hex::encode).map_err(Clone::clone)).collect::<R<Vec<_>>>().map(|v| v.join(",")),
    );
    o.hex("merkle.compact_root", Ok(range.root().to_vec()));
    for (index, size) in [(0u64, 1u64), (0, 13), (6, 13), (12, 13), (4, 7)] {
        let name = format!("merkle.inclusion.{index}.{size}");
        let proof = tree.inclusion_at(index, size).map_err(e);
        o.put(&name, proof.as_ref().map(|p| p.iter().map(hex::encode).collect::<Vec<_>>().join(",")).map_err(Clone::clone));
        o.put(
            &format!("{name}.verify"),
            proof.and_then(|p| {
                let root = tree.root_at(size).map_err(e)?;
                Ok(outcome(verify_inclusion(&leaves[index as usize], index, size, &root, &p)))
            }),
        );
    }
    for (old, new) in [(1u64, 13u64), (5, 13), (7, 8), (12, 13)] {
        let name = format!("merkle.consistency.{old}.{new}");
        let proof = tree.consistency_between(old, new).map_err(e);
        o.put(&name, proof.as_ref().map(|p| p.iter().map(hex::encode).collect::<Vec<_>>().join(",")).map_err(Clone::clone));
        o.put(
            &format!("{name}.verify"),
            proof.and_then(|p| Ok(outcome(verify_consistency(old, &tree.root_at(old).map_err(e)?, new, &tree.root_at(new).map_err(e)?, &p)))),
        );
    }

    // Checkpoint (ML-DSA-65, hedged) over the root of size 13: signed once
    // at generation and committed as `feed.checkpoint`; every target
    // verifies the committed bytes, checks that they re-encode to
    // themselves and refuses a tampered copy.
    let body = input(inputs, "feed.checkpoint").and_then(|bytes| {
        let key = MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&pat(40)).public()).map_err(e)?;
        let cp = SignedCheckpoint::verify(&bytes, &key).map_err(e)?;
        if cp.encode().map_err(e)? != bytes.as_slice() {
            return Err("the verified checkpoint does not re-encode to its bytes".into());
        }
        let mut bad = bytes.clone();
        flip(&mut bad, 60);
        Ok((bytes, cp, outcome(SignedCheckpoint::verify(&bad, &key))))
    });
    o.hex("checkpoint.body", body.as_ref().map(|(bytes, _, _)| bytes.clone()).map_err(Clone::clone));
    o.put(
        "checkpoint.verify",
        body.map(|(_, cp, tampered)| format!("{} digest={} tampered={tampered}", cp.tree_size, hex::encode(cp.digest()))),
    );

    let entries = [
        LogEntry::TokenKey { context: 1, day: 20_400, generation: 0, spki: pattern(41, 40) },
        LogEntry::TokenKey { context: 2, day: 20_401, generation: 3, spki: pattern(42, 40) },
        LogEntry::PlaneKey { plane: 1, kind: 2, key: pattern(43, 50) },
        LogEntry::SignedConfig { seq: 9, digest: pat(44) },
        LogEntry::WebRelease { version: "1.2.3-rc.1".into(), manifest_sha256: pat(45), slh_key_id: pat(46) },
        LogEntry::AppRelease {
            platform: AppPlatform::AndroidArm64,
            version: "2.0.0".into(),
            size: 52_428_800,
            sha512: ArtifactDigest(pat(130)),
            key_id: pat(131),
        },
        LogEntry::BackupVersion { log_id: pat(49), version: 7, blob_sha256: pat(50), signature_sha256: pat(51) },
        LogEntry::KtMap { epoch: 3, count: 1_000, root: pat(54) },
        LogEntry::BadgeKey { badge: "early".into(), month: 682, spki: pattern(54, 40) },
        LogEntry::AdminAuditHead { size: 17, head: pat(132) },
    ];
    for (i, entry) in entries.iter().enumerate() {
        let bytes = entry.encode();
        o.hex(&format!("translog.entry.{i}"), Ok(bytes.clone()));
        o.put(&format!("translog.entry.{i}.decode"), LogEntry::decode(&bytes).map(|d| (d == *entry).to_string()).map_err(e));
    }
    let kt_key = pat::<32>(52);
    let label = kt_label(&kt_key, KtRole::Accepter, 1);
    o.hex("translog.kt_label", label.as_ref().map(|l| l.to_vec()).map_err(e));
    o.hex(
        "translog.kt_commitment",
        label.and_then(|l| kt_commitment(&kt_key, &l, &pat(53))).map(|c| c.to_vec()).map_err(e),
    );
    o.hex("translog.kt_device_label", kt_device_label(&kt_key, KtRole::Inviter, 2).map(|l| l.to_vec()).map_err(e));
    o.hex("translog.ck_revocation", Ok(contact_key_revocation(&pat(59)).to_vec()));
    o.hex("ktmap.revoked_leaf", Ok(qxp_core::ktmap::leaf_hash(&contact_key_revocation(&pat(59)), &KT_REVOKED).to_vec()));
    o.hex("translog.kt_member_label", kt_member_label(&kt_key, &pat(58), 3).map(|l| l.to_vec()).map_err(e));
    o.hex("translog.kt_put_label", kt_label(&kt_key, KtRole::Accepter, 1).map(|l| kt_put_label(&l).to_vec()).map_err(e));
    // A map of three labels: its root and the
    // proofs of a present and an absent label.
    let mut map = KtMap::default();
    let labels = [pat::<32>(55), pat::<32>(56), pat::<32>(0x80)];
    let inserted = labels.iter().zip(1u8..).try_for_each(|(l, i)| map.insert(l, &[i; 32]));
    o.hex("ktmap.root", inserted.map(|()| map.root().to_vec()).map_err(e));
    o.hex("ktmap.proof_present", Ok(map.prove(&labels[0]).encode()));
    o.hex("ktmap.proof_absent", Ok(map.prove(&pat(57)).encode()));
    o.hex("translog.head_message", Ok(LogHead::signed_message(42, &pat(47), 1_762_000_000_000)));
    o.hex("translog.cosigned_message", Ok(cosigned_message(&pattern(48, 32), 42, &pat(47), 1_762_000_000_001)));
    app_release_index(o);
    release_revocation(o);
}

/// Root-signed delegation and revocation entries: their ids, labels and
/// map values are reproducible from the logged bytes alone.
fn release_revocation(o: &mut Out) {
    let computed = (|| -> R<_> {
        let root = identity_key(140)?;
        let online = identity_key(150)?;
        let delegation = Delegation::sign(&root, online.public(), 1_800_000_000_000).map_err(e)?;
        let id = release_delegation_id(&delegation);
        let delegation_entry = release_delegation_entry(&root.public(), &delegation).map_err(e)?;
        let revocation = sign_release_revocation(&root, &id, 1_762_000_000_000).map_err(e)?;
        Ok((delegation, id, delegation_entry, revocation))
    })();
    let (delegation, id, delegation_entry, revocation) = match computed {
        Ok(values) => values,
        Err(err) => {
            o.put("release.delegation_id", Err(err));
            return;
        }
    };
    for (i, entry) in [&delegation_entry, &revocation].into_iter().enumerate() {
        let bytes = entry.encode();
        o.hex(&format!("translog.entry.{}", i + 10), Ok(bytes.clone()));
        o.put(&format!("translog.entry.{}.decode", i + 10), LogEntry::decode(&bytes).map(|d| (d == *entry).to_string()).map_err(e));
    }
    o.hex("release.delegation_id", Ok(id.to_vec()));
    o.hex("release.delegation_label", Ok(release_delegation_label(&id).to_vec()));
    o.hex("release.revoked_label", Ok(release_revoked_label(&id).to_vec()));
    o.hex("release.delegation_digest", Ok(release_delegation_digest(&delegation).to_vec()));
    o.hex("release.revocation_digest", Ok(release_revocation_digest(&revocation).to_vec()));
    o.put(
        "release.revocation.verify",
        identity_key(140)
            .map_err(e)
            .map(|root| outcome(verify_release_revocation(&revocation.encode(), &root.public()))),
    );
}

/// Signed app release index (deterministic SLH-DSA): bytes, then what a
/// verifier makes of them and of a tampered copy.
fn app_release_index(o: &mut Out) {
    let signed = (|| -> R<(Vec<u8>, [u8; 32])> {
        let root = identity_key(140)?;
        let online = identity_key(150)?;
        let delegation = Delegation::sign(&root, online.public(), 1_800_000_000_000).map_err(e)?;
        let body = IndexBody {
            seq: 3,
            expires_ms: 1_763_000_000_000,
            min_version: "1.9.0".into(),
            artifacts: vec![
                Artifact { platform: AppPlatform::LinuxX86_64, version: "2.0.0".into(), size: 52_428_800, sha512: ArtifactDigest(pat(132)) },
                Artifact { platform: AppPlatform::AndroidArm64, version: "2.0.0".into(), size: 31_457_280, sha512: ArtifactDigest(pat(133)) },
            ],
        };
        Ok((SignedIndex::sign(&online, delegation, body).map_err(e)?, root.public()))
    })();
    o.hex("release.index", signed.as_ref().map(|(b, _)| b.clone()).map_err(Clone::clone));
    o.put(
        "release.index.verify",
        signed.and_then(|(bytes, root)| {
            let index = SignedIndex::decode(&bytes).map_err(e)?;
            let at = |now| format!("{:?}", index.verify(&root, now));
            let mut bad = bytes.clone();
            bad[100] ^= 1;
            let tampered = SignedIndex::decode(&bad).map_err(e)?;
            Ok(format!(
                "seq={} digest={} key={} now={} expired={} tampered={:?}",
                index.body.seq,
                hex::encode(index.digest()),
                hex::encode(index.online_key_id()),
                at(1_762_000_000_000),
                at(1_763_000_000_001),
                tampered.verify(&root, 1_762_000_000_000)
            ))
        }),
    );
}

fn objects(o: &mut Out, inputs: &Map) {
    let key = pat::<32>(60);
    let label = pat::<32>(61);
    o.hex("envelope.open", input(inputs, "envelope.sealed").and_then(|env| open_envelope(&key, &label, &env).map_err(e)));
    o.put(
        "envelope.open_wrong_label",
        input(inputs, "envelope.sealed").map(|env| outcome(open_envelope(&key, &pat(62), &env))),
    );
    let keys = ObjectKeys { id: pat(63), read_cap: pat(64), delete_cap: pat(65), key: pat(66) };
    match seal_object_with(&keys, &pattern(67, 5000)) {
        Ok(sealed) => {
            o.put("object.class", Ok(sealed.reference.class.to_string()));
            o.hex("object.digest", Ok(sealed.reference.digest.to_vec()));
            o.hex("object.content.sha256", Ok(kdf::sha256(&[&sealed.content]).to_vec()));
            o.hex("object.content.head", Ok(sealed.content[..64].to_vec()));
            o.hex("object.read_cap_hash", Ok(sealed.read_cap_hash().to_vec()));
            o.hex("object.open", open_object(&sealed.reference, sealed.reference.class, &sealed.content).map(|p| kdf::sha256(&[&p]).to_vec()).map_err(e));
        }
        Err(err) => o.put("object.class", Err(e(err))),
    }
    o.hex("object.cap_hash", Ok(cap_hash(&pat(68)).to_vec()));
    match invite_keys(&pat(69)) {
        Ok(k) => o.put(
            "invite.keys",
            k.reply
                .make_label_with_fill(7, 14, [0x55; 16])
                .and_then(|label| Ok((label, k.reply.envelope_key(&label)?)))
                .map(|(label, env)| {
                    [k.object.id, k.object.read_cap, k.object.delete_cap, k.object.key, label, *env].iter().map(hex::encode).collect::<Vec<_>>().join(",")
                })
                .map_err(e),
        ),
        Err(err) => o.put("invite.keys", Err(e(err))),
    }
    o.put("invitecode.normalize", invitecode::normalize("o1il-xyz9 ").map_err(e));
    o.put("invitecode.normalize_bad", Ok(outcome(invitecode::normalize("abc!-defg"))));
    o.put(
        "invitecode.keys",
        invitecode::keys("7K3M-Q9TZ", invitecode::window(1_762_000_000_000))
            .map(|k| [k.id, k.read_cap, k.delete_cap, k.key].iter().map(hex::encode).collect::<Vec<_>>().join(","))
            .map_err(e),
    );
    // Signed configurations: one signed here (deterministic SLH-DSA), one
    // from qxp-core/tests/data/p1.
    match (identity_key(70), input_text(inputs, "signedconfig.json")) {
        (Ok(ik), Ok(json)) => {
            let blob = signedconfig::sign(&ik, 5, 20_500, json.as_bytes()).map_err(e);
            o.hex("signedconfig.sign.sha256", blob.as_ref().map(|b| kdf::sha256(&[b]).to_vec()).map_err(Clone::clone));
            o.put(
                "signedconfig.verify",
                blob.and_then(|b| signedconfig::verify(&b).map(|c| format!("{} {} {}", c.seq, c.expires_day, hex::encode(c.digest))).map_err(e)),
            );
        }
        (Err(err), _) | (_, Err(err)) => o.put("signedconfig.verify", Err(err)),
    }
    o.put(
        "signedconfig.p1.verify",
        signedconfig::verify(SIGNED_CONFIG_P1).map(|c| format!("{} {} {}", c.seq, c.expires_day, hex::encode(c.digest))).map_err(e),
    );
}

fn recovery(o: &mut Out, inputs: &Map) {
    let phrase = input_text(inputs, "recovery.words").and_then(|w| RecoveryPhrase::parse(w).map_err(e));
    let phrase = match phrase {
        Ok(p) => p,
        Err(err) => return o.put("recovery.parse", Err(err)),
    };
    o.put("recovery.words", phrase.words().map(|w| w.join(" ")).map_err(e));
    o.hex("recovery.opaque_input", phrase.opaque_input().map(|k| k.to_vec()).map_err(e));
    let vault = phrase.vault_key().map_err(e);
    o.hex("recovery.vault_key", vault.as_ref().map(|k| k.to_vec()).map_err(Clone::clone));
    o.hex("recovery.credential_id", Ok(credential_id("alice")));
    let keys = match vault.and_then(|v| BackupKeys::derive(&v).map_err(e)) {
        Ok(k) => k,
        Err(err) => return o.put("backup.keys", Err(err)),
    };
    o.put("backup.keys", Ok(format!("{},{}", hex::encode(keys.slot), hex::encode(keys.write_cap))));
    let opened = (|| {
        let parts: u8 = input_text(inputs, "backup.parts")?.parse().map_err(e)?;
        let all = input(inputs, "backup.chunks")?;
        let chunks: Vec<Vec<u8>> = all.chunks(qxp_wire::body::BACKUP_CHUNK_LEN).map(<[u8]>::to_vec).collect();
        let content = keys.open(3, parts, &chunks).map_err(e)?;
        let wrong = keys.open(4, parts, &chunks);
        Ok(format!(
            "{} {} {} contacts={} blocked={} profile={:?} wrong-version={}",
            content.written_day,
            content.display_name,
            hex::encode(&content.identity_secret),
            content.contacts.iter().map(|c| format!("{}:{}:{}", c.display_name, hex::encode(c.peer_key), c.verified)).collect::<Vec<_>>().join("|"),
            content.blocked.iter().map(hex::encode).collect::<Vec<_>>().join("|"),
            content.profile,
            outcome(wrong)
        ))
    })();
    o.put("backup.open", opened);
    let logged = (|| {
        let log_key = qxp_core::backup::BackupLogKey::derive(&*phrase.vault_key().map_err(e)?).map_err(e)?;
        let all = input(inputs, "backup.chunks")?;
        let chunks: Vec<Vec<u8>> = all.chunks(qxp_wire::body::BACKUP_CHUNK_LEN).map(<[u8]>::to_vec).collect();
        let digest = qxp_core::backup::blob_digest(&chunks);
        // Hedged ML-DSA-44 signature, drawn once at generation; building the
        // entry verifies it again on every target.
        let signature = input(inputs, "backup.log_signature")?;
        backup_version_entry(&log_key.public(), 3, &digest, &signature).map(|entry| entry.encode()).map_err(e)
    })();
    o.hex("backup.log_entry", logged);
}

fn tokens_pow(o: &mut Out, inputs: &Map) {
    match tokens::Challenge::new("guichet.qxp.test", "poste.qxp.test", tokens::Context::Deposit, 20_400) {
        Ok(c) => {
            o.hex("tokens.challenge", Ok(c.bytes().to_vec()));
            o.hex("tokens.challenge_digest", Ok(c.digest().to_vec()));
        }
        Err(err) => o.put("tokens.challenge", Err(e(err))),
    }
    match badge::challenge("early", 682, &pattern(83, 32), &pat(84)) {
        Ok(c) => o.hex("badge.challenge_digest", Ok(c.digest().to_vec())),
        Err(err) => o.put("badge.challenge_digest", Err(e(err))),
    }
    o.put("badge.month_of_day", Ok([0, 59, 11_016, 11_017, 20_764].map(badge::month_of_day).map(|m| m.to_string()).join(",")));
    // RFC 9578 type 2 tokens of the Go reference implementation.
    let verified = (|| {
        let vectors: Vec<Value> = serde_json::from_str(PRIVACY_PASS).map_err(e)?;
        let mut out = Vec::new();
        for v in &vectors {
            let field = |k: &str| hex::decode(v[k].as_str().unwrap_or_default()).map_err(e);
            let pk = tokens::public_key_from_spki(&field("pkS")?).map_err(e)?;
            let key_id = tokens::token_key_id(&pk).map_err(e)?;
            let digest = kdf::sha256(&[&field("token_challenge")?]);
            let mut token = field("token")?;
            let good = tokens::parse(&token).map_err(e).and_then(|p| tokens::verify(&pk, &key_id, &digest, &p).map_err(e));
            let last = token.len() - 1;
            token[last] ^= 1;
            let bad = tokens::parse(&token).map_err(e).and_then(|p| tokens::verify(&pk, &key_id, &digest, &p).map_err(e));
            out.push(format!("{}:{}:{}", hex::encode(&key_id[..8]), outcome(good), outcome(bad)));
        }
        Ok(out.join(","))
    })();
    o.put("tokens.privacypass_go", verified);
    let hh = pat::<32>(80);
    let challenge = pow::challenge(pow::Purpose::Login, &hh, "alice");
    o.hex("pow.challenge", Ok(challenge.to_vec()));
    o.hex("pow.tokens_challenge", Ok(pow::tokens_challenge(&hh, 2, 20_400, &[pattern(81, 259), pattern(82, 259)]).to_vec()));
    o.put(
        "pow.verify",
        input(inputs, "pow.nonce").map(|n| {
            let mut other = n.clone();
            other[0] ^= 0x80;
            format!("{} {}", pow::verify(&challenge, POW_BITS, &n), pow::verify(&challenge, 20, &other))
        }),
    );
}

/// Difficulty of the committed proof-of-work nonce.
pub const POW_BITS: u8 = 6;

fn noise_hpke(o: &mut Out, inputs: &Map) {
    match StaticKeys::from_secret_bytes(&pattern(90, 96)) {
        Ok(keys) => {
            o.hex("noise.static_public", Ok(keys.public().to_bytes()));
            o.hex(
                "noise.read_first",
                input(inputs, "noise.msg1").and_then(|m| Responder::new("guichet", &keys).and_then(|mut r| r.read_first(&m)).map_err(e)),
            );
            o.put(
                "noise.read_first_other_plane",
                input(inputs, "noise.msg1").map(|m| outcome(Responder::new("poste", &keys).and_then(|mut r| r.read_first(&m)))),
            );
        }
        Err(err) => o.put("noise.static_public", Err(e(err))),
    }
    o.hex(
        "noise.mlkem768_decapsulate",
        input(inputs, "noise.kem_ct").and_then(|ct| {
            <qxp_core::noise::MlKem768 as clatter::traits::Kem>::decapsulate(&ct, &pattern(91, 64)).map(|ss| ss.as_slice().to_vec()).map_err(e)
        }),
    );
    // MLS HPKE of the suite (X-Wing: ML-KEM-768 + X25519), via the crypto
    // provider OpenMLS calls.
    let provider = Provider::default();
    let crypto = provider.crypto();
    match crypto.derive_hpke_keypair(hpke_config(), &pattern(92, 32)) {
        Ok(kp) => {
            o.hex("hpke.derive_public", Ok(kp.public.clone()));
            o.hex(
                "hpke.open",
                (|| {
                    let ct = HpkeCiphertext { kem_output: input(inputs, "hpke.kem_output")?.into(), ciphertext: input(inputs, "hpke.ciphertext")?.into() };
                    crypto.hpke_open(hpke_config(), &ct, &kp.private, b"qxp vectors info", b"qxp vectors aad").map_err(e)
                })(),
            );
        }
        Err(err) => o.put("hpke.derive_public", Err(e(err))),
    }
}

fn mls(o: &mut Out, inputs: &Map) {
    let load = |who: &str| -> R<(Provider, Group)> {
        let provider = Provider::from_bytes(&input(inputs, &format!("mls.{who}_provider"))?).map_err(e)?;
        let group = Group::load(&provider, &input(inputs, "mls.group_id")?).map_err(e)?;
        Ok((provider, group))
    };
    for who in ["alice", "bob"] {
        let (provider, mut group) = match load(who) {
            Ok(v) => v,
            Err(err) => {
                o.put(&format!("mls.{who}.load"), Err(err));
                continue;
            }
        };
        o.put(&format!("mls.{who}.epoch"), Ok(format!("{} leaf={} leaves={:?}", group.epoch(), group.own_leaf(), group.leaves())));
        if who == "bob" {
            o.put(
                "mls.bob.process",
                input(inputs, "mls.app_message").and_then(|m| match group.process(&provider, &m, Members::Certified).map_err(e)? {
                    Incoming::Application { sender_leaf, data, .. } => Ok(format!("{sender_leaf} {}", hex::encode(data))),
                    other => Err(format!("{other:?}")),
                }),
            );
        }
    }
}

/// Tag length of the label vectors drawn with a random fill.
const DRAWN_TAG_BITS: u8 = 16;
const DRAWN_SLOT: u64 = 491_234;

fn label_keys(class: Class) -> EpochKeys {
    EpochKeys::from_secrets(11, class, pat(100), pat(101), pat(102))
}

fn labels(o: &mut Out, inputs: &Map) {
    let hour = std::num::NonZeroU64::MIN.saturating_add(3_599_999);
    let times = [0u64, 3_599_999, 3_600_000, 1_762_000_000_000, u64::MAX];
    o.put("label.slot_index", Ok(times.iter().map(|t| label::slot_index(*t, hour).to_string()).collect::<Vec<_>>().join(",")));
    let small = label_keys(Class::Small);
    for slot in [0u64, 1, 65_535, 65_536, u64::MAX] {
        let tags: R<Vec<String>> = [1u8, 14, 16, 24, label::MAX_TAG_BITS].iter().map(|b| small.tag(slot, *b).map(|t| format!("{t:x}")).map_err(e)).collect();
        o.put(&format!("label.tag.{slot}"), tags.map(|t| t.join(",")));
    }
    for (name, class) in [("small", Class::Small), ("large", Class::Large)] {
        let keys = label_keys(class);
        for bits in [1u8, 14, 20, label::MAX_TAG_BITS] {
            let key = format!("label.{name}.{bits}");
            o.put(&format!("{key}.entry"), keys.entry(DRAWN_SLOT, bits).map(|(n, p)| format!("{n}:{p:016x}")).map_err(e));
            let made = keys.make_label_with_fill(DRAWN_SLOT, bits, pat(103)).map_err(e);
            o.hex(&format!("{key}.label"), made.clone().map(|l| l.to_vec()));
            o.hex(&format!("{key}.envelope_key"), made.and_then(|l| keys.envelope_key(&l).map(|k| k.to_vec()).map_err(e)));
        }
    }
    o.put(
        "label.prefix",
        small.make_label_with_fill(DRAWN_SLOT, 14, pat(103)).map_err(e).and_then(|l| {
            [1u8, 31, 47, 64].iter().map(|b| label::prefix(&l, *b).map(|(n, p)| format!("{n}:{p:016x}")).map_err(e)).collect::<R<Vec<_>>>().map(|v| v.join(","))
        }),
    );
    o.put(
        "label.refused",
        Ok(format!("{} {} {}", outcome(small.tag(1, 0)), outcome(small.make_label(1, label::MAX_TAG_BITS + 1)), outcome(label::prefix(&[0; 32], 65)))),
    );
    o.put(
        "label.drawn.check",
        input(inputs, "label.drawn").and_then(|l| {
            let l: [u8; 32] = l.try_into().map_err(|_| "label.drawn: not 32 bytes".to_owned())?;
            let entry = small.entry(DRAWN_SLOT, DRAWN_TAG_BITS).map_err(e)?;
            let mut bad = l;
            bad[31] ^= 1;
            Ok(format!(
                "matches={} tampered={} entry={} other_mac_key={} env={}",
                small.matches(&l),
                small.matches(&bad),
                label::prefix(&l, entry.0).map_err(e)? == entry,
                EpochKeys::from_secrets(11, Class::Small, pat(100), pat(104), pat(102)).matches(&l),
                hex::encode(*small.envelope_key(&l).map_err(e)?)
            ))
        }),
    );
    // Epoch keys of the committed MLS group: both members derive the same.
    for who in ["alice", "bob"] {
        let derived = (|| {
            let provider = Provider::from_bytes(&input(inputs, &format!("mls.{who}_provider"))?).map_err(e)?;
            let group = Group::load(&provider, &input(inputs, "mls.group_id")?).map_err(e)?;
            let keys = group.epoch_keys(&provider, 32).map_err(e)?;
            let (n, p) = keys.entry(DRAWN_SLOT, 14).map_err(e)?;
            let made = keys.make_label_with_fill(DRAWN_SLOT, 14, pat(103)).map_err(e)?;
            Ok(format!(
                "{} {:?} {n}:{p:016x} {} {}",
                keys.epoch,
                keys.class,
                hex::encode(made),
                hex::encode(*keys.envelope_key(&made).map_err(e)?)
            ))
        })();
        o.put(&format!("label.mls.{who}"), derived);
    }
}

/// Typing signals of a 1:1 (`qxp_core::signal`). The facade draws its nonce,
/// so the sealed bytes are built here from the documented layout, with a
/// fixed nonce: the facade must open them, and what it seals must open to
/// the same plaintext.
fn typing_signals(o: &mut Out) {
    const NOW: u64 = 1_762_000_123_456;
    let keys = label_keys(Class::Small);
    let made = keys.make_label_with_fill(DRAWN_SLOT, 14, pat(103)).map_err(e);
    let made = made.and_then(|l| keys.signal_key(&l).map(|k| (l, *k)).map_err(e));
    o.hex("signal.key", made.clone().map(|(_, k)| k.to_vec()));
    let provider = Provider::default();
    let nonce: [u8; 12] = pat(160);
    let aad = |label: &[u8; 32]| [&b"qxp/signal/v1"[..], label].concat();
    let sealed = |kind: u8| -> R<(Vec<u8>, R<signal::Opened>)> {
        let (label, key) = made.clone()?;
        let at = u32::try_from(NOW % signal::WINDOW_MS).map_err(e)?.to_be_bytes();
        let plain = [&[kind][..], &at].concat();
        let ct = provider.crypto().aead_encrypt(AeadType::ChaCha20Poly1305, &key, &plain, &nonce, &aad(&label)).map_err(e)?;
        let bytes = [&nonce[..], &ct].concat();
        let opened = signal::open(&key, &label, signal::window_of(NOW), &bytes).map_err(e);
        Ok((bytes, opened))
    };
    for (name, kind) in [("inviter", 1), ("accepter", 2)] {
        let value = sealed(kind).and_then(|(b, opened)| opened.map(|s| format!("{} {:?} {} {}", hex::encode(b), s.kind, s.window, s.at)));
        o.put(&format!("signal.typing.{name}"), value);
    }
    let refused = [0u8, 3, 0xff].map(|k| {
        sealed(k).map(|(_, opened)| match opened {
            Ok(s) => format!("{k:02x}:{:?}", s.kind),
            Err(err) => format!("{k:02x}:refused {err}"),
        })
    });
    o.put("signal.refused", refused.into_iter().collect::<R<Vec<_>>>().map(|v| v.join(" ")));
    let ours = [KtRole::Inviter, KtRole::Accepter].map(|side| {
        let (label, key) = made.clone()?;
        let b = signal::seal(&key, &label, signal::SignalKind::Typing(side), NOW).map_err(e)?;
        provider.crypto().aead_decrypt(AeadType::ChaCha20Poly1305, &key, &b[12..], &b[..12], &aad(&label)).map(hex::encode).map_err(e)
    });
    o.put("signal.sealed_plain", ours.into_iter().collect::<R<Vec<_>>>().map(|v| v.join(" ")));
}

fn wire(o: &mut Out) {
    let file: Value = serde_json::from_str(WIRE_VECTORS).unwrap_or_default();
    for v in file["vectors"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let name = v["name"].as_str().unwrap_or("?");
        let direction = if v["direction"] == "s2c" { Direction::ServerToClient } else { Direction::ClientToServer };
        let msg = hex::decode(v["hex"].as_str().unwrap_or_default()).unwrap_or_default();
        let got = match decode_message(&msg, direction) {
            Ok(parsed) => {
                // Media relay boxes inside CALL_SIGNAL: kind, content, and
                // what an open names or a token's length.
                for r in parsed.records().filter(|r| r.op == qxp_wire::op::CALL_SIGNAL) {
                    let Ok(signal) = CallSignal::decode(r.body) else { continue };
                    if signal.peer != RELAY_PEER {
                        continue;
                    }
                    let relay = RelayBox::decode(signal.sealed).map(|b| {
                        let detail = match b.kind {
                            RelayKind::Open => format!("{:?}", MediaTransport::decode(b.content)),
                            _ => b.content.len().to_string(),
                        };
                        format!("{:?}/{}/{detail}", b.kind, hex::encode(b.content))
                    });
                    o.put(&format!("wire.relay.{name}"), relay.map_err(|err| format!("{err:?}")));
                }
                parsed.records().map(|r| format!("{}/{}/{}/{}", r.op, r.flags.bits(), r.rid, r.body.len())).collect::<Vec<_>>().join(";")
            }
            Err(err) => format!("error {err:?}"),
        };
        o.put(&format!("wire.decode.{name}"), Ok(got));
    }
    let mut varints = Vec::new();
    for value in [0u64, 127, 128, 16_383, 16_384, u64::from(u32::MAX), u64::MAX] {
        let mut buf = [0u8; 10];
        varints.push(encode_varint(value, &mut buf).map(|n| hex::encode(&buf[..n])).unwrap_or_else(e));
    }
    o.put("wire.varint", Ok(varints.join(",")));
    let built = (|| {
        let hello = qxp_wire::body::Hello { version_min: 2, version_max: 2, features: 0x0102_0304_0506_0708, plane: qxp_wire::Plane::Poste };
        let mut b = MessageBuilder::new(Direction::ClientToServer);
        b.push(qxp_wire::op::HELLO, Flags::default(), 1, &hello.encode()).map_err(e)?;
        b.finish().map_err(e)
    })();
    o.hex("wire.hello_message.sha256", built.map(|m| kdf::sha256(&[&m]).to_vec()));
}

/// Household messages between one user's devices: the shared Guichet
/// session, the message a session rotation signs, and the content of a
/// transfer to a new device (one contact, one message).
/// The profile's second message: links, a block of a later version, an
/// arrangement, the places of the badges and the shape of the picture, known
/// then unknown. Then a first message whose
/// status is of a later version.
fn profile_extra(o: &mut Out) {
    use qxp_core::badge_look::{BadgeLook, BadgeStyle};
    use qxp_core::content;
    use qxp_core::model::{AppContent, NamedLink, ProfileBlock, ProfileExtraContent, ProfileLink, StatusKind};
    use qxp_core::proto;

    let link = ProfileLink::parse("https://example.org/ines").map(|url| NamedLink { url, name: Some("Mon site".into()) });
    let badges = || vec![BadgeStyle { badge: "alpha".into(), colour: 11, beside: true }];
    let extra = |picture_shape: u32| ProfileExtraContent {
        picture_shape,
        blocks: vec![ProfileBlock::Links { links: link.iter().cloned().collect() }, ProfileBlock::Kers, ProfileBlock::Unknown { code: 40, data: vec![1, 2] }],
        layout: 1,
        badge_look: BadgeLook { colour: 0, badges: badges() }.encode().unwrap_or_default(),
        ..ProfileExtraContent::default()
    };
    let message = |content_code: u32, body: Vec<u8>| {
        proto::encode(&proto::AppMessage {
            schema: proto::APP_SCHEMA,
            msg_id: pat::<16>(136).to_vec(),
            sent_at_ms: 1_793_000_000_000,
            content_code,
            content_schema: 1,
            body,
            ..proto::AppMessage::default()
        })
    };
    for (name, extra) in [("content.profile_extra", extra(3)), ("content.profile_extra_later_shape", extra(77))] {
        let bytes = message(23, content::profile_extra_body(&extra));
        o.hex(name, Ok(bytes.clone()));
        let read = content::decode_unnamed(&bytes).map(|m| matches!(m.body, content::Body::Content(AppContent::ProfileExtra(p)) if p == extra).to_string());
        o.put(&format!("{name}.decode"), read.map_err(|e| format!("{e:?}")));
    }
    for (name, kind, known) in [("busy", 4, StatusKind::Busy), ("away", 5, StatusKind::Away)] {
        let status = Some(proto::StatusMsg { kind, text: String::new(), lifetime_s: 0 });
        let bytes = message(10, proto::encode(&proto::ProfileBody { display_name: "Ines".into(), status, ..proto::ProfileBody::default() }));
        o.hex(&format!("content.profile_{name}"), Ok(bytes.clone()));
        let read = content::decode_unnamed(&bytes)
            .map(|m| matches!(m.body, content::Body::Content(AppContent::Profile(p)) if p.status.as_ref().is_some_and(|s| s.kind == known)).to_string());
        o.put(&format!("content.profile_{name}.decode"), read.map_err(|e| format!("{e:?}")));
    }
    let status = Some(proto::StatusMsg { kind: 6, text: "later".into(), lifetime_s: 60 });
    let bytes = message(10, proto::encode(&proto::ProfileBody { display_name: "Ines".into(), status, ..proto::ProfileBody::default() }));
    o.hex("content.profile_later_status", Ok(bytes.clone()));
    let read = content::decode_unnamed(&bytes).map(|m| matches!(m.body, content::Body::Content(AppContent::Profile(p)) if p.status.is_none()).to_string());
    o.put("content.profile_later_status.decode", read.map_err(|e| format!("{e:?}")));
}

/// The manifest of one copy of a profile file, under a key of its own.
fn profile_copy(tag: u8, expiry_hours: u32, mime: &str) -> Vec<u8> {
    // Version 1, large class, kind avatar, one replica.
    let mut out = vec![1, 2, qxp_core::model::FileKind::Avatar.to_u8(), 1];
    out.extend_from_slice(&pat::<32>(tag));
    out.extend_from_slice(&pat::<32>(140));
    out.extend_from_slice(&30_000u64.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&expiry_hours.to_be_bytes());
    out.extend_from_slice(&[mime.len() as u8, 0]);
    out.extend_from_slice(mime.as_bytes());
    out
}

/// The rest of the profile between the devices of an account: every other
/// key of kind 4 and a check, as one whole list; the request for a list; the
/// numbers of copies refused. Then a second profile message with a banner
/// and a voice hello, and one with a badge look of a later version.
fn latest_profile(o: &mut Out) {
    use qxp_core::badge_look::{BadgeLook, BadgeStyle};
    use qxp_core::client::file_copies;
    use qxp_core::content;
    use qxp_core::household::sync::{latest, SyncMessage};
    use qxp_core::model::{AppContent, ProfileBlock, ProfileExtraContent, SharedVoice};
    use qxp_core::proto;

    const HOURS: u32 = 498_223;
    let copies = |n: u8, mime: &str| {
        let mut out = HOURS.to_be_bytes().to_vec();
        out.push(n);
        for i in 0..n {
            let manifest = profile_copy(150 + i, HOURS, mime);
            out.push(manifest.len() as u8);
            out.extend_from_slice(&manifest);
        }
        out
    };
    let mut voice = copies(1, content::VOICE_HELLO_MIME);
    voice.extend_from_slice(&15_000u32.to_be_bytes());
    voice.extend_from_slice(&pattern(141, 48));
    let look = BadgeLook { colour: 0, badges: vec![BadgeStyle { badge: "alpha".into(), colour: 11, beside: true }] }.encode().unwrap_or_default();
    let page = ProfileExtraContent { blocks: vec![ProfileBlock::Voice { hello: None }, ProfileBlock::Badges], layout: 1, picture_shape: 3, ..ProfileExtraContent::default() };
    let entry = |kind: u8, key: &[u8], value: &[u8]| latest::Entry { kind, key: key.to_vec(), changed_ms: 1_793_000_000_000, value: value.to_vec(), unsent: false };
    let entries = vec![
        entry(4, &[2], b"\x01\x03bio\x01\x04elle\x01\xa4\xa1\x9d\x03"),
        entry(4, &[4], &content::page_body(&page)),
        entry(4, &[5], b"alpha\nstaff\n"),
        entry(4, &[6], &copies(2, content::AVATAR_MIME)),
        entry(4, &[7], &[]),
        entry(4, &[8], &voice),
        entry(4, &[10], &look),
        entry(5, &pat::<32>(142), latest::CHECK_FAILED),
    ];
    for (name, extent, list) in [("everything", latest::Extent::Everything, entries.clone()), ("ask", latest::Extent::Ask, Vec::new())] {
        let bytes = SyncMessage::Latest(extent, list.clone()).encode().map(|b| b.to_vec()).map_err(e);
        o.hex(&format!("household.latest_{name}"), bytes.clone());
        let read = bytes.and_then(|b| SyncMessage::decode(&b).map_err(e));
        o.put(&format!("household.latest_{name}.decode"), read.map(|m| matches!(m, SyncMessage::Latest(x, l) if x == extent && l == list).to_string()));
    }
    let read: Vec<String> = [(6, copies(0, content::AVATAR_MIME)), (6, copies(1, content::AVATAR_MIME)), (6, copies(16, content::AVATAR_MIME)), (6, copies(17, content::AVATAR_MIME)), (8, voice.clone()), (6, voice)]
        .iter()
        .map(|(key, value)| file_copies(*key, value).map_or("refused".to_owned(), |n| n.to_string()))
        .collect();
    o.put("household.latest_copies", Ok(read.join(" ")));

    let hello = SharedVoice { manifest: profile_copy(150, HOURS, content::VOICE_HELLO_MIME), duration_ms: 15_000, waveform: pattern(141, 48) };
    let whole = ProfileExtraContent { banner: Some(profile_copy(151, HOURS, content::AVATAR_MIME)), voice: Some(hello), blocks: vec![ProfileBlock::Voice { hello: None }], ..ProfileExtraContent::default() };
    let later = ProfileExtraContent { badge_look: vec![2, 9, 9], ..ProfileExtraContent::default() };
    for (name, extra) in [("voice", whole), ("later_look", later)] {
        let bytes = proto::encode(&proto::AppMessage {
            schema: proto::APP_SCHEMA,
            msg_id: pat::<16>(136).to_vec(),
            sent_at_ms: 1_793_000_000_000,
            content_code: 23,
            content_schema: 1,
            body: content::profile_extra_body(&extra),
            ..proto::AppMessage::default()
        });
        o.hex(&format!("content.profile_extra_{name}"), Ok(bytes.clone()));
        let read = content::decode_unnamed(&bytes).map(|m| matches!(m.body, content::Body::Content(AppContent::ProfileExtra(p)) if p == extra).to_string());
        o.put(&format!("content.profile_extra_{name}.decode"), read.map_err(|e| format!("{e:?}")));
    }
}

fn household(o: &mut Out) {
    use qxp_core::client::account::session_rotate_message;
    use qxp_core::client::MessageStatus;
    use qxp_core::backup::{BackupProfile, BackupStatus};
    use qxp_core::household::sync::{latest, ConversationHistory, SessionShare, SyncMessage, Transfer, TransferContact, TRANSFER_FORMAT};
    use qxp_core::model::{Author, ConversationId, MessageId, MessageRecord, PrivacyProfile, Settings, StoredContent, TextFormat};

    let share = SyncMessage::Session(SessionShare {
        login: "ines".into(),
        id: pat(130),
        seed: zeroize::Zeroizing::new(pat(131)),
        expires_ms: 1_793_000_000_000,
    });
    let bytes = share.encode().map(|b| b.to_vec()).map_err(e);
    o.hex("household.session_message", bytes.clone());
    o.put(
        "household.session_message.decode",
        bytes.and_then(|b| match SyncMessage::decode(&b).map_err(e)? {
            SyncMessage::Session(s) => Ok(format!("{}:{}:{}", s.login, hex::encode(s.id), s.expires_ms)),
            other => Err(format!("{other:?}")),
        }),
    );
    // What the devices keep alike: a name, a contact that gets the name
    // only, and an entry of a later version.
    let entry = |kind: u8, key: Vec<u8>, value: &[u8]| latest::Entry { kind, key, changed_ms: 1_793_000_000_000, value: value.to_vec(), unsent: false };
    let sharing = [&[9u8][..], &pat::<32>(135)].concat();
    let entries = vec![entry(4, vec![1], b"Alice"), entry(4, sharing, &[1]), entry(200, Vec::new(), b"later")];
    let bytes = SyncMessage::Latest(latest::Extent::Changes, entries.clone()).encode().map(|b| b.to_vec()).map_err(e);
    o.hex("household.latest_message", bytes.clone());
    o.put(
        "household.latest_message.decode",
        bytes.and_then(|b| SyncMessage::decode(&b).map(|m| matches!(m, SyncMessage::Latest(latest::Extent::Changes, l) if l == entries).to_string()).map_err(e)),
    );
    // Busy, away and a status of a later version, chosen on one device.
    for (name, kind) in [("busy", 4), ("away", 5), ("later", 6)] {
        let list = vec![entry(4, vec![3], &[1, kind, 0, 0])];
        let bytes = SyncMessage::Latest(latest::Extent::Changes, list.clone()).encode().map(|b| b.to_vec()).map_err(e);
        o.hex(&format!("household.latest_status_{name}"), bytes.clone());
        o.put(
            &format!("household.latest_status_{name}.decode"),
            bytes.and_then(|b| SyncMessage::decode(&b).map(|m| matches!(m, SyncMessage::Latest(latest::Extent::Changes, l) if l == list).to_string()).map_err(e)),
        );
    }
    profile_extra(o);
    latest_profile(o);
    o.hex("household.session_rotate_message", Ok(session_rotate_message(&pat(132), &pattern(133, 16), &pattern(134, 1312))));
    let transfer = Transfer {
        format: TRANSFER_FORMAT,
        source: "Pixel phone".into(),
        display_name: "Alice".into(),
        profile: BackupProfile { bio: Some("on the phone".into()), ..BackupProfile::default() },
        settings: Settings::of_profile(PrivacyProfile::Maximum),
        contacts: vec![TransferContact { display_name: "Bob".into(), peer_key: pat(135), verified: true, conversation: None, delegated: None }],
        blocked: vec![pat(136)],
        history: vec![ConversationHistory {
            peer_key: pat(135),
            messages: vec![MessageRecord {
                id: MessageId::from_bytes(pat(137)),
                conversation: ConversationId::from_bytes(pat(138)),
                author: Author::Me,
                content: StoredContent::Text { body: "kept for the laptop".into(), format: TextFormat::Plain, reply_to: None, thread_root: None, mentions: Vec::new(), everyone: false },
                sent_at_ms: 1_793_000_000_000,
                seq: None,
                status: MessageStatus::Included,
                committed_at_ms: Some(1_793_000_001_000),
                edits: Vec::new(),
                reactions: Vec::new(),
                expires_at_ms: None,
                extras: Default::default(),
            }],
        }],
        latest: Default::default(),
    };
    let bytes = transfer.encode().map(|b| b.to_vec()).map_err(e);
    o.hex("household.transfer", bytes.clone());
    o.put("household.transfer.decode", bytes.and_then(|b| Transfer::decode(&b).map(|t| (t == transfer).to_string()).map_err(e)));
    // The status as a transfer and a backup hold it: the same structure.
    for (name, kind) in [("busy", 4), ("away", 5), ("later", 6)] {
        let mut with = transfer.clone();
        with.profile.status = Some(BackupStatus { kind, text: None, expires_at_ms: None });
        let bytes = with.encode().map(|b| b.to_vec()).map_err(e);
        o.hex(&format!("household.transfer_status_{name}"), bytes.clone());
        let read = bytes.and_then(|b| Transfer::decode(&b).map_err(e));
        o.put(
            &format!("household.transfer_status_{name}.decode"),
            read.map(|t| t.profile.status.as_ref().and_then(BackupStatus::status).map_or("no status".to_owned(), |s| format!("{:?}", s.kind))),
        );
    }
    // The checks of three contacts, the last with a result of a later
    // version, and an entry of a later kind.
    let entry = |kind: u8, key: &[u8], value: &[u8]| latest::Entry { kind, key: key.to_vec(), changed_ms: 1_793_000_000_000, value: value.to_vec(), unsent: false };
    let checks = [
        entry(latest::KIND_CHECK, &[1; 32], latest::CHECK_MATCHED),
        entry(latest::KIND_CHECK, &[2; 32], latest::CHECK_FAILED),
        entry(latest::KIND_CHECK, &[3; 32], &[2]),
        entry(200, b"later", b"kept"),
    ];
    let bytes = latest::encode(&checks).map(|b| b.to_vec()).map_err(e);
    o.hex("household.checks", bytes.clone());
    o.put("household.checks.decode", bytes.and_then(|b| latest::decode(&b).map(|l| (l == checks).to_string()).map_err(e)));
}

/// Application content of the feature catalogue: the plaintext of each
/// message (`content.<name>`) and what a receiver reads from it.
fn content(o: &mut Out) {
    use qxp_core::content::{app_message, decode_unnamed as decode, encode_content, Body};
    use qxp_core::model::{
        AppContent, BoardItemRef, BoardOp, BoardOps, BoardPoint, BoardText, BoardTool, ChecklistOp, EventDetails, EventOp,
        GroupEvent, LinkPreview, MessageFlags, MessageId, NoteOp, Pin, RsvpAnswer, Stroke, Text, TextFormat,
    };
    let id = |b: u8| MessageId::from_bytes([b; 16]);
    let at = 1_793_000_000_000;
    let text = |format, flags| {
        AppContent::Text(Text { body: "Salut **toi**".into(), format, reply_to: Some(id(2)), thread_root: Some(id(2)), mentions: Vec::new(), everyone: false, flags })
    };
    let cases: Vec<(&str, AppContent)> = vec![
        ("text.markdown", text(TextFormat::Markdown, MessageFlags::default())),
        ("text.silent_forwarded", text(TextFormat::Plain, MessageFlags { silent: true, forwarded: true, view_once: false })),
        ("pin", AppContent::Pin(Pin { target: id(2), pinned: true })),
        ("unpin", AppContent::Pin(Pin { target: id(2), pinned: false })),
        ("group.unpin", AppContent::GroupEvent(GroupEvent::Unpin { target: id(2) })),
        (
            "link_preview",
            AppContent::LinkPreview(LinkPreview { target: id(2), url: "https://example.org/".into(), title: Some("Example".into()), description: None, image: None, size_bucket: None, count: None }),
        ),
        (
            "checklist.create",
            AppContent::Checklist(ChecklistOp::Create { title: "Courses".into(), items: vec!["pain".into(), "œufs".into()], others_add: true, others_mark: false }),
        ),
        ("checklist.add", AppContent::Checklist(ChecklistOp::Add { list: id(2), text: "lait".into() })),
        ("checklist.mark", AppContent::Checklist(ChecklistOp::Mark { list: id(2), item: 1, done: true })),
        ("checklist.remove", AppContent::Checklist(ChecklistOp::Remove { list: id(2), item: 0 })),
        (
            "event.create",
            AppContent::Event(EventOp::Create(EventDetails {
                title: "Dîner".into(),
                description: Some("Chez Paul".into()),
                starts_at_ms: at,
                ends_at_ms: Some(at + 3_600_000),
                all_day: false,
                place: Some("Lyon".into()),
            })),
        ),
        ("event.rsvp", AppContent::Event(EventOp::Rsvp { event: id(2), answer: RsvpAnswer::Yes })),
        ("event.cancel", AppContent::Event(EventOp::Cancel { event: id(2) })),
        ("note.create", AppContent::SharedNote(NoteOp::Create { title: "Notes".into() })),
        ("note.update", AppContent::SharedNote(NoteOp::Update { note: id(2), update: vec![0, 1, 0xfe, 0xff] })),
        (
            "whiteboard",
            AppContent::Whiteboard(BoardOps {
                board: Some(id(2)),
                ops: vec![
                    BoardOp::Stroke(Stroke { id: 7, tool: BoardTool::Ellipse, color: 0x2090ea, width: 3, points: vec![BoardPoint(0, 65_535), BoardPoint(1, 2)] }),
                    BoardOp::Extend { id: 7, points: vec![BoardPoint(3, 4)] },
                    BoardOp::Text(BoardText { id: 8, color: 0, size: 16, at: BoardPoint(100, 200), text: "ici".into() }),
                    BoardOp::Delete(BoardItemRef { author: None, id: 7 }),
                    BoardOp::Clear,
                    BoardOp::Lock { locked: true },
                    BoardOp::SnapshotRequest,
                ],
            }),
        ),
    ];
    for (name, content) in cases {
        let plaintext = encode_content(&content, id(1))
            .map(|(t, schema, body)| qxp_core::proto::encode(&app_message(t, schema, body, &id(1), at, None, None)))
            .map_err(e);
        let read = plaintext.clone().and_then(|p| match decode(&p).map_err(e)?.body {
            Body::Content(c) => serde_json::to_string(&c).map_err(e),
            other => Err(format!("{other:?}")),
        });
        o.hex(&format!("content.{name}"), plaintext);
        o.put(&format!("content.{name}.read"), read);
    }
}

/// Channel log bodies: genesis, moderator certificate, two posts, a
/// retract and a revocation (root key from tag 120, moderator 123).
fn channel_bodies() -> R<(IdentityKey, MlDsa44Key, [EntryBody; 6])> {
    let root = identity_key(120)?;
    let moderator = MlDsa44Key::from_seed(&pat(123));
    let id = ModeratorId(moderator.key_id());
    let name = |s: &str| DisplayName::new(s.into()).map_err(e);
    let text = |s: &str| ChannelText::new(s.into()).map_err(e);
    let genesis = EntryBody::Genesis(Genesis { created_day: 20_400, name: name("QxChat announcements")?, description: text("Vectors")?, listed: true });
    let cert = EntryBody::ModeratorCert(Box::new(ModeratorCert {
        public: moderator.public(),
        serial: 1,
        not_before_day: 20_400,
        not_after_day: 20_765,
        display_name: name("Zoë")?,
    }));
    let first = EntryBody::Post(Post { moderator: id, seq: 1, day: 20_401, reply_to: None, text: text("Première annonce \u{1f44b}")? });
    let reply = EntryBody::Post(Post { moderator: id, seq: 2, day: 20_402, reply_to: std::num::NonZeroU64::new(5), text: text("line 1\nline 2")? });
    let retract = EntryBody::Retract(Retract { moderator: id, seq: 3, target: 5 });
    let revoke = EntryBody::ModeratorRevoke(ModeratorRevoke { moderator: id, last_valid_seq: 2, reason: RevokeReason::Retired });
    Ok((root, moderator, [genesis, cert, first, reply, retract, revoke]))
}

/// The six signed entries. The moderator ones carry hedged ML-DSA-44
/// signatures: at generation they are signed and committed as inputs
/// (`channel.entry.post` and friends); on every target the committed bytes
/// are decoded, checked to be the expected entry and verified.
fn channel_entries(moderator_signed: Option<[Vec<u8>; 3]>) -> R<Vec<SignedEntry>> {
    let (root, moderator, [genesis, cert, first, reply, retract, revoke]) = channel_bodies()?;
    let channel = ChannelId::of_root(&root.public());
    let root_signed = |b| SignedEntry::sign_root(b, &root).map_err(e);
    let mod_signed = |body: EntryBody, bytes: Option<Vec<u8>>| -> R<SignedEntry> {
        let entry = match bytes {
            Some(bytes) => SignedEntry::decode(&bytes).map_err(e)?,
            None => return SignedEntry::sign_moderator(body, &channel, &moderator).map_err(e),
        };
        if entry.body != body {
            return Err("a committed moderator entry is not the expected one".into());
        }
        Ok(entry)
    };
    let (first, reply, retract) = match moderator_signed {
        Some([a, b, c]) => (mod_signed(first, Some(a))?, mod_signed(reply, Some(b))?, mod_signed(retract, Some(c))?),
        None => (mod_signed(first, None)?, mod_signed(reply, None)?, mod_signed(retract, None)?),
    };
    Ok(vec![root_signed(genesis)?, root_signed(cert)?, first, reply, retract, root_signed(revoke)?])
}

fn channel(o: &mut Out, inputs: &Map) {
    let root = match identity_key(120) {
        Ok(root) => root,
        Err(err) => return o.put("channel.id", Err(err)),
    };
    let channel = ChannelId::of_root(&root.public());
    o.hex("channel.id", Ok(channel.0.to_vec()));
    let moderator_entries = ["post", "reply", "retract"]
        .iter()
        .map(|name| input(inputs, &format!("channel.entry.{name}")))
        .collect::<R<Vec<_>>>();
    let entries = moderator_entries.and_then(|v| {
        let [first, reply, retract] = <[Vec<u8>; 3]>::try_from(v).map_err(|_| "channel entries".to_owned())?;
        channel_entries(Some([first, reply, retract]))
    });
    for (i, name) in ["genesis", "cert", "post", "reply", "retract", "revoke"].iter().enumerate() {
        let bytes = entries.as_ref().map_err(Clone::clone).and_then(|v| v.get(i).map(SignedEntry::encode).ok_or_else(|| "missing".into()));
        o.put(
            &format!("channel.entry.{name}.leaves"),
            bytes.as_ref().map_err(Clone::clone).and_then(|b| Ok(split_into_leaves(b).map_err(e)?.len().to_string())),
        );
        o.hex(&format!("channel.entry.{name}.sha256"), bytes.map(|b| kdf::sha256(&[&b]).to_vec()));
    }
    o.put(
        "channel.entries.verify",
        entries.as_ref().map_err(Clone::clone).and_then(|v| {
            let (_, moderator, _) = channel_bodies()?;
            let public = MlDsa44Public::from_bytes(&moderator.public()).map_err(e)?;
            Ok(v.iter()
                .map(|entry| {
                    if entry.body.kind().root_signed() {
                        outcome(entry.verify_root(&root.public()))
                    } else {
                        outcome(entry.verify_moderator(&channel, &public))
                    }
                })
                .collect::<Vec<_>>()
                .join(","))
        }),
    );

    let leaves: R<Vec<Vec<u8>>> = input_text(inputs, "channel.leaves").and_then(|t| t.split(',').map(|h| hex::decode(h).map_err(e)).collect());
    let run = |leaves: &[Vec<u8>], tamper: Option<usize>| -> R<String> {
        let trust = ChannelTrust {
            root: root.public(),
            checkpoint_key: MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&pat(124)).public()).map_err(e)?,
            witnesses: vec![MlDsa65Public::from_bytes(&MlDsa65Key::from_seed(&pat(125)).public()).map_err(e)?],
            threshold: 1,
        };
        let mut leaves = leaves.to_vec();
        if let Some(i) = tamper {
            let leaf = leaves.get_mut(i).ok_or("no leaf")?;
            let last = leaf.len() - 1;
            leaf[last] ^= 1;
        }
        let mut verifier = ChannelVerifier::new(trust).map_err(e)?;
        let update = ChannelUpdate {
            checkpoint: &input(inputs, "channel.checkpoint")?,
            cosignatures: &[input(inputs, "channel.cosignature")?],
            leaves: &leaves,
        };
        let events = match verifier.update(&update) {
            Ok(events) => events,
            Err(fault) => return Ok(format!("refused {fault:?}")),
        };
        let summary: Vec<String> = events
            .iter()
            .map(|ev| match ev {
                ChannelEvent::Genesis { index, name, .. } => format!("{index}:genesis {}", name.as_str()),
                ChannelEvent::ModeratorCertified { index, display_name, .. } => format!("{index}:cert {}", display_name.as_str()),
                ChannelEvent::Post { index, seq, text, .. } => format!("{index}:post {seq} {}", hex::encode(text.as_str())),
                other => format!("{other:?}"),
            })
            .collect();
        Ok(summary.join(";"))
    };
    o.put("channel.verify", leaves.as_ref().map_err(Clone::clone).and_then(|l| run(l, None)));
    o.put("channel.verify.tampered", leaves.as_ref().map_err(Clone::clone).and_then(|l| run(l, Some(5))));
    o.put(
        "channel.checkpoint.decode",
        input(inputs, "channel.checkpoint").and_then(|b| {
            let cp = ChannelCheckpoint::decode(&b).map_err(e)?;
            Ok(format!("{} {} {}", cp.tree_size, hex::encode(cp.root), (cp.encode() == b)))
        }),
    );
}

#[cfg(not(target_arch = "wasm32"))]
const CALL_AUDIO: LayerId = LayerId { track: 0, layer: 0 };

fn call_ref() -> CallRef {
    CallRef(pat(130))
}

/// SFrame frame of `payload` under `base` at `ctr`, through the crate the
/// sender uses.
fn sframe_frame(base: &BaseKey, ctr: u64, payload: &[u8]) -> R<Vec<u8>> {
    use sframe::frame::{MediaFrameView, SingleUseCounter};
    let key = sframe::key::EncryptionKey::derive_from(SFRAME_SUITE, base.kid().0, base.secret()).map_err(e)?;
    let frame = MediaFrameView::try_new(&mut SingleUseCounter::new(ctr), payload).map_err(e)?;
    Ok(frame.encrypt(&key).map_err(e)?.as_ref().to_vec())
}

fn call(o: &mut Out, inputs: &Map) {
    o.hex("call.frame_digest", Ok(frame_digest(&pattern(131, 77)).to_vec()));
    let list = DigestList { layer: LayerId { track: 1, layer: 2 }, frames: vec![(3, pat(132)), (4, pat(133)), (300, pat(134))] };
    o.hex("call.digest_list", Ok(list.encode()));
    o.hex("call.digest_list.hash", Ok(list.hash().to_vec()));
    for (kid, ctr) in [(0u64, 0u64), (7, 8), (0x3FFF_FFFF_FFFF_FFFF, 1 << 40), (u64::MAX, u64::MAX)] {
        let header = sframe::header::SframeHeader::new(kid, ctr);
        let mut bytes = vec![0u8; header.len()];
        let encoded = header.serialize(&mut bytes).map_err(e).map(|()| bytes);
        o.put(
            &format!("call.header.{kid:x}.{ctr:x}"),
            encoded.and_then(|b| Ok(format!("{} {:?}", hex::encode(&b), parse_header(&b).map_err(e)?))),
        );
    }
    let fixed = BaseKey::from_secret(zeroize::Zeroizing::new(pat(135)), 6);
    o.put("call.entry_kid", Ok(format!("{:x}", fixed.kid().0)));
    for ctr in [0u64, 1, (1 << 40) - 1] {
        o.hex(&format!("call.sframe.{ctr:x}"), sframe_frame(&fixed, ctr, &pattern(136, 50)));
    }

    let load = |who: &str| -> R<(Provider, Group)> {
        let provider = Provider::from_bytes(&input(inputs, &format!("call.{who}_provider"))?).map_err(e)?;
        let group = Group::load(&provider, &input(inputs, "call.group_id")?).map_err(e)?;
        Ok((provider, group))
    };
    let announcement = input(inputs, "call.announcement").and_then(|b| SignedAnnouncement::decode(&b).map_err(e));
    for who in ["alice", "bob"] {
        o.hex(
            &format!("call.base_key.{who}"),
            load(who).and_then(|(p, g)| {
                let a = announcement.as_ref().map_err(Clone::clone)?;
                let base = BaseKey::derive(&g, &p, &call_ref(), a.announcement.leaf, &a.announcement.nonce).map_err(e)?;
                Ok(base.secret().to_vec())
            }),
        );
    }
    let run = |tamper: bool| -> R<String> {
        let (p, g) = load("bob")?;
        let verified = announcement.as_ref().map_err(Clone::clone)?.verify(&g, &p, &call_ref()).map_err(e)?;
        let mut keys = ReceiverKeys::new();
        keys.install(&verified.base, verified.leaf).map_err(e)?;
        let mut verifier = FrameVerifier::new(&verified);
        let mut out = vec![format!("kid={:x} leaf={}", verified.base.kid().0, verified.leaf)];
        for ctr in 0..3u64 {
            let mut frame = sframe_frame(&verified.base, ctr, &pattern(140 + ctr as u8, 60))?;
            out.push(hex::encode(&frame));
            out.push(hex::encode(keys.decrypt(&frame, 0).map_err(e)?.payload));
            if tamper && ctr == 2 {
                frame.push(0);
            }
            out.push(format!("{:?}", verifier.on_frame(ctr, &frame, 0)));
        }
        out.push(format!("{:?}", verifier.on_bundle(&input(inputs, "call.bundle")?)));
        out.push(format!("{:?}", verifier.state()));
        Ok(out.join(" "))
    };
    o.put("call.receive", run(false));
    o.put("call.receive.tampered", run(true));
}

fn signal_cap() -> CallCap {
    CallCap::from_bytes(pat(150))
}

/// Call reference, voice room references and the sealed signalling boxes
/// the Studio relays (sealed once from peer 7, opened by peer 9).
fn call_signal(o: &mut Out, inputs: &Map) {
    o.hex("callsig.call_ref", Ok(signal_cap().call_ref().0.to_vec()));
    for who in ["alice", "bob"] {
        let room = (|| -> R<String> {
            let provider = Provider::from_bytes(&input(inputs, &format!("call.{who}_provider"))?).map_err(e)?;
            let group = Group::load(&provider, &input(inputs, "call.group_id")?).map_err(e)?;
            let today = CallCap::room(&group, &provider, 20_400).map_err(e)?.call_ref();
            let tomorrow = CallCap::room(&group, &provider, 20_401).map_err(e)?.call_ref();
            Ok(format!("{} {}", hex::encode(today.0), hex::encode(tomorrow.0)))
        })();
        o.put(&format!("callsig.room_ref.{who}"), room);
    }
    let open = |from: u32| -> R<String> {
        let mut rx = SignalReceiver::new(&signal_cap(), 9).map_err(e)?;
        let signal = rx.open_signal(from, &input(inputs, "callsig.signal")?);
        let state = rx.open_state(from, &input(inputs, "callsig.state")?);
        let again = rx.open_signal(from, &input(inputs, "callsig.signal")?);
        Ok(match signal {
            Ok(s) => format!("{:?} {} {:?} {:?}", s.kind, hex::encode(s.payload), state, again),
            Err(err) => format!("{err:?} {state:?} {:?}", rx.counts()),
        })
    };
    o.put("callsig.open", open(7));
    o.put("callsig.open.other_sender", open(8));
    let id = CallId::from_bytes(pat(60));
    let member = MemberRef(ContactKeyId::from_bytes(pat(61)));
    let controls = [
        ("join_request", HostControl::JoinRequest),
        ("admit", HostControl::Admit(member)),
        ("deny", HostControl::Deny(member)),
        ("mute_all", HostControl::MuteAll),
        ("remove", HostControl::Remove(member)),
    ];
    for (name, control) in controls {
        o.hex(&format!("callctl.host.{name}"), Ok(CallControl::Host(control, id).encode()));
    }
    let invite = CallInvite { nonce: CallNonce(pat(62)), epoch: 7, media: CallMedia { audio: true, ..CallMedia::default() }, ring_ms: 60_000, waiting_room: true };
    o.hex("callctl.invite.waiting_room", Ok(CallControl::Invite(invite).encode()));
    // Kinds 11 and 12: a key request (an X-Wing public key) and its grant.
    let request = CallKey::Request { key: Box::new([0x58; qxp_core::call::closed::REQUEST_KEY_LEN]), rotation: 41 };
    o.hex("callctl.key.request", Ok(CallControl::Key(request, id).encode()));
    let grant = CallKey::Grant { request: pat(63), rotation: 41, sealed: vec![0x59; qxp_core::call::closed::GRANT_LEN] };
    o.hex("callctl.key.grant", Ok(CallControl::Key(grant, id).encode()));
}

/// Compares the outputs of [`compute`] with the committed ones.
#[must_use]
pub fn check(committed: &str) -> Suite {
    let mut suite = Suite::new(SUITE_NAME);
    let file: Value = match serde_json::from_str(committed) {
        Ok(v) => v,
        Err(err) => {
            suite.fail(format!("fixture.json: {err}"));
            return suite;
        }
    };
    if file["format"] != FORMAT {
        suite.fail(format!("fixture.json: format {} (expected {FORMAT})", file["format"]));
        return suite;
    }
    let to_map = |v: &Value| -> Map {
        v.as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned())).collect()).unwrap_or_default()
    };
    let (inputs, want) = (to_map(&file["inputs"]), to_map(&file["outputs"]));
    if want.is_empty() {
        suite.fail("fixture.json: no outputs".into());
    }
    let got = compute(&inputs);
    for (name, value) in &want {
        let outcome = match got.get(name) {
            None => Err("not computed".into()),
            Some(g) if g == value => Ok(()),
            Some(g) => Err(format!("got {}, want {}", clip(g), clip(value))),
        };
        suite.record(name, outcome);
    }
    for name in got.keys().filter(|k| !want.contains_key(*k)) {
        suite.fail(format!("{name}: computed but not in the fixture (regenerate on purpose only)"));
    }
    suite
}

fn clip(s: &str) -> String {
    if s.len() > 80 {
        format!("{}…({} chars)", &s[..80], s.len())
    } else {
        s.to_owned()
    }
}

/// Groups of randomized inputs, each drawn together.
pub const INPUT_GROUPS: [(&str, &[&str]); 14] = [
    ("sig", &["sig.mldsa44", "sig.mldsa65"]),
    ("envelope", &["envelope.sealed"]),
    ("recovery", &["recovery.words"]),
    ("backup", &["backup.parts", "backup.chunks", "backup.log_signature"]),
    ("feed", &["feed.checkpoint"]),
    ("signedconfig", &["signedconfig.json"]),
    ("pow", &["pow.nonce"]),
    ("noise", &["noise.msg1", "noise.kem_ct"]),
    ("hpke", &["hpke.kem_output", "hpke.ciphertext"]),
    ("mls", &["mls.group_id", "mls.app_message", "mls.alice_provider", "mls.bob_provider"]),
    ("channel", &["channel.leaves", "channel.checkpoint", "channel.cosignature", "channel.entry.post", "channel.entry.reply", "channel.entry.retract"]),
    ("label", &["label.drawn"]),
    ("call", &["call.group_id", "call.alice_provider", "call.bob_provider", "call.announcement", "call.bundle"]),
    ("callsig", &["callsig.signal", "callsig.state"]),
];

/// Writes a new fixture, outputs computed from the inputs. With `keep`,
/// the inputs of `keep` are reused except the groups named in `redraw`, so
/// that a format change only moves the outputs it touches; without, every
/// input is drawn now. Only `qxp-vectors-gen` calls this (on purpose,
/// after a contract change).
#[cfg(not(target_arch = "wasm32"))]
pub fn generate(keep: Option<&Map>, redraw: &[&str]) -> R<String> {
    use qxp_core::mls::{validate_key_package, CheckedWelcome, Device};
    use clatter::bytearray::ByteArray as _;
    use qxp_core::backup::{BackupContact, BackupContent, BackupProfile, BackupStatus, CONTENT_FORMAT};
    use qxp_core::channel::{ChannelCheckpointSigner, ChannelCosignature};
    use qxp_core::checkpoint::CheckpointSigner;
    use qxp_core::noise::Initiator;
    use serde_json::json;

    if let Some(unknown) = redraw.iter().find(|g| !INPUT_GROUPS.iter().any(|(name, _)| name == *g)) {
        return Err(format!("unknown input group {unknown}"));
    }
    let mut inputs = Map::new();
    let put = |m: &mut Map, k: &str, v: &[u8]| {
        m.insert(k.to_owned(), hex::encode(v));
    };
    // Copies a kept group into `inputs`; false when it must be drawn.
    let reuse = |inputs: &mut Map, group: &str| -> bool {
        let (Some(kept), false) = (keep, redraw.contains(&group)) else { return false };
        let keys = INPUT_GROUPS.iter().find(|(name, _)| *name == group).map_or(&[][..], |(_, k)| *k);
        if !keys.iter().all(|k| kept.contains_key(*k)) {
            return false;
        }
        for k in keys {
            inputs.insert((*k).to_owned(), kept[*k].clone());
        }
        true
    };

    if !reuse(&mut inputs, "sig") {
        // Hedged ML-DSA signatures: drawn here, verified by every target.
        put(&mut inputs, "sig.mldsa44", &MlDsa44Key::from_seed(&pat(10)).sign(&pattern(11, 300), b"qxp.2 vectors").map_err(e)?);
        put(&mut inputs, "sig.mldsa65", &MlDsa65Key::from_seed(&pat(12)).sign(&pattern(13, 77), b"").map_err(e)?);
    }

    if !reuse(&mut inputs, "envelope") {
        let sealed = qxp_core::envelope::seal_envelope(&pat(60), &pat(61), &pattern(59, 1234)).map_err(e)?;
        put(&mut inputs, "envelope.sealed", &sealed);
    }

    if !reuse(&mut inputs, "recovery") {
        let words = RecoveryPhrase::generate().and_then(|p| p.words()).map_err(e)?.join(" ");
        inputs.insert("recovery.words".into(), words);
    }
    if !reuse(&mut inputs, "backup") {
        let words = input_text(&inputs, "recovery.words")?;
        let vault_key = RecoveryPhrase::parse(words).and_then(|p| p.vault_key()).map_err(e)?;
        let keys = BackupKeys::derive(&vault_key).map_err(e)?;
        let content = BackupContent {
            format: CONTENT_FORMAT,
            written_day: 20_400,
            display_name: "Inès 🌍".into(),
            identity_secret: pattern(71, 64),
            identity_public: pat(72),
            contacts: vec![BackupContact {
                display_name: "Zoë".into(),
                peer_key: pat(73),
                verified: true,
                conversation: Some(qxp_core::household::enrol::GroupId::from_bytes(pat(75))),
                delegated: Some((qxp_core::household::delegate::CapabilityId::from_bytes([0x76; 16]), 3)),
                kt: None,
            }],
            blocked: vec![pat(74)],
            profile: BackupProfile {
                bio: Some("Photographe à Lyon.".into()),
                pronouns: Some("elle".into()),
                accent: qxp_core::model::SeedColor::new(0x6750a4),
                status: Some(BackupStatus {
                    kind: 2,
                    text: Some("En réunion".into()),
                    expires_at_ms: Some(1_762_000_000_000),
                }),
                links: Vec::new(),
            },
            latest: Default::default(),
            files: Vec::new(),
        };
        let (parts, chunks) = keys.seal(3, &content).map_err(e)?;
        inputs.insert("backup.parts".into(), parts.to_string());
        put(&mut inputs, "backup.chunks", &chunks.concat());
        // The hedged ML-DSA-44 signature of backup version 3, by the log
        // key of the same words over these chunks.
        let log_key = qxp_core::backup::BackupLogKey::derive(&vault_key).map_err(e)?;
        put(&mut inputs, "backup.log_signature", &log_key.sign(3, &qxp_core::backup::blob_digest(&chunks)).map_err(e)?);
    }

    if !reuse(&mut inputs, "feed") {
        // The tree of `feed` (13 leaves of fixed patterns); its checkpoint
        // is signed with hedged ML-DSA-65, so it is drawn here.
        let mut tree: ProofTree = ProofTree::new();
        for i in 0..13u64 {
            tree.push(leaf_data(i + 1000, &pat(30 + i as u8), &pattern(50 + i as u8, 64))).map_err(e)?;
        }
        let cp = CheckpointSigner::new(MlDsa65Key::from_seed(&pat(40))).sign(7, 20_400, 1000, 13, tree.root_at(13).map_err(e)?, 1_762_000_000_000).map_err(e)?;
        put(&mut inputs, "feed.checkpoint", &cp.encode().map_err(e)?);
    }

    if !reuse(&mut inputs, "signedconfig") {
        let ik = identity_key(70)?;
        let json = json!({ "logKey": base64_std(&ik.public()), "note": "qxp vectors" }).to_string();
        inputs.insert("signedconfig.json".into(), json);
    }

    if !reuse(&mut inputs, "pow") {
        let challenge = pow::challenge(pow::Purpose::Login, &pat(80), "alice");
        put(&mut inputs, "pow.nonce", &pow::solve(&challenge, POW_BITS).map_err(e)?);
    }

    if !reuse(&mut inputs, "noise") {
        let server = StaticKeys::from_secret_bytes(&pattern(90, 96)).map_err(e)?;
        let msg1 = Initiator::new("guichet", &server.public()).and_then(|mut i| i.write_first(&pattern(93, 300))).map_err(e)?;
        put(&mut inputs, "noise.msg1", &msg1);
        let kem_pk = {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(fixed::<64>(&pattern(91, 64))?.into());
            ml_kem::KeyExport::to_bytes(dk.encapsulation_key()).to_vec()
        };
        let (ct, _) = <qxp_core::noise::MlKem768 as clatter::traits::Kem>::encapsulate(&kem_pk, &mut clatter::crypto::rng::DefaultRng).map_err(e)?;
        put(&mut inputs, "noise.kem_ct", ct.as_slice());
    }

    if !reuse(&mut inputs, "hpke") {
        let provider = Provider::default();
        let kp = provider.crypto().derive_hpke_keypair(hpke_config(), &pattern(92, 32)).map_err(e)?;
        let ct = provider
            .crypto()
            .hpke_seal(hpke_config(), &kp.public, b"qxp vectors info", b"qxp vectors aad", &pattern(94, 100))
            .map_err(e)?;
        put(&mut inputs, "hpke.kem_output", ct.kem_output.as_slice());
        put(&mut inputs, "hpke.ciphertext", ct.ciphertext.as_slice());
    }

    if !reuse(&mut inputs, "mls") {
        // A two-member group: Alice adds Bob, Bob joins, Alice sends.
        let (pa, pb) = (Provider::default(), Provider::default());
        let a = Device::create(&pa, 20_400).map_err(e)?;
        let b = Device::create(&pb, 20_400).map_err(e)?;
        let (kp, _) = validate_key_package(&pa, &b.key_package(&pb).map_err(e)?).map_err(e)?;
        let mut ga = Group::create(&pa, &a).map_err(e)?;
        let (_, welcome) = ga.add(&pa, &a, kp).map_err(e)?;
        ga.merge_pending(&pa).map_err(e)?;
        let gb = CheckedWelcome::new(&pb, &welcome, 20_400).and_then(|w| w.join(&pb)).map_err(e)?;
        let message = ga.encrypt(&pa, &a, &pattern(95, 500)).map_err(e)?;
        put(&mut inputs, "mls.group_id", &ga.id());
        put(&mut inputs, "mls.app_message", &message);
        put(&mut inputs, "mls.alice_provider", &pa.to_bytes().map_err(e)?);
        put(&mut inputs, "mls.bob_provider", &pb.to_bytes().map_err(e)?);
        drop(gb);
    }

    if !reuse(&mut inputs, "channel") {
        // The moderator entries carry hedged ML-DSA-44 signatures: signed
        // here and committed, the leaves, checkpoint and cosignature follow.
        let entries = channel_entries(None)?;
        for (name, entry) in ["post", "reply", "retract"].iter().zip(&entries[2..5]) {
            put(&mut inputs, &format!("channel.entry.{name}"), &entry.encode());
        }
        let mut tree: ProofTree<Vec<u8>> = ProofTree::new();
        for entry in &entries {
            for leaf in split_into_leaves(&entry.encode()).map_err(e)? {
                tree.push(leaf).map_err(e)?;
            }
        }
        let leaves: Vec<String> = (0..tree.len()).filter_map(|i| tree.get(i)).map(hex::encode).collect();
        inputs.insert("channel.leaves".into(), leaves.join(","));
        let channel = ChannelId::of_root(&identity_key(120)?.public());
        let cp = ChannelCheckpointSigner::new(MlDsa65Key::from_seed(&pat(124))).sign(&channel, tree.len(), tree.root(), 1_762_000_000_000).map_err(e)?;
        let cosig = ChannelCosignature::sign(&MlDsa65Key::from_seed(&pat(125)), &cp, 1_762_000_000_400).map_err(e)?;
        put(&mut inputs, "channel.checkpoint", &cp.encode());
        put(&mut inputs, "channel.cosignature", &cosig.encode());
    }

    if !reuse(&mut inputs, "label") {
        put(&mut inputs, "label.drawn", &label_keys(Class::Small).make_label(DRAWN_SLOT, DRAWN_TAG_BITS).map_err(e)?);
    }

    if !reuse(&mut inputs, "call") {
        // Alice announces an entry, sends three audio frames and seals
        // their statement; the statement key is drawn at random.
        use qxp_core::call::SenderEntry;
        let (pa, pb) = (Provider::default(), Provider::default());
        let a = Device::create(&pa, 20_400).map_err(e)?;
        let b = Device::create(&pb, 20_400).map_err(e)?;
        let (kp, _) = validate_key_package(&pa, &b.key_package(&pb).map_err(e)?).map_err(e)?;
        let mut ga = Group::create(&pa, &a).map_err(e)?;
        let (_, welcome) = ga.add(&pa, &a, kp).map_err(e)?;
        ga.merge_pending(&pa).map_err(e)?;
        let gb = CheckedWelcome::new(&pb, &welcome, 20_400).and_then(|w| w.join(&pb)).map_err(e)?;
        let mut entry = SenderEntry::join(&ga, &pa, call_ref()).map_err(e)?;
        let (announcement, mut signer) = SignedAnnouncement::sign(&entry, &a).map_err(e)?;
        for i in 0..3u8 {
            let (frame, ctr) = entry.encrypt(&pattern(140 + i, 60)).map_err(e)?;
            signer.record(CALL_AUDIO, ctr, &frame).map_err(e)?;
        }
        put(&mut inputs, "call.group_id", &ga.id());
        put(&mut inputs, "call.alice_provider", &pa.to_bytes().map_err(e)?);
        put(&mut inputs, "call.bob_provider", &pb.to_bytes().map_err(e)?);
        put(&mut inputs, "call.announcement", &announcement.encode());
        put(&mut inputs, "call.bundle", &signer.seal().map_err(e)?.encode());
        drop(gb);
    }

    if !reuse(&mut inputs, "callsig") {
        // Sealed with a random nonce and stream id.
        let mut tx = SignalSender::new(&signal_cap(), 7).map_err(e)?;
        put(&mut inputs, "callsig.signal", &tx.seal_signal(0, SignalKind::Session, &pattern(151, 40)).map_err(e)?);
        put(&mut inputs, "callsig.state", &tx.seal_state(0b1_0011, 2).map_err(e)?);
    }

    let outputs = compute(&inputs);
    if let Some((k, v)) = outputs.iter().find(|(_, v)| v.starts_with("ERROR")) {
        return Err(format!("{k}: {v}"));
    }
    let file = json!({
        "format": FORMAT,
        "comment": "Generated once by qxp-vectors-gen; checked on every target. Never regenerate silently.",
        "inputs": inputs,
        "outputs": outputs,
    });
    serde_json::to_string_pretty(&file).map(|s| s + "\n").map_err(e)
}

/// Inputs of a fixture file.
#[must_use]
pub fn inputs_of(committed: &str) -> Option<Map> {
    let file: Value = serde_json::from_str(committed).ok()?;
    let inputs = file["inputs"].as_object()?;
    inputs.iter().map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned()))).collect()
}

#[cfg(not(target_arch = "wasm32"))]
fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
