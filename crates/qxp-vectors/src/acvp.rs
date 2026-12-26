//! NIST ACVP known-answer tests (FIPS 203, 204, 205) against the exact
//! crates qxp-core and OpenMLS call. Vectors: `data/acvp/` (subset of
//! usnistgov/ACVP-Server, see its README). Every direction the crate APIs
//! allow is checked deterministically: key generation from seeds,
//! encapsulation with fixed `m`, signing with fixed `rnd` / `opt_rand`,
//! decapsulation, key checks and verification.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsaParams, Signature, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, KeyExport};
use serde_json::Value;
use slh_dsa::Sha2_128s;

use crate::Suite;

const KEM_KEYGEN: &str = include_str!("../data/acvp/ML-KEM-keyGen-FIPS203.json");
const KEM_ENCAP: &str = include_str!("../data/acvp/ML-KEM-encapDecap-FIPS203.json");
const DSA_KEYGEN: &str = include_str!("../data/acvp/ML-DSA-keyGen-FIPS204.json");
const DSA_SIGGEN: &str = include_str!("../data/acvp/ML-DSA-sigGen-FIPS204.json");
const DSA_SIGVER: &str = include_str!("../data/acvp/ML-DSA-sigVer-FIPS204.json");
const SLH_KEYGEN: &str = include_str!("../data/acvp/SLH-DSA-keyGen-FIPS205.json");
const SLH_SIGGEN: &str = include_str!("../data/acvp/SLH-DSA-sigGen-FIPS205.json");
const SLH_SIGVER: &str = include_str!("../data/acvp/SLH-DSA-sigVer-FIPS205.json");

type R<T> = Result<T, String>;

fn hx(v: &Value, key: &str) -> R<Vec<u8>> {
    let s = v.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing {key}"))?;
    hex::decode(s).map_err(|e| format!("{key}: {e}"))
}

fn st<'a>(v: &'a Value, key: &str) -> R<&'a str> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing {key}"))
}

fn flag(v: &Value, key: &str) -> R<bool> {
    v.get(key).and_then(Value::as_bool).ok_or_else(|| format!("missing {key}"))
}

fn eq(what: &str, got: &[u8], want: &[u8]) -> R<()> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what} differs (got {}…, want {}…)", short(got), short(want)))
    }
}

fn short(b: &[u8]) -> String {
    hex::encode(&b[..b.len().min(16)])
}

fn arr<'a, T>(b: &'a [u8], what: &str) -> R<&'a T>
where
    &'a T: TryFrom<&'a [u8]>,
{
    b.try_into().map_err(|_| format!("{what}: bad length {}", b.len()))
}

/// Runs `case` on every test of every group of an ACVP file.
fn run(name: &str, json: &str, case: impl Fn(&Value, &Value) -> R<()>) -> Suite {
    let mut suite = Suite::new(name);
    let file: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            suite.fail(format!("parse: {e}"));
            return suite;
        }
    };
    let groups = file["testGroups"].as_array().cloned().unwrap_or_default();
    if groups.is_empty() {
        suite.fail("no test group".into());
    }
    for g in &groups {
        for t in g["tests"].as_array().map(Vec::as_slice).unwrap_or_default() {
            let id = format!("tg{} tc{} {}", g["tgId"], t["tcId"], g["parameterSet"].as_str().unwrap_or("?"));
            suite.record(&id, case(g, t));
        }
    }
    suite
}

fn verdict(t: &Value, accepted: bool) -> R<()> {
    let want = flag(t, "testPassed")?;
    if accepted == want {
        Ok(())
    } else {
        Err(format!("accepted={accepted}, expected {want} ({})", t["reason"].as_str().unwrap_or("")))
    }
}

type Dk768 = ml_kem::DecapsulationKey<ml_kem::MlKem768>;
type Ek768 = ml_kem::EncapsulationKey<ml_kem::MlKem768>;

fn param(g: &Value, want: &str) -> R<()> {
    if st(g, "parameterSet")? == want {
        Ok(())
    } else {
        Err(format!("unexpected parameter set {}", g["parameterSet"]))
    }
}

fn kem_keygen(g: &Value, t: &Value) -> R<()> {
    param(g, "ML-KEM-768")?;
    let mut seed = hx(t, "d")?;
    seed.extend(hx(t, "z")?);
    let dk = Dk768::from_seed(*arr(&seed, "seed")?);
    eq("ek", &dk.encapsulation_key().to_bytes(), &hx(t, "ek")?)?;
    #[allow(deprecated)]
    let expanded = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&dk);
    eq("dk", &expanded, &hx(t, "dk")?)
}

#[allow(deprecated)]
fn expanded_dk(bytes: &[u8]) -> R<Option<Dk768>> {
    Ok(Dk768::from_expanded(arr(bytes, "dk")?).ok())
}

fn kem_encap_decap(g: &Value, t: &Value) -> R<()> {
    param(g, "ML-KEM-768")?;
    match st(g, "function")? {
        "encapsulation" => {
            let ek_bytes = hx(t, "ek")?;
            let ek = Ek768::new(arr(&ek_bytes, "ek")?).map_err(|_| "ek refused".to_string())?;
            let (c, k) = ek.encapsulate_deterministic(arr(&hx(t, "m")?, "m")?);
            eq("c", &c, &hx(t, "c")?)?;
            eq("k", &k, &hx(t, "k")?)?;
            // The decapsulation key of the same case gets the key back.
            let dk = expanded_dk(&hx(t, "dk")?)?.ok_or("dk refused")?;
            eq("decapsulated k", &dk.decapsulate(&c), &hx(t, "k")?)
        }
        "decapsulation" => {
            let dk = expanded_dk(&hx(t, "dk")?)?.ok_or("dk refused")?;
            // Modified ciphertexts give the implicit-rejection key.
            eq("k", &dk.decapsulate(arr(&hx(t, "c")?, "c")?), &hx(t, "k")?)
        }
        "decapsulationKeyCheck" => verdict(t, expanded_dk(&hx(t, "dk")?)?.is_some()),
        "encapsulationKeyCheck" => {
            let ek = hx(t, "ek")?;
            let ok = match <&ml_kem::Key<Ek768>>::try_from(ek.as_slice()) {
                Ok(a) => Ek768::new(a).is_ok(),
                Err(_) => false,
            };
            verdict(t, ok)
        }
        other => Err(format!("unknown function {other}")),
    }
}

/// `rnd` handed to the randomized signing APIs.
struct FixedRnd([u8; 32]);

impl ml_dsa::common::rand_core::TryRng for FixedRnd {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // ML-DSA draws exactly one 32-byte `rnd` per signature.
        if dst.len() == 32 {
            dst.copy_from_slice(&self.0);
        } else {
            dst.fill(0xAA);
        }
        Ok(())
    }
}

impl ml_dsa::common::rand_core::TryCryptoRng for FixedRnd {}

fn dsa_keygen_p<P: MlDsaParams>(t: &Value) -> R<()> {
    let sk = SigningKey::<P>::from_seed(arr(&hx(t, "seed")?, "seed")?);
    eq("pk", &sk.expanded_key().verifying_key().encode(), &hx(t, "pk")?)?;
    #[allow(deprecated)]
    let expanded = sk.expanded_key().to_expanded();
    eq("sk", &expanded, &hx(t, "sk")?)
}

fn dsa_keygen(g: &Value, t: &Value) -> R<()> {
    match st(g, "parameterSet")? {
        "ML-DSA-44" => dsa_keygen_p::<MlDsa44>(t),
        "ML-DSA-65" => dsa_keygen_p::<MlDsa65>(t),
        other => Err(format!("unexpected parameter set {other}")),
    }
}

fn interface(g: &Value) -> R<(bool, bool)> {
    if st(g, "preHash")? == "preHash" {
        return Err("pre-hash groups are not vendored".into());
    }
    let external = match st(g, "signatureInterface")? {
        "external" => true,
        "internal" => false,
        other => return Err(format!("unknown interface {other}")),
    };
    Ok((external, g.get("externalMu").and_then(Value::as_bool).unwrap_or(false)))
}

fn dsa_siggen_p<P: MlDsaParams>(g: &Value, t: &Value) -> R<()> {
    let (external, mu) = interface(g)?;
    let deterministic = flag(g, "deterministic")?;
    let sk_bytes = hx(t, "sk")?;
    #[allow(deprecated)]
    let sk = ExpandedSigningKey::<P>::from_expanded(arr(&sk_bytes, "sk")?);
    let rnd: [u8; 32] = if deterministic { [0; 32] } else { hx(t, "rnd")?.try_into().map_err(|_| "rnd length")? };
    let sig = if mu {
        let mu = hx(t, "mu")?;
        if deterministic {
            sk.sign_mu_deterministic(arr(&mu, "mu")?)
        } else {
            sk.sign_mu_randomized(arr(&mu, "mu")?, &mut FixedRnd(rnd)).map_err(|_| "sign")?
        }
    } else if external {
        let (m, ctx) = (hx(t, "message")?, hx(t, "context")?);
        if deterministic {
            sk.sign_deterministic(&m, &ctx).map_err(|_| "sign")?
        } else {
            sk.sign_randomized(&m, &ctx, &mut FixedRnd(rnd)).map_err(|_| "sign")?
        }
    } else {
        sk.sign_internal(&[&hx(t, "message")?], arr(&rnd, "rnd")?)
    };
    eq("signature", &sig.encode(), &hx(t, "signature")?)
}

fn dsa_siggen(g: &Value, t: &Value) -> R<()> {
    match st(g, "parameterSet")? {
        "ML-DSA-44" => dsa_siggen_p::<MlDsa44>(g, t),
        "ML-DSA-65" => dsa_siggen_p::<MlDsa65>(g, t),
        other => Err(format!("unexpected parameter set {other}")),
    }
}

fn dsa_sigver_p<P: MlDsaParams>(g: &Value, t: &Value) -> R<()> {
    let (external, mu) = interface(g)?;
    let pk_bytes = hx(t, "pk")?;
    let vk = VerifyingKey::<P>::decode(arr::<EncodedVerifyingKey<P>>(&pk_bytes, "pk")?);
    let sig_bytes = hx(t, "signature")?;
    let sig = <&EncodedSignature<P>>::try_from(sig_bytes.as_slice()).ok().and_then(Signature::<P>::decode);
    let accepted = match sig {
        None => false,
        Some(sig) if mu => vk.verify_mu(arr(&hx(t, "mu")?, "mu")?, &sig),
        Some(sig) if external => vk.verify_with_context(&hx(t, "message")?, &hx(t, "context")?, &sig),
        Some(sig) => vk.verify_internal(&hx(t, "message")?, &sig),
    };
    verdict(t, accepted)
}

fn dsa_sigver(g: &Value, t: &Value) -> R<()> {
    match st(g, "parameterSet")? {
        "ML-DSA-44" => dsa_sigver_p::<MlDsa44>(g, t),
        "ML-DSA-65" => dsa_sigver_p::<MlDsa65>(g, t),
        other => Err(format!("unexpected parameter set {other}")),
    }
}

type SlhSk = slh_dsa::SigningKey<Sha2_128s>;
type SlhVk = slh_dsa::VerifyingKey<Sha2_128s>;
type SlhSig = slh_dsa::Signature<Sha2_128s>;

fn slh_keygen(g: &Value, t: &Value) -> R<()> {
    param(g, "SLH-DSA-SHA2-128s")?;
    let sk = SlhSk::slh_keygen_internal(&hx(t, "skSeed")?, &hx(t, "skPrf")?, &hx(t, "pkSeed")?);
    eq("sk", &sk.to_bytes(), &hx(t, "sk")?)?;
    eq("pk", &sk.as_ref().to_bytes(), &hx(t, "pk")?)
}

fn slh_siggen(g: &Value, t: &Value) -> R<()> {
    param(g, "SLH-DSA-SHA2-128s")?;
    let (external, _) = interface(g)?;
    let sk = SlhSk::try_from(hx(t, "sk")?.as_slice()).map_err(|_| "sk refused")?;
    let rand = if flag(g, "deterministic")? { None } else { Some(hx(t, "additionalRandomness")?) };
    if rand.as_ref().is_some_and(|r| r.len() != 16) {
        return Err("additionalRandomness length".into());
    }
    let msg = hx(t, "message")?;
    let sig = if external {
        sk.try_sign_with_context(&msg, &hx(t, "context")?, rand.as_deref()).map_err(|_| "sign")?
    } else {
        sk.slh_sign_internal(&[&msg], rand.as_deref())
    };
    eq("signature", &slh_dsa::signature::SignatureEncoding::to_vec(&sig), &hx(t, "signature")?)
}

fn slh_sigver(g: &Value, t: &Value) -> R<()> {
    param(g, "SLH-DSA-SHA2-128s")?;
    let (external, _) = interface(g)?;
    let vk = SlhVk::try_from(hx(t, "pk")?.as_slice()).map_err(|_| "pk refused")?;
    let accepted = match SlhSig::try_from(hx(t, "signature")?.as_slice()) {
        Err(_) => false,
        Ok(sig) if external => vk.try_verify_with_context(&hx(t, "message")?, &hx(t, "context")?, &sig).is_ok(),
        Ok(sig) => vk.slh_verify_internal(&[&hx(t, "message")?], &sig).is_ok(),
    };
    verdict(t, accepted)
}

type Case = fn(&Value, &Value) -> R<()>;

/// Vendored files and the check of each case.
pub const FILES: [(&str, &str, Case); 8] = [
    ("ML-KEM-keyGen-FIPS203", KEM_KEYGEN, kem_keygen),
    ("ML-KEM-encapDecap-FIPS203", KEM_ENCAP, kem_encap_decap),
    ("ML-DSA-keyGen-FIPS204", DSA_KEYGEN, dsa_keygen),
    ("ML-DSA-sigGen-FIPS204", DSA_SIGGEN, dsa_siggen),
    ("ML-DSA-sigVer-FIPS204", DSA_SIGVER, dsa_sigver),
    ("SLH-DSA-keyGen-FIPS205", SLH_KEYGEN, slh_keygen),
    ("SLH-DSA-sigGen-FIPS205", SLH_SIGGEN, slh_siggen),
    ("SLH-DSA-sigVer-FIPS205", SLH_SIGVER, slh_sigver),
];

/// Runs the vendored file `name` with `json` in place of its content.
#[must_use]
pub fn run_with(name: &str, json: &str) -> Option<Suite> {
    FILES.iter().find(|f| f.0 == name).map(|f| run(f.0, json, f.2))
}

#[must_use]
pub fn run_all() -> Vec<Suite> {
    FILES.iter().map(|f| run(f.0, f.1, f.2)).collect()
}
