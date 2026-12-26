//! Native run of every suite: the NIST ACVP vectors and the committed
//! cross-target fixture. The same suites run in WebAssembly under Node,
//! Chromium and Firefox (scripts/check-vectors.sh).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qxp_vectors::{acvp, fixture, Suite};

fn assert_suite(s: &Suite, cases: usize) {
    println!("{}: {} passed, {} failed", s.name, s.passed, s.failures.len());
    for f in &s.failures {
        println!("  FAIL {f}");
    }
    assert!(s.failures.is_empty(), "{}: {} failure(s), first: {}", s.name, s.failures.len(), s.failures[0]);
    assert_eq!(s.passed, cases, "{}: case count", s.name);
}

/// Cases per vendored ACVP file (data/acvp/select.py).
const ACVP_CASES: [(&str, usize); 8] = [
    ("ML-KEM-keyGen-FIPS203", 10),
    ("ML-KEM-encapDecap-FIPS203", 28),
    ("ML-DSA-keyGen-FIPS204", 10),
    ("ML-DSA-sigGen-FIPS204", 16),
    ("ML-DSA-sigVer-FIPS204", 20),
    ("SLH-DSA-keyGen-FIPS205", 10),
    ("SLH-DSA-sigGen-FIPS205", 5),
    ("SLH-DSA-sigVer-FIPS205", 11),
];

#[test]
fn nist_acvp_vectors() {
    let suites = acvp::run_all();
    assert_eq!(suites.len(), ACVP_CASES.len());
    for (s, (name, n)) in suites.iter().zip(ACVP_CASES) {
        assert_eq!(s.name, name);
        assert_suite(s, n);
    }
}

#[test]
fn cross_target_fixture() {
    assert_suite(&fixture::check(fixture::COMMITTED), 443);
}

/// A changed or missing committed output is reported with the vector name.
#[test]
fn fixture_mismatch_names_the_vector() {
    let mut file: serde_json::Value = serde_json::from_str(fixture::COMMITTED).unwrap();
    let v = file["outputs"]["kdf.sha256.empty"].as_str().unwrap().replace('e', "f");
    file["outputs"]["kdf.sha256.empty"] = v.into();
    file["outputs"]["merkle.roots"] = "00".into();
    file["outputs"].as_object_mut().unwrap().remove("wire.varint");
    let s = fixture::check(&file.to_string());
    assert_eq!(s.failures.len(), 3, "{:?}", s.failures);
    assert!(s.failures.iter().any(|f| f.starts_with("kdf.sha256.empty: got e3b0")));
    assert!(s.failures.iter().any(|f| f.starts_with("merkle.roots: got 6f76")));
    assert!(s.failures.iter().any(|f| f.starts_with("wire.varint: computed but not in the fixture")));
}

/// A wrong expected value in each kind of ACVP case is reported: the
/// runner compares outputs, not only that the calls succeed.
#[test]
fn acvp_runner_reports_wrong_answers() {
    let tamper = |name: &str, field: &str| -> Suite {
        let (_, json, _) = acvp::FILES.iter().find(|f| f.0 == name).unwrap();
        let mut file: serde_json::Value = serde_json::from_str(json).unwrap();
        // One case is enough and keeps the SLH-DSA signing time down.
        let mut group = file["testGroups"][0].clone();
        group["tests"] = serde_json::json!([group["tests"][0]]);
        file["testGroups"] = serde_json::json!([group]);
        let t = &mut file["testGroups"][0]["tests"][0];
        t[field] = match &t[field] {
            serde_json::Value::Bool(b) => (!b).into(),
            serde_json::Value::String(h) => format!("{}{}", if h.starts_with('0') { "1" } else { "0" }, &h[1..]).into(),
            other => panic!("{name}.{field}: {other}"),
        };
        acvp::run_with(name, &file.to_string()).unwrap()
    };
    for (name, field) in [
        ("ML-KEM-keyGen-FIPS203", "ek"),
        ("ML-KEM-keyGen-FIPS203", "dk"),
        ("ML-KEM-encapDecap-FIPS203", "c"),
        ("ML-KEM-encapDecap-FIPS203", "k"),
        ("ML-DSA-keyGen-FIPS204", "pk"),
        ("ML-DSA-sigGen-FIPS204", "signature"),
        ("ML-DSA-sigVer-FIPS204", "testPassed"),
        ("SLH-DSA-keyGen-FIPS205", "pk"),
        ("SLH-DSA-sigGen-FIPS205", "signature"),
        ("SLH-DSA-sigVer-FIPS205", "testPassed"),
    ] {
        let s = tamper(name, field);
        assert_eq!(s.failures.len(), 1, "{name}.{field}: {:?}", s.failures);
        assert!(s.failures[0].starts_with("tg"), "{}", s.failures[0]);
    }
}
