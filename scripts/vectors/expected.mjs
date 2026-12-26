// Case counts every target must report (same numbers as
// crates/qxp-vectors/tests/vectors.rs).
export const EXPECTED = {
  "ML-KEM-keyGen-FIPS203": 10,
  "ML-KEM-encapDecap-FIPS203": 28,
  "ML-DSA-keyGen-FIPS204": 10,
  "ML-DSA-sigGen-FIPS204": 16,
  "ML-DSA-sigVer-FIPS204": 20,
  "SLH-DSA-keyGen-FIPS205": 10,
  "SLH-DSA-sigGen-FIPS205": 5,
  "SLH-DSA-sigVer-FIPS205": 11,
  "cross-target-fixture": 435,
};

// Prints the report of one target and returns the number of problems.
export function checkReport(label, report) {
  let problems = 0;
  const seen = new Set();
  for (const s of report.suites) {
    seen.add(s.name);
    const want = EXPECTED[s.name];
    const ok = s.failures.length === 0 && s.passed === want;
    console.log(`${label} ${s.name}: ${s.passed} passed, ${s.failures.length} failed${ok ? "" : ` (expected ${want} passed)`}`);
    for (const f of s.failures) console.log(`${label}   FAIL ${f}`);
    if (!ok) problems += 1;
  }
  for (const name of Object.keys(EXPECTED)) {
    if (!seen.has(name)) {
      console.log(`${label} ${name}: missing from the report`);
      problems += 1;
    }
  }
  return problems;
}
