#!/usr/bin/env python3
"""Selects the vendored subset of the NIST ACVP-Server vectors.

Usage: select.py <dir with the downloaded internalProjection.json files,
named <vector set>.json> <output dir>

Download (commit pinned in README.md):
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/<set>/internalProjection.json

Only the parameter sets QxChat uses are kept (ML-KEM-768, ML-DSA-44,
ML-DSA-65, SLH-DSA-SHA2-128s), never the pre-hash groups (HashML-DSA,
HashSLH-DSA: unused and not implemented by the crates), and a bounded
number of cases per group; for verification groups one case per failure
reason so every rejection class stays covered.
"""
import json
import sys

SRC, OUT = sys.argv[1], sys.argv[2]

# set -> {tgId: (max cases, one per reason?, fields dropped)}
PLAN = {
    "ML-KEM-keyGen-FIPS203": {2: (10, False, [])},
    "ML-KEM-encapDecap-FIPS203": {
        2: (6, False, []),
        5: (10, False, ["ek"]),
        9: (6, False, ["ek"]),
        10: (6, False, ["dk"]),
    },
    "ML-DSA-keyGen-FIPS204": {1: (5, False, []), 2: (5, False, [])},
    "ML-DSA-sigGen-FIPS204": {
        **{tg: (2, False, ["pk"]) for tg in (1, 3, 13, 15)},
        **{tg: (1, False, ["pk"]) for tg in (7, 8, 9, 10, 19, 20, 21, 22)},
    },
    "ML-DSA-sigVer-FIPS204": {tg: (15, True, ["sk"]) for tg in (1, 3, 7, 10)},
    "SLH-DSA-keyGen-FIPS205": {1: (10, False, [])},
    "SLH-DSA-sigGen-FIPS205": {19: (2, False, ["pk"]), 31: (1, False, ["pk"]), 55: (1, False, ["pk"]), 67: (1, False, ["pk"])},
    "SLH-DSA-sigVer-FIPS205": {19: (14, True, ["sk", "additionalRandomness"]), 31: (4, True, ["sk", "additionalRandomness"])},
}
PARAMS = {"ML-KEM-768", "ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHA2-128s"}

for name, groups in PLAN.items():
    src = json.load(open(f"{SRC}/{name}.json"))
    out = {k: v for k, v in src.items() if k != "testGroups"}
    out["testGroups"] = []
    for g in src["testGroups"]:
        if g["tgId"] not in groups:
            continue
        assert g["parameterSet"] in PARAMS and g.get("preHash") != "preHash", (name, g["tgId"])
        limit, per_reason, drop = groups[g["tgId"]]
        tests, reasons = [], set()
        for t in g["tests"]:
            if per_reason:
                if t["reason"] in reasons:
                    continue
                reasons.add(t["reason"])
            tests.append({k: v for k, v in t.items() if k not in drop and k != "deferred"})
            if len(tests) == limit:
                break
        out["testGroups"].append({**{k: v for k, v in g.items() if k != "tests"}, "tests": tests})
    assert len(out["testGroups"]) == len(groups), name
    with open(f"{OUT}/{name}.json", "w") as f:
        json.dump(out, f, separators=(",", ":"))
        f.write("\n")
