# NIST ACVP vectors (subset)

Source: the NIST ACVP-Server repository, commit
`975de31eb83d87039ec88934fdc47d8c312b892d` ("RELEASE/v1.1.0.43 including
hotfix patches", 12 Aug 2026), directory `gen-val/json-files/`, file
`internalProjection.json` of each vector set (prompt and expected results
in one file). Fetched 31 Oct 2026:

- https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files
- `https://raw.githubusercontent.com/usnistgov/ACVP-Server/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/<set>/internalProjection.json`

| Set | SHA-256 of the downloaded file |
|---|---|
| ML-KEM-keyGen-FIPS203 | d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b |
| ML-KEM-encapDecap-FIPS203 | a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f |
| ML-DSA-keyGen-FIPS204 | e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf |
| ML-DSA-sigGen-FIPS204 | 72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22 |
| ML-DSA-sigVer-FIPS204 | 47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437 |
| SLH-DSA-keyGen-FIPS205 | d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920 |
| SLH-DSA-sigGen-FIPS205 | 62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba |
| SLH-DSA-sigVer-FIPS205 | a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792 |

The full files weigh 85 MB. `select.py` keeps the parameter sets QxChat
uses (ML-KEM-768, ML-DSA-44, ML-DSA-65, SLH-DSA-SHA2-128s), drops the
pre-hash groups (HashML-DSA and HashSLH-DSA: unused, and not offered by
the crates) and keeps a few cases per group; verification groups keep one
case per failure reason. Result: 110 cases, 1.3 MB. To rebuild:

    python3 select.py <dir with the downloads named <set>.json> .

## Licence

The repository has no LICENSE file; its README
(https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/README.md,
section "License") carries the NIST software notice, reproduced in full
in `NIST-NOTICE.txt` as it requires. It ends: "The software developed by
NIST employees is not subject to copyright protection within the United
States." These files are a modified subset (selection of groups and cases,
some fields dropped), made on 31 Oct 2026. Source: National Institute of
Standards and Technology.

## What is tested, and with which API

The crates are the ones in `Cargo.lock` that qxp-core and OpenMLS call:
`ml-kem 0.3.2` (Noise, OPAQUE, and X-Wing inside the MLS HPKE through
`hpke-rs-rust-crypto`), `ml-dsa 0.1.2` (MLS signatures through
`openmls_rust_crypto`, checkpoints, witnesses) and `slh-dsa 0.2.0`
(identity keys). libcrux appears in `Cargo.lock` but no crate of the
workspace enables it (`cargo tree -i libcrux-ml-kem` prints nothing).

| Set | Direction | API |
|---|---|---|
| ML-KEM keyGen | ek and expanded dk from `d ‖ z` | `DecapsulationKey::from_seed`, `ExpandedKeyEncoding::to_expanded_bytes` |
| ML-KEM encapsulation | `c`, `k` from fixed `m` | `EncapsulationKey::encapsulate_deterministic` (feature `hazmat`) |
| ML-KEM decapsulation | `k`, including implicit rejection | `DecapsulationKey::from_expanded`, `decapsulate` |
| ML-KEM key checks | accept or refuse ek / dk | `EncapsulationKey::new`, `DecapsulationKey::from_expanded` |
| ML-DSA keyGen | pk, expanded sk from seed | `SigningKey::from_seed`, `ExpandedSigningKey::to_expanded` |
| ML-DSA sigGen | signature, external / internal / external-μ, deterministic and with fixed `rnd` | `sign_deterministic`, `sign_randomized`, `sign_internal`, `sign_mu_*` |
| ML-DSA sigVer | accept or refuse | `verify_with_context`, `verify_internal`, `verify_mu` |
| SLH-DSA keyGen | sk, pk from the three seeds | `SigningKey::slh_keygen_internal` |
| SLH-DSA sigGen | signature, external / internal, deterministic and with `addrnd` | `try_sign_with_context`, `slh_sign_internal` |
| SLH-DSA sigVer | accept or refuse (including wrong lengths) | `try_verify_with_context`, `slh_verify_internal` |

API documentation read on 31 Oct 2026 in the published sources of the
versions used then (`~/.cargo/registry/src/*/ml-kem-0.3.2/src/encapsulation_key.rs`,
`ml-dsa-0.1.1/src/signing.rs`, `slh-dsa-0.2.0-rc.5/src/signing_key.rs`);
docs.rs pages: https://docs.rs/ml-kem/0.3.2 , https://docs.rs/ml-dsa/0.1.1 ,
https://docs.rs/slh-dsa/0.2.0-rc.5 .

Not covered: the ML-KEM randomized `encapsulate` and key generation from
the OS generator (they only draw `m` or `d ‖ z` and call the functions
above), and the pre-hash variants.
