#!/bin/sh
# Runs the qxp-vectors suites (NIST ACVP + cross-target fixture) on every
# target: native, native with portable backends, native with
# -C target-cpu=native, and WebAssembly in Node, Chromium and Firefox.
#   scripts/check-vectors.sh [native|portable|cpu-native|wasm|node|browsers]...
# Without argument it runs all of them. "wasm" builds target/vectors-pkg,
# which "node" and "browsers" use. Browsers need Playwright: QXP_PLAYWRIGHT
# points to its package directory, or "playwright" must resolve from here.
set -eu
cd "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-target}
steps=${*:-native portable cpu-native wasm node browsers}

# Crates that pick SIMD code at build or run time, forced to their
# portable code (cfg names checked in each crate's source): chacha20 0.9
# and 0.10, poly1305, polyval, aes, curve25519-dalek 4 and 5, sha2 0.11,
# keccak. sha2 0.10 only has a Cargo feature (qxp-vectors/portable).
# argon2 0.5 detects AVX2 at run time and has no switch.
portable_flags='-C target-cpu=x86-64 --cfg chacha20_force_soft --cfg chacha20_backend="soft" --cfg poly1305_force_soft --cfg polyval_force_soft --cfg aes_force_soft --cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft" --cfg keccak_backend="soft"'

for step in $steps; do
  case $step in
    native)
      cargo test --locked -p qxp-vectors --test vectors -- --nocapture
      ;;
    portable)
      RUSTFLAGS="$portable_flags" CARGO_TARGET_DIR="$target/portable" \
        cargo test --locked -p qxp-vectors --features portable --test vectors -- --nocapture
      ;;
    cpu-native)
      RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR="$target/cpu-native" \
        cargo test --locked -p qxp-vectors --test vectors -- --nocapture
      ;;
    wasm)
      want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' crates/qxp-vectors/Cargo.toml)
      have=$(wasm-bindgen --version | awk '{print $2}')
      [ "$want" = "$have" ] || { echo "wasm-bindgen-cli $have found, $want required" >&2; exit 1; }
      RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
        cargo build --locked -p qxp-vectors --lib --target wasm32-unknown-unknown --release
      wasm-bindgen --target web --out-dir "$target/vectors-pkg" "$target/wasm32-unknown-unknown/release/qxp_vectors.wasm"
      ;;
    node)
      node scripts/vectors/node.mjs "$target/vectors-pkg"
      ;;
    browsers)
      node scripts/vectors/browsers.mjs "$target/vectors-pkg"
      ;;
    *)
      echo "unknown step $step" >&2
      exit 2
      ;;
  esac
done
