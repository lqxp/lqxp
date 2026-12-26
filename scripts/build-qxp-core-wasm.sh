#!/bin/sh
# Builds the qxp.2 client for the browser (the web worker runs the
# same Rust code as native clients) into OUT_DIR (default:
# crates/qxp-core-wasm/pkg). Requires the wasm32-unknown-unknown target,
# wasm-bindgen-cli at exactly the version pinned in crates/qxp-core-wasm and
# binaryen's wasm-opt at exactly WASM_OPT_VERSION (the npm package
# `binaryen@132.0.0`, which runs under Node and so gives the same bytes on
# every machine): the same versions give the same bytes.
set -eu
# The workspace root: one lock file, one target directory.
cd "$(dirname "$0")/.."
OUT_DIR="${1:-crates/qxp-core-wasm/pkg}"
want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' crates/qxp-core-wasm/Cargo.toml)
have=$(wasm-bindgen --version | awk '{print $2}')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen-cli $have found, $want required" >&2
  exit 1
fi
# The official Linux binary, not one that `cargo install` compiled: the same version built with
# other dependencies writes other bytes. Elsewhere, or for a trial, QXP_WASM_ANY_BINDGEN=1.
WASM_BINDGEN_SHA256=fb59da714982a04273e9e4b09a85e523e5dd04de35b1a4a8b1641785ee7a71cf
have=$(sha256sum "$(command -v wasm-bindgen)" | cut -d' ' -f1)
if [ "$have" != "$WASM_BINDGEN_SHA256" ] && [ -z "${QXP_WASM_ANY_BINDGEN:-}" ]; then
  echo "wasm-bindgen is not the official x86_64-unknown-linux-musl binary of release $want: not reproducible" >&2
  exit 1
fi
WASM_OPT_VERSION=132
have=$(wasm-opt --version | awk '{print $3}')
if [ "$have" != "$WASM_OPT_VERSION" ]; then
  echo "wasm-opt $have found, $WASM_OPT_VERSION required" >&2
  exit 1
fi
# Reproducible paths in the binary; rustc applies the last prefix that matches.
# With the rust-src component, panic messages of the standard library carry the
# local toolchain path: put back the name they have without it.
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
std_src=$(rustc --print sysroot)/lib/rustlib/src/rust
export RUSTFLAGS="--cfg getrandom_backend=\"wasm_js\" --remap-path-prefix=$HOME=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/build/.cargo --remap-path-prefix=$std_src=/rustc/$commit --remap-path-prefix=$(pwd)=/src"
# Skip the build when its inputs did not change since the last build into
# OUT_DIR and the files there still match their sums: every tracked or new
# file under crates/, the manifests, this script, the tools and the flags.
# QXP_WASM_FORCE=1 rebuilds anyway; outside a git checkout it always builds.
stamp_file=target/wasm-inputs/$(printf '%s' "$(cd "$OUT_DIR" 2>/dev/null && pwd || echo "$OUT_DIR")" | sha256sum | cut -c1-16)
stamp=
if git rev-parse --git-dir >/dev/null 2>&1; then
  stamp=$({ rustc -V; echo "$want $WASM_OPT_VERSION $RUSTFLAGS"
    git ls-files -co --exclude-standard -z Cargo.toml Cargo.lock crates scripts/build-qxp-core-wasm.sh | xargs -0 sha256sum
  } | sha256sum | cut -d' ' -f1)
fi
if [ -n "$stamp" ] && [ -z "${QXP_WASM_FORCE:-}" ] && [ "$(cat "$stamp_file" 2>/dev/null)" = "$stamp" ] \
  && ( cd "$OUT_DIR" && sha256sum -c --quiet SHA256SUMS ) 2>/dev/null; then
  echo "inputs unchanged since the last build into $OUT_DIR: kept"
  cat "$OUT_DIR/SHA256SUMS"
  exit 0
fi
cargo build --locked -p qxp-core-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-dir "$OUT_DIR" target/wasm32-unknown-unknown/release/qxp_core_wasm.wasm
# -O3, not -Oz: the same size after brotli and no slower on the hot paths
# (MLS encrypt/decrypt, ML-DSA verify). The features are those rustc enables
# by default for wasm32-unknown-unknown, so wasm-opt adds no others.
wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-reference-types --enable-multivalue \
  "$OUT_DIR/qxp_core_wasm_bg.wasm" -o "$OUT_DIR/qxp_core_wasm_bg.wasm"
# A path of this machine left in the binary means other bytes elsewhere.
if grep -aqF -e "$HOME/" -e "$(pwd)/" -e /rustlib/src/rust/ "$OUT_DIR/qxp_core_wasm_bg.wasm"; then
  echo "a path of this machine is in qxp_core_wasm_bg.wasm: not reproducible" >&2
  exit 1
fi
# Every boundary type of qxp_core::model has its generated TypeScript twin.
types=$(sed -n '/^pub const BOUNDARY_TYPES/,/^];/p' crates/qxp-core/src/model/mod.rs | sed -n 's/^ *"\([A-Za-z]*\)",$/\1/p')
[ -n "$types" ] || { echo "no boundary types found" >&2; exit 1; }
for t in $types; do
  grep -Eq "^export (type|interface) $t\b" "$OUT_DIR/qxp_core_wasm.d.ts" || { echo "no TypeScript for $t" >&2; exit 1; }
done
# Two types of one name merge into a third that is neither.
twice=$(grep -oE '^export (interface|type|enum|class) [A-Za-z0-9]+' "$OUT_DIR/qxp_core_wasm.d.ts" | awk '{print $3}' | sort | uniq -d)
[ -z "$twice" ] || { echo "declared twice in the TypeScript: $twice" >&2; exit 1; }
echo "TypeScript declarations: $(echo "$types" | wc -l) boundary types in $OUT_DIR/qxp_core_wasm.d.ts"
( cd "$OUT_DIR" && sha256sum qxp_core_wasm_bg.wasm qxp_core_wasm.js qxp_core_wasm.d.ts > SHA256SUMS )
cat "$OUT_DIR/SHA256SUMS"
if [ -n "$stamp" ]; then mkdir -p "$(dirname "$stamp_file")" && echo "$stamp" > "$stamp_file"; fi
