#!/usr/bin/env bash
# Starts the one QxChat service: the three planes and the
# web client in one process. QXP_PLANES_CONFIG: the planes configuration
# (planes.toml, see deploy/production/bootstrap.sh); the web client
# configuration is read from files/ under the repository root.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${QXP_BIN:-$ROOT_DIR/target/release/qxp}"
CONFIG="${QXP_PLANES_CONFIG:?QXP_PLANES_CONFIG must point to planes.toml}"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "qxp binary not found or not executable: $BIN_PATH" >&2
  echo "Build it first with: cargo build --release -p qxp-planes --bin qxp" >&2
  exit 1
fi

cd "$ROOT_DIR"
exec "$BIN_PATH" serve --config "$CONFIG" --web "$@"
