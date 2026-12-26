#!/bin/sh
# No client IP address is ever used for limits, identification
# or logs. Fails when Rust code outside tests reads a client
# address: axum ConnectInfo, peer/remote addresses of accepted sockets,
# forwarding headers.
set -eu
cd "$(dirname "$0")/.."
hits=$(grep -rnE 'ConnectInfo<|\.peer_addr\(|remote_addr|[Xx]-[Ff]orwarded-[Ff]or|x-real-ip|"forwarded"' \
  --include='*.rs' crates | grep -v '/tests/' | grep -vE '^[^:]+:[0-9]+:\s*//' || true)
if [ -n "$hits" ]; then
  echo "client address use found:" >&2
  echo "$hits" >&2
  exit 1
fi
# Pons sees every member address (it routes UDP): its code writes no log
# line at all, and qxp's log filter silences its WebRTC stack.
logs=$(grep -rnE '(tracing|log)::|\b(e?println|e?print|dbg|info|debug|warn|error|trace)!' crates/qxp-pons/src || true)
if [ -n "$logs" ]; then
  echo "log statement in the media relay:" >&2
  echo "$logs" >&2
  exit 1
fi
echo "no client address use in crates/"
