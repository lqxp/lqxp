#!/bin/sh
# Refuses to start with a key exchange group that has no ML-KEM: a browser
# that takes it loses the post-quantum protection without a word. Run by
# bootstrap.sh, and by the nginx image before the web front starts. Port 5349
# (calls of browsers) has its own fixed list and is not concerned.
set -euf
[ -n "${QXP_TLS_GROUPS-}" ] || { echo "QXP_TLS_GROUPS is empty" >&2; exit 1; }
IFS=:
for group in $QXP_TLS_GROUPS; do
  case "$group" in
    X25519MLKEM768 | SecP256r1MLKEM768 | SecP384r1MLKEM1024) ;;
    *)
      echo "QXP_TLS_GROUPS: '$group' refused, only X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are post-quantum hybrids" >&2
      exit 1 ;;
  esac
done
