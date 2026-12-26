#!/bin/sh
# First installation of a production deployment (idempotent: existing
# secrets, keys and configuration are never overwritten).
#
#   ./bootstrap.sh            after filling .env
#
# Creates under ./data:
#   secrets/pg_*                 database passwords (random, 0600)
#   planes/keys/                 the plane keys (uid 10001)
#   planes/witness/              state of the local witness (uid 10001)
#   planes/planes.toml           configuration of the one `qxp` service:
#                                one database, one role per plane
#   web/config.custom.toml       web client configuration (signed release, qxp2)
#   web/qxp2-client.json         endpoints and pinned keys published to clients
# and installs the signed web release into web/releases.
set -eu
cd "$(dirname "$0")"
[ -f .env ] || { echo "copy .env.example to .env and fill it" >&2; exit 1; }
set -a; . ./.env; set +a
: "${QXP_DOMAIN:?QXP_DOMAIN is required}" "${QXP_IMAGE:?QXP_IMAGE is required}"
[ -z "${QXP_TLS_GROUPS-}" ] || sh ./nginx/05-tls-groups.sh
# Host[:port] the browsers use; differs from QXP_DOMAIN only when nginx is
# published on another port than 443 (local test set-up).
PUBLIC_HOST=${QXP_PUBLIC_HOST:-$QXP_DOMAIN}
# docker (rootful daemon, run this script as root) or podman (rootless).
ENGINE=${CONTAINER_ENGINE:-docker}
UID_QXP=10001
umask 077
mkdir -p data/secrets data/planes/keys data/planes/witness data/web/releases data/backups

run() { "$ENGINE" run --rm --network none --user "$UID_QXP:$UID_QXP" "$@"; }
# Gives paths to the service user (uid 10001 in the containers). Rootless
# podman maps container uids to the user's subordinate range: chown inside
# its user namespace. Parent directories stay the operator's (0700), so the
# idempotence checks below keep working. Refuses loudly instead of leaving
# files the service cannot read.
own() {
  if [ "$ENGINE" = podman ] && [ "$(podman info --format '{{.Host.Security.Rootless}}')" = true ]; then
    podman unshare chown -R "$UID_QXP:$UID_QXP" "$@"
  else
    chown -R "$UID_QXP:$UID_QXP" "$@" || { echo "cannot give $* to uid $UID_QXP: run bootstrap.sh as root (Docker) or use CONTAINER_ENGINE=podman (rootless)" >&2; exit 1; }
  fi
}

# 1. Database passwords.
for name in admin guichet poste vitrine; do
  f=data/secrets/pg_$name
  [ -s "$f" ] || head -c 32 /dev/urandom | base64 | tr -d '/+=\n' > "$f"
done
# The postgres container reads its secrets as uid 70 (alpine image).
chmod 0444 data/secrets/pg_*
# SELinux hosts (Fedora, RHEL): compose mounts secrets without relabelling
# them (no `z` option for secrets); label them for containers.
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
  chcon -t container_file_t data/secrets/pg_*
fi

# 2. Plane keys: generated once (one process holds them all; each
#    plane module only loads its own).
if [ ! -f data/planes/pinned-keys.json ]; then
  own data/planes/keys
  run -v "$PWD/data/planes/keys:/k:z" "$QXP_IMAGE" qxp keygen --key-dir /k > data/planes/pinned-keys.json.tmp
  mv data/planes/pinned-keys.json.tmp data/planes/pinned-keys.json
  echo "Back up data/planes/keys offline now: losing them invalidates every client's pinned keys." >&2
fi
log_key=$(sed -n 's/.*"logKey": *"\([^"]*\)".*/\1/p' data/planes/pinned-keys.json)

# 3. Configuration of the service: the three planes' roles in the one
#    database `qxp` (deploy/production/postgres/init.sh).
pw() { cat "data/secrets/pg_$1"; }
[ -f data/planes/planes.toml ] || cat > data/planes/planes.toml <<CONF
key_dir = "/etc/qxp/keys"
witness_state_dir = "/var/lib/qxp/witness"
vitrine_url = "http://127.0.0.1:8091"
issuer = "guichet.$QXP_DOMAIN"
origin = "poste.$QXP_DOMAIN"
feed_id = 1
allowed_origins = ["https://$PUBLIC_HOST"]
vitrine_log_key = "$log_key"
guichet_db = "postgres://qxp_guichet:$(pw guichet)@postgres/qxp"
poste_db = "postgres://qxp_poste:$(pw poste)@postgres/qxp"
vitrine_db = "postgres://qxp_vitrine:$(pw vitrine)@postgres/qxp"
CONF
# Files are created 0600 (umask 077) and only then given to the service.
own data/planes/planes.toml data/planes/witness

# 4. Client configuration (endpoints, pinned public keys),
#    written by the server itself so it always matches planes.toml.
if [ ! -f data/web/qxp2-client.json ]; then
  run -v "$PWD/data/planes/planes.toml:/etc/qxp/planes.toml:ro,z" -v "$PWD/data/planes/keys:/etc/qxp/keys:ro,z" \
    "$QXP_IMAGE" qxp client-config --config /etc/qxp/planes.toml \
    --ws-base "wss://$PUBLIC_HOST" --vitrine-base "https://$PUBLIC_HOST" \
    --invite-base "https://$PUBLIC_HOST/app/#/join?invite=" > data/web/qxp2-client.json.tmp
  mv data/web/qxp2-client.json.tmp data/web/qxp2-client.json
fi

# 5. Web server configuration.
if [ ! -f data/web/config.custom.toml ]; then
  version=$(basename "${WEB_ARCHIVE:-qxchat-web-0.0.0.tar}" .tar | sed 's/^qxchat-web-//')
  cat > data/web/config.custom.toml <<CONF
[api]
publicDomain = "$PUBLIC_HOST"

[qxp2]
clientConfig = "files/qxp2-client.json"

[web]
source = "release"
version = "$version"
publicKey = "${WEB_PUBLIC_KEY:-}"
slhPublicKey = "${WEB_SLH_PUBLIC_KEY:-}"
CONF
fi
own data/web/config.custom.toml data/web/qxp2-client.json data/web/releases data/backups

# 6. Signed web release (verified by the server before installation).
if [ -n "${WEB_ARCHIVE:-}" ]; then
  dir=$(cd "$(dirname "$WEB_ARCHIVE")" && pwd)
  run \
    -e QXP_ROOT=/app -e PRODUCTION=1 \
    -v "$PWD/data/web/config.custom.toml:/app/files/config.custom.toml:ro,z" \
    -v "$PWD/data/web/releases:/app/web:z" -v "$dir:/release:ro,z" \
     "$QXP_IMAGE" qxp web install "/release/$(basename "$WEB_ARCHIVE")"
fi
echo "bootstrap done: review data/, then $ENGINE compose up -d"
