#!/bin/sh
# Checks a running deployment of this directory. Read-only except the
# backup-restore and crash steps:
#
#   ./check.sh tls            TLS 1.3, hybrid groups X25519MLKEM768 and
#                             SecP384r1MLKEM1024 negotiated, classical
#                             refused; no P-256 key in the whole trust
#                             chain (served certificates and the anchor
#                             resolved in the trust store); the leaf is
#                             ECDSA P-384 or RSA >= 3072
#   ./check.sh edge           nginx routes: public, refused and internal paths
#   ./check.sh db             one database, three schemas, three roles, isolation
#   ./check.sh no-ip          no IP address in any container log
#   ./check.sh witness        clients require >= 1 cosignature; the local
#                             witness cosigned the log head and the latest
#                             feed checkpoint, its state is on the volume
#   ./check.sh backup-restore db-backup, DESTROYS the database volume, db-restore,
#                             compares every table's rows (poste.objects is
#                             never in a backup: its content is lost); the backup
#                             private key comes from $QXP_BACKUP_KEY_CMD
#                             (e.g. 'pass show qxp/db-backup')
#   ./check.sh crash          SIGKILL the qxp process, wait until healthy again
#   ./check.sh all            tls edge db witness no-ip (non-destructive)
#
# Needs OpenSSL >= 3.5 on the host (ML-KEM groups) and curl. Exit 1 on the
# first failure.
set -eu
cd "$(dirname "$0")"
set -a; . ./.env; set +a
ENGINE=${CONTAINER_ENGINE:-docker}
PUBLIC_HOST=${QXP_PUBLIC_HOST:-$QXP_DOMAIN}
case "$PUBLIC_HOST" in *:*) PORT=${PUBLIC_HOST##*:} ;; *) PORT=443 ;; esac
# Connect to the published address; SNI and Host stay the public name.
ADDR=${QXP_CHECK_ADDR:-127.0.0.1}
CA=${QXP_CHECK_CA:-}
compose() { "$ENGINE" compose "$@"; }
fail() { echo "FAIL $*" >&2; exit 1; }
ok() { echo "ok   $*"; }

# The public-key description of one PEM certificate file, e.g.
# "RSA 3072", "EC P-384", "EC P-256".
cert_key() {
  info=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null | openssl pkey -pubin -noout -text 2>/dev/null) \
    || fail "$1: unreadable public key"
  case "$info" in
    *"NIST CURVE: P-"*) echo "EC P-${info##*NIST CURVE: P-}" ;;
    *Modulus:*) echo "RSA $(printf '%s' "$info" | sed -n 's/Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1)" ;;
    *) echo "$info" | head -1 ;;
  esac
}

tls() {
  out=$(openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1) || true
  echo "$out" | grep -q '^Negotiated TLS1.3 group: X25519MLKEM768$' || fail "X25519MLKEM768 not negotiated: $(echo "$out" | tail -5)"
  ok "TLS 1.3 negotiated group X25519MLKEM768 ($(echo "$out" | grep -m1 'Cipher is'))"
  out=$(openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_3 -groups SecP384r1MLKEM1024 </dev/null 2>&1) || true
  echo "$out" | grep -q '^Negotiated TLS1.3 group: SecP384r1MLKEM1024$' || fail "SecP384r1MLKEM1024 not negotiated: $(echo "$out" | tail -5)"
  ok "TLS 1.3 negotiated group SecP384r1MLKEM1024"
  # No P-256 key anywhere in the chain a client builds (Chrome stops
  # trusting P-256 CA keys on 15 March 2027), and the leaf is ECDSA P-384
  # or RSA >= 3072. Checking the served certificates is not enough: the
  # anchor (a root the server normally does not send) is resolved in the
  # trust store ($QXP_CHECK_CA, else the system store) and checked too.
  (
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_3 -groups X25519MLKEM768 -showcerts </dev/null 2>/dev/null \
      | awk '/-----BEGIN CERTIFICATE-----/{n++; f=1} f{print > (d "/" n ".pem")} /-----END CERTIFICATE-----/{f=0}' d="$dir"
    [ -f "$dir/1.pem" ] || fail "the server sent no certificate"
    n=0
    for f in "$dir"/*.pem; do n=$((n + 1)); done
    for f in "$dir"/*.pem; do
      key=$(cert_key "$f")
      subj=$(openssl x509 -in "$f" -noout -subject | sed 's/subject=//')
      case "$key" in
        *P-256*) fail "P-256 key in the served chain ($subj): reissue with a P-384 or RSA >= 3072 key (README, \"TLS certificates\"). An existing certbot lineage keeps its old key on renewal until forced:
  certbot renew --cert-name <name> --force-renewal --key-type ecdsa --elliptic-curve secp384r1" ;;
      esac
      ok "served certificate $(basename "$f" .pem): $key ($subj)"
    done
    leaf=$(cert_key "$dir/1.pem")
    case "$leaf" in
      "EC P-384") ;;
      RSA\ *) bits=${leaf#RSA }; [ "$bits" -ge 3072 ] || fail "leaf key $leaf, RSA < 3072: reissue (see above)" ;;
      *) fail "leaf key '$leaf', expected ECDSA P-384 or RSA >= 3072: reissue (see above)" ;;
    esac
    ok "leaf key $leaf"
    # The anchoring root: normally absent from the served chain.
    last="$dir/$n.pem"
    issuer=$(openssl x509 -in "$last" -noout -issuer | sed 's/issuer=//')
    if [ "$issuer" = "$(openssl x509 -in "$last" -noout -subject | sed 's/subject=//')" ]; then
      ok "the served chain ends at a self-signed certificate, already checked"
    else
      mkdir "$dir/store"
      if [ -n "$CA" ]; then
        cp "$CA" "$dir/store/bundle.pem"
      else
        ih=$(openssl x509 -in "$last" -noout -issuer_hash)
        for c in /etc/ssl/certs/"$ih".*; do
          [ -f "$c" ] && cp "$c" "$dir/store/bundle.pem" && break
        done
      fi
      [ -s "$dir/store/bundle.pem" ] || fail "the chain anchor ($issuer) is not in the trust store: pass QXP_CHECK_CA=<bundle holding the root>"
      # The bundle may hold several certificates: the anchor is the one
      # whose subject is the issuer of the last served certificate.
      awk '/-----BEGIN CERTIFICATE-----/{n++; f=1} f{print > (d "/s" n ".pem")} /-----END CERTIFICATE-----/{f=0}' d="$dir/store" "$dir/store/bundle.pem"
      anchor=""
      for f in "$dir/store"/s*.pem; do
        [ -f "$f" ] || continue
        [ "$(openssl x509 -in "$f" -noout -subject | sed 's/subject=//')" = "$issuer" ] && { anchor=$f; break; }
      done
      [ -n "$anchor" ] || fail "the chain anchor ($issuer) is not in the trust store: pass QXP_CHECK_CA=<bundle holding the root>"
      key=$(cert_key "$anchor")
      case "$key" in
        *P-256*) fail "the chain anchors to a P-256 root ($issuer): reissue under a root without a P-256 key (README, \"TLS certificates\")" ;;
      esac
      ok "chain anchor in the trust store: $key ($issuer)"
    fi
    # The whole path must verify against the trust store, whatever the
    # served chain looks like: a self-signed leaf or a chain whose anchor
    # no client trusts must not pass either.
    u="$dir/untrusted.pem"
    : > "$u"
    j=2
    while [ "$j" -le "$n" ]; do cat "$dir/$j.pem" >> "$u"; j=$((j + 1)); done
    v="verified"
    if [ -s "$u" ]; then
      openssl verify ${CA:+-CAfile "$CA"} -untrusted "$u" "$dir/1.pem" >/dev/null 2>&1 || v="not"
    else
      openssl verify ${CA:+-CAfile "$CA"} "$dir/1.pem" >/dev/null 2>&1 || v="not"
    fi
    [ "$v" = verified ] || fail "the served chain does not verify against the trust store: clients will reject it"
    ok "the chain verifies against the trust store"
  )
  for groups in X25519 P-256 X25519:P-256:P-384:ffdhe2048; do
    if openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_3 -groups "$groups" </dev/null >/dev/null 2>&1; then
      fail "classical-only client accepted (groups $groups)"
    fi
    ok "classical-only client refused (groups $groups)"
  done
  if openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_2 </dev/null >/dev/null 2>&1; then
    fail "TLS 1.2 accepted"
  fi
  ok "TLS 1.2 refused"
  # -reconnect tries to resume the session 5 times; nginx must refuse.
  out=$(openssl s_client -connect "$ADDR:$PORT" -servername "$QXP_DOMAIN" -tls1_3 -groups X25519MLKEM768 -reconnect </dev/null 2>&1) || true
  new=$(echo "$out" | grep -c '^New, TLSv1.3' || true)
  echo "$out" | grep -q '^Reused' && fail "a TLS session was resumed"
  [ "$new" -ge 6 ] || fail "reconnect test: $new new sessions"
  ok "no TLS resumption ($new full handshakes, 0 reused)"
}

req() { # method path -> status
  curl -s -o /dev/null -w '%{http_code}' -X "$1" ${CA:+--cacert "$CA"} \
    --resolve "${QXP_DOMAIN}:$PORT:$ADDR" "https://${QXP_DOMAIN}:$PORT$2"
}
expect() { got=$(req "$1" "$2"); [ "$got" = "$3" ] || fail "$1 $2: HTTP $got, expected $3"; ok "$1 $2 -> $3"; }

edge() {
  expect GET /status 200
  expect GET /app/ 200
  expect GET /app/runtime-config.json 200
  expect GET /v2/vitrine/head 200
  expect POST /v2/vitrine/publish 404
  expect GET /healthz 404
  expect GET /v2/guichet/healthz 404
  expect GET /v2/poste/healthz 404
  expect DELETE /app/ 403
  hsts=$(curl -sI ${CA:+--cacert "$CA"} --resolve "${QXP_DOMAIN}:$PORT:$ADDR" "https://${QXP_DOMAIN}:$PORT/app/" | tr -d '\r' | grep -i '^strict-transport-security:') || fail "no HSTS"
  ok "$hsts"
}

psql_admin() { compose exec -T postgres psql -v ON_ERROR_STOP=1 -U qxp_admin -d qxp -Atc "$1"; }

db() {
  dbs=$(psql_admin "SELECT string_agg(datname, ',' ORDER BY datname) FROM pg_database WHERE NOT datistemplate")
  [ "$dbs" = "postgres,qxp" ] || fail "databases: $dbs"
  ok "databases: $dbs"
  schemas=$(psql_admin "SELECT string_agg(nspname || '=' || pg_get_userbyid(nspowner), ',' ORDER BY nspname) FROM pg_namespace WHERE nspname IN ('guichet','poste','vitrine')")
  [ "$schemas" = "guichet=qxp_guichet,poste=qxp_poste,vitrine=qxp_vitrine" ] || fail "schemas: $schemas"
  ok "schemas and owners: $schemas"
  roles=$(psql_admin "SELECT string_agg(rolname || ':' || rolsuper::int || rolcreatedb::int || rolcreaterole::int || rolinherit::int || rolbypassrls::int, ',' ORDER BY rolname) FROM pg_roles WHERE rolname LIKE 'qxp\_%' AND rolname <> 'qxp_admin'")
  [ "$roles" = "qxp_guichet:00000,qxp_poste:00000,qxp_vitrine:00000" ] || fail "roles: $roles"
  ok "plane roles without superuser/createdb/createrole/inherit/bypassrls: $roles"
  # Each plane role is refused another plane's schema (SQLSTATE 42501).
  for pair in poste:guichet guichet:poste vitrine:guichet guichet:vitrine; do
    role=${pair%%:*}; other=${pair##*:}
    state=$(compose exec -T postgres sh -c "PGPASSWORD=\$(cat /run/secrets/pg_$role) psql -h 127.0.0.1 -U qxp_$role -d qxp -v VERBOSITY=verbose -Atc 'CREATE TABLE $other.probe (x int)' 2>&1; true" | sed -n 's/.*ERROR: *\([0-9A-Z]\{5\}\):.*/\1/p' | head -1)
    [ "$state" = 42501 ] || fail "qxp_$role on schema $other: SQLSTATE '$state', expected 42501"
    ok "qxp_$role refused on schema $other (SQLSTATE 42501)"
  done
}

get() { curl -fsS ${CA:+--cacert "$CA"} --resolve "${QXP_DOMAIN}:$PORT:$ADDR" "https://${QXP_DOMAIN}:$PORT$1"; }
json_int() { sed -n "s/.*\"$1\": *\([0-9][0-9]*\).*/\1/p"; }

witness() {
  threshold=$(get /app/runtime-config.json | tr ',' '\n' | json_int witnessThreshold)
  [ "${threshold:-0}" -ge 1 ] || fail "served client configuration: witnessThreshold '${threshold}', expected >= 1"
  ok "clients require $threshold witness cosignature(s)"
  # The local witness looks for a new log head every 5 s.
  i=0
  while :; do
    size=$(get /v2/vitrine/head | tr ',' '\n' | json_int tree_size)
    cosigned=$(get "/v2/vitrine/head?cosigned=$threshold" | tr ',' '\n' | json_int tree_size)
    [ "${cosigned:-0}" -lt "${size:-1}" ] || break
    i=$((i + 1)); [ $i -lt 15 ] || fail "log head $size, largest head cosigned by $threshold: ${cosigned:-none}"; sleep 2
  done
  ok "log head of size $size cosigned by $threshold witness(es)"
  # Every checkpoint is cosigned before it goes out.
  i=0
  until n=$(psql_admin "SELECT count(*) FROM vitrine.feed_cosignatures f JOIN (SELECT epoch, tree_size FROM poste.checkpoints ORDER BY epoch DESC, tree_size DESC LIMIT 1) c USING (epoch, tree_size)") && [ "$n" -ge 1 ]; do
    i=$((i + 1)); [ $i -lt 15 ] || fail "latest feed checkpoint has no witness cosignature"; sleep 2
  done
  ok "latest feed checkpoint cosigned ($n cosignature(s))"
  files=$(compose exec -T qxp ls /var/lib/qxp/witness | tr '\n' ' ')
  case "$files" in *local-witness-feed.json*local-witness-log.json*) ;; *) fail "witness state volume holds: $files" ;; esac
  ok "witness state on the volume: $files"
  # After restoring an older database the restored cosignatures still
  # verify, but the witness remembers more than the server now shows and
  # refuses everything new.
  state() { compose exec -T qxp cat "/var/lib/qxp/witness/local-witness-$1.json" | tr ',' '\n' | json_int "$2"; }
  seen=$(state log tree_size)
  [ "$seen" -le "$size" ] || fail "the local witness cosigned a log of size $seen, the Vitrine shows $size: restored from an older backup? see README, Witnesses"
  epoch=$(state feed epoch); seen=$(state feed tree_size)
  shown=$(psql_admin "SELECT coalesce(max(tree_size), -1) FROM poste.checkpoints WHERE epoch = $epoch")
  [ "$seen" -le "$shown" ] || fail "the local witness cosigned feed epoch $epoch up to size $seen, the Poste shows $shown: restored from an older backup? see README, Witnesses"
  ok "the server shows at least what the witness cosigned (log $size, feed epoch $epoch size $shown)"
}

# Container logs of every service: the deployment default is no logs at
# all (driver none); run with QXP_LOG_DRIVER=json-file to check what the
# services would write.
no_ip() {
  all=$(for s in postgres qxp nginx; do compose logs --no-color "$s" 2>&1; done)
  lines=$(printf '%s\n' "$all" | grep -c . || true)
  # IPv4 dotted quads; IPv6 with "::" or with four or more groups (a time
  # of day hh:mm:ss has three; Rust paths a::b are not hex-bounded).
  hits=$(printf '%s\n' "$all" | grep -E '(^|[^0-9A-Za-z_.])([0-9]{1,3}\.){3}[0-9]{1,3}([^0-9A-Za-z_.]|$)|(^|[^0-9A-Za-z_])([0-9a-fA-F]{1,4})?::([0-9a-fA-F]{1,4})?([^0-9A-Za-z_]|$)|(^|[^0-9A-Za-z_:])[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){3,7}([^0-9A-Za-z_:]|$)' || true)
  [ -z "$hits" ] || fail "IP-like strings in logs:
$hits"
  ok "no IP address in $lines log lines (postgres, qxp, nginx)"
}

counts() {
  psql_admin "SELECT string_agg(format('%s.%s=%s', schemaname, relname, n), ' ' ORDER BY schemaname, relname) FROM (
    SELECT schemaname, relname, (xpath('/row/c/text()', query_to_xml(format(
      'SELECT count(*) || '':'' || left(md5(coalesce(string_agg(t::text, E''\n'' ORDER BY t::text), '''')), 12) AS c FROM %I.%I t',
      schemaname, relname), false, true, '')))[1]::text AS n
    FROM pg_stat_user_tables WHERE schemaname IN ('guichet','poste','vitrine') AND (schemaname, relname) <> ('poste','objects')) t"
}

wait_healthy() {
  i=0
  until [ "$("$ENGINE" inspect --format '{{.State.Health.Status}}' "$(compose ps -q "$1")" 2>/dev/null)" = healthy ]; do
    i=$((i + 1)); [ $i -lt 120 ] || fail "$1 not healthy after 240 s"; sleep 2
  done
}

backup_restore() {
  : "${QXP_BACKUP_KEY_CMD:?QXP_BACKUP_KEY_CMD must print the backup private key}"
  # The service is stopped so that nothing writes between the snapshot and
  # the backup; db-backup itself also works while it runs.
  compose stop nginx qxp
  before=$(counts)
  files=$(compose run --rm --no-deps -T qxp qxp db-backup --config /etc/qxp/planes.toml --out-dir /app/backups)
  [ "$(echo "$files" | grep -c '\.qxpdbk$')" = 3 ] || fail "db-backup: $files"
  ok "db-backup wrote $(echo "$files" | tr '\n' ' ')"
  compose rm -f -s postgres
  vol=$(compose config --volumes | head -1)
  project=${COMPOSE_PROJECT_NAME:-$(basename "$PWD")}
  "$ENGINE" volume rm "${project}_$vol"
  ok "database volume ${project}_$vol destroyed"
  compose up -d postgres
  wait_healthy postgres
  for f in $files; do
    out=$(sh -c "$QXP_BACKUP_KEY_CMD" | compose run --rm --no-deps -T qxp qxp db-restore --config /etc/qxp/planes.toml --file "$f")
    echo "$out" | grep -q '^restored schema ' || fail "db-restore $f: $out"
    ok "$out"
  done
  after=$(counts)
  [ "$before" = "$after" ] || fail "tables differ:
before: $before
after:  $after"
  ok "every table but poste.objects has the same rows after restore (table=count:md5 prefix): $after"
  compose up -d
  wait_healthy qxp
  ok "qxp healthy on the restored database"
}

crash() {
  ctr=$(compose ps -q qxp)
  restarts=$("$ENGINE" inspect --format '{{.RestartCount}}' "$ctr")
  # The qxp process (not tini, PID 1) dies as on a crash; tini exits with
  # it and the restart policy brings the service back.
  compose exec -T qxp sh -c 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = qxp ] && kill -9 ${p#/proc/}; done; true'
  i=0
  until [ "$("$ENGINE" inspect --format '{{.RestartCount}}' "$ctr")" != "$restarts" ]; do
    i=$((i + 1)); [ $i -lt 60 ] || fail "qxp not restarted after SIGKILL"; sleep 1
  done
  wait_healthy qxp
  ok "qxp killed (SIGKILL) and healthy again (restart count $restarts -> $("$ENGINE" inspect --format '{{.RestartCount}}' "$ctr"))"
}

[ $# -gt 0 ] || set -- all
for step in "$@"; do
  case "$step" in
    tls) tls ;;
    edge) edge ;;
    db) db ;;
    no-ip) no_ip ;;
    backup-restore) backup_restore ;;
    crash) crash ;;
    witness) witness ;;
    all) tls; edge; db; witness; no_ip ;;
    *) fail "unknown step $step" ;;
  esac
done
