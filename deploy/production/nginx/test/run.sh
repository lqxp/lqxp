#!/bin/sh
# Browsers against the real nginx files of this directory: the page and the
# WebSocket must open, over a hybrid ML-KEM group, also after a cut.
#
#   PLAYWRIGHT=<node_modules/playwright-core> [BROWSERS=<ms-playwright dir>] ./run.sh
#
# Everything runs in one podman pod without a network: nginx as compose.yml
# mounts it, and browsers.mjs, which also stands in for `qxp` and for its name
# server. BROWSERS defaults to the browsers of the image; Firefox 150 or older
# (Playwright 1.56) is the one that needs `http2 off`.
# The one line added to the configuration logs the key exchange group.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
nginx=${NGINX_DIR:-$(dirname "$here")}
: "${PLAYWRIGHT:?folder of playwright-core}"
IMAGE=${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.66.1-noble}
NGINX_IMAGE=${NGINX_IMAGE:-mirror.gcr.io/library/nginx:1.30-alpine}
pod=qxp-browsers-$$
tmp=$(mktemp -d)
trap 'podman pod rm -f -t 1 $pod >/dev/null 2>&1; rm -rf "$tmp"' EXIT
mkdir "$tmp/tls" "$tmp/log"
chmod 777 "$tmp/log"
echo "nameserver 127.0.0.1" > "$tmp/resolv.conf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2 -subj /CN=test-ca \
  -keyout "$tmp/ca.key" -out "$tmp/tls/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=chat.test \
  -keyout "$tmp/tls/privkey.pem" -out "$tmp/leaf.csr" 2>/dev/null
printf 'subjectAltName=DNS:chat.test\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$tmp/ext"
openssl x509 -req -in "$tmp/leaf.csr" -CA "$tmp/tls/ca.pem" -CAkey "$tmp/ca.key" -days 2 \
  -extfile "$tmp/ext" -out "$tmp/tls/fullchain.pem" 2>/dev/null
cat > "$tmp/99-log.sh" <<'LOG'
#!/bin/sh
set -eu
echo 'log_format groups "$ssl_curve $server_protocol $status $request_uri";' > /etc/nginx/conf.d/00-log.conf
awk '/server_tokens off;/ { n++; print; getline; sub(/access_log off;/, "access_log /log/access groups;"); if (!/groups/) exit 1 } { print } END { if (n != 1) exit 1 }' \
  /etc/nginx/conf.d/qxp.conf > /tmp/qxp.conf
cat /tmp/qxp.conf > /etc/nginx/conf.d/qxp.conf
LOG
chmod 755 "$tmp/99-log.sh"
groups=$(sed -n 's/.*QXP_TLS_GROUPS:-\(.*\)}$/\1/p' "$nginx/../compose.yml")
# The parts a later version of this directory adds.
set --
if [ -f "$nginx/qxp.conf.stream-template" ]; then
  set -- --tmpfs /run/qxp -v "$nginx/qxp.conf.stream-template:/etc/nginx/templates/qxp.conf.stream-template:ro"
fi
if [ -f "$nginx/05-tls-groups.sh" ]; then
  set -- "$@" -v "$nginx/05-tls-groups.sh:/docker-entrypoint.d/05-tls-groups.sh:ro"
fi
podman pod create --name $pod --network none --add-host chat.test:127.0.0.1 >/dev/null
# First, for its name server: nginx asks for `qxp` as it starts.
podman run -d --pod $pod --name $pod-browsers --memory 2200m --shm-size 256m --security-opt label=disable \
  -v "$here:/test:ro" -v "$tmp/tls:/tls:ro" -v "$tmp/log:/log:ro" \
  -v "$(realpath "$PLAYWRIGHT"):/node_modules/playwright-core:ro" ${BROWSERS:+-v "$BROWSERS:/ms-playwright:ro"} \
  "$IMAGE" node /test/browsers.mjs >/dev/null
until podman logs $pod-browsers 2>&1 | grep -q "^ready"; do
  [ "$(podman inspect -f '{{.State.Running}}' $pod-browsers)" = true ] || { podman logs $pod-browsers; exit 1; }
  sleep 0.5
done
podman run -d --pod $pod --name $pod-nginx --memory 300m --security-opt label=disable \
  -e QXP_DOMAIN=chat.test -e QXP_PUBLIC_HOST=chat.test -e "QXP_TLS_GROUPS=$groups" -e NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
  -v "$nginx/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$nginx/empty.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$nginx/qxp.conf.template:/etc/nginx/templates/qxp.conf.template:ro" \
  -v "$tmp/99-log.sh:/docker-entrypoint.d/99-log.sh:ro" -v "$tmp/tls:/etc/nginx/tls:ro" -v "$tmp/log:/log" -v "$tmp/resolv.conf:/etc/resolv.conf:ro" "$@" \
  "$NGINX_IMAGE" >/dev/null
podman logs -f $pod-browsers
r=$(podman wait $pod-browsers)
[ "$r" = 0 ] || podman logs $pod-nginx 2>&1 | tail -5
exit "$r"
