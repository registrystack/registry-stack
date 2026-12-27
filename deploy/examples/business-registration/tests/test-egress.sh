#!/usr/bin/env bash
set -euo pipefail

recipe=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
for path in egress.conf egress.sh function-node.sh egress-fetch.mjs; do
  if [[ ! -r "$recipe/$path" ]]; then
    printf 'Missing the reference egress input %s.\n' "$path" >&2
    exit 1
  fi
done
node_image=$(awk '$0 == "  issuer-ready:" { service=1 } service && $1 == "image:" { print $2; exit }' "$recipe/compose.yaml")
proxy_image=$(awk '$0 == "  egress:" { service=1 } service && $1 == "image:" { print $2; exit }' "$recipe/compose.yaml")
[[ "$node_image" == *@sha256:* ]]
[[ "$proxy_image" == *@sha256:* ]]

name="w-doors-egress-$(openssl rand -hex 5)"
scratch=$(mktemp -d)
containers=()
networks=()
# Wait until a container's log holds a line. The limit only ends a wait for a line that never comes.
wait_for_line() {
  local container=$1 line=$2 deadline=$((SECONDS + 60))
  until docker logs "$container" 2>&1 | awk -v line="$line" 'index($0, line) {found=1} END {exit !found}'; do
    if ((SECONDS >= deadline)); then
      printf 'The %s container did not become ready.\n' "${container#"$name-"}" >&2
      return 1
    fi
    sleep 0.25
  done
}
cleanup() {
  local status=$?
  if ((status != 0)); then
    for container in "${containers[@]}"; do docker logs "$container" >&2 || true; done
  fi
  if (("${#containers[@]}")); then docker rm -f "${containers[@]}" >/dev/null; fi
  if (("${#networks[@]}")); then docker network rm "${networks[@]}" >/dev/null; fi
  command rm -f "$scratch/cert.pem" "$scratch/key.pem"
  rmdir "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

network() {
  local name=$1
  shift
  docker network create --internal "$@" "$name" >/dev/null
  networks+=("$name")
}
network "$name-front" --subnet 172.30.51.0/28 --opt com.docker.network.bridge.gateway_mode_ipv4=isolated
network "$name-public" --subnet 203.0.113.0/28
network "$name-private" --subnet 10.205.14.0/27

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=public-egress.test \
  -addext subjectAltName=DNS:public-egress.test -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1
chmod 0644 "$scratch/cert.pem"
docker create --name "$name-target" --network "$name-public" --ip 203.0.113.10 \
  --network-alias public-egress.test -v "$recipe:/app:ro" -v "$scratch:/tls:ro" \
  "$node_image" node /app/tests/egress-client.mjs serve >/dev/null
containers+=("$name-target")
docker network connect --ip 10.205.14.20 --alias blocked.private.test --alias allowed.private.test \
  "$name-private" "$name-target"
docker start "$name-target" >/dev/null
wait_for_line "$name-target" ready

docker create --name "$name-relay" --network "$name-front" --ip 172.30.51.4 \
  --network-alias connection-reports -v "$recipe:/app:ro" \
  "$node_image" node /app/tests/egress-client.mjs serve-relay >/dev/null
containers+=("$name-relay")
docker start "$name-relay" >/dev/null
wait_for_line "$name-relay" ready

for mode in default allow-private; do
  destination=
  if [[ "$mode" == allow-private ]]; then destination='allowed.private.test 10.205.14.20 80'; fi
  proxy="$name-proxy-$mode"
  docker create --name "$proxy" --network "$name-front" --ip 172.30.51.2 --network-alias egress \
    --read-only --cap-drop ALL --security-opt no-new-privileges --user 13:13 --tmpfs /tmp \
    --add-host mixed.public.test:203.0.113.10 --add-host mixed.public.test:10.205.14.20 \
    -e "REGISTRY_FUNCTIONS_PRIVATE_DESTINATION=$destination" \
    -v "$recipe/egress.conf:/run/reference/egress.conf:ro" -v "$recipe/egress.sh:/run/reference/egress.sh:ro" \
    --entrypoint /bin/bash "$proxy_image" /run/reference/egress.sh >/dev/null
  containers+=("$proxy")
  docker network connect "$name-public" "$proxy"
  docker network connect "$name-private" "$proxy"
  docker start "$proxy" >/dev/null
  wait_for_line "$proxy" 'Accepting HTTP Socket connections'
  # Send absolute request targets directly so client URL handling cannot
  # reject or rewrite a target before Squid applies its policy. In the
  # allow-private mode the protocol checks must precede the private exception.
  docker run --rm -i --network "$name-front" --ip 172.30.51.3 \
    --cap-drop ALL --security-opt no-new-privileges "$node_image" node --input-type=module - "$mode" <<'JS'
import assert from 'node:assert/strict'
import { get } from 'node:http'

const targetHost = process.argv[2] === 'allow-private' ? 'allowed.private.test:80' : 'public-egress.test:80'
const refused = [
  [`cache_object://${targetHost}/test-deny`, targetHost],
  [`http://${targetHost}/squid-internal-mgr/test-deny`, targetHost],
  [`ftp://${targetHost}/test-deny`, targetHost],
  ['http://[::c000:201]/', '[::c000:201]'],
  ['http://[64:ff9b:1::c000:201]/', '[64:ff9b:1::c000:201]'],
]
const status = (path, host) => new Promise((resolve, reject) => {
  get({
    hostname: 'egress', port: 3128, path, headers: { host },
    signal: AbortSignal.timeout(3_000),
  }, response => {
    response.resume()
    resolve(response.statusCode)
  }).once('error', reject)
})
for (const [path, host] of refused) {
  assert.equal(await status(path, host), 403, path)
}
// Squid applies the IPv4 policy to both spellings of a mapped peer.
for (const [ipv4, expected] of [['203.0.113.10', 200], ['10.205.14.20', 403], ['169.254.169.254', 403]]) {
  for (const host of [ipv4, `[::ffff:${ipv4}]`]) {
    assert.equal(await status(`http://${host}/`, host), expected, host)
  }
}
JS
  docker run --rm --name "$name-client-$mode" --network "$name-front" --ip 172.30.51.3 \
    --cap-drop ALL --security-opt no-new-privileges \
    -e REGISTRY_FUNCTIONS_EGRESS_PROXY=http://egress:3128 -e REGISTRY_FUNCTIONS_PRODUCTS_URL=127.0.0.1:8130 \
    -e NODE_EXTRA_CA_CERTS=/tls/cert.pem -v "$recipe:/app:ro" -v "$scratch/cert.pem:/tls/cert.pem:ro" \
    --entrypoint /bin/bash "$node_image" /app/function-node.sh /app/tests/egress-client.mjs "$mode"
  if [[ "$mode" == default ]]; then
    docker run --rm --name "$name-client-unix" --network "$name-front" --ip 172.30.51.3 \
      --cap-drop ALL --security-opt no-new-privileges \
      -e REGISTRY_FUNCTIONS_EGRESS_PROXY=http://egress:3128 -e REGISTRY_FUNCTIONS_PRODUCTS_URL=unix:/tmp/door.sock \
      -v "$recipe:/app:ro" \
      --entrypoint /bin/bash "$node_image" /app/function-node.sh /app/tests/egress-client.mjs unix-door
  fi
  # The decision log is stdout. Squid's diagnostic log is stderr.
  if ! docker logs "$proxy" 2>/dev/null | awk '
    /egress-access-marker/ { exposed=1 }
    $2 ~ /\/200$/ && $3 == "GET" && NF == 3 { logged=1 }
    END { exit !(logged && !exposed) }
  '; then
    printf 'Expected a GET decision with no request URL in the proxy access log.\n' >&2
    exit 1
  fi
  if [[ "$mode" == default ]]; then
    docker rm -f "$proxy" >/dev/null
    containers=("$name-target" "$name-relay")
  fi
done
