#!/usr/bin/env bash
set -euo pipefail

# Run against the disposable one-host cluster after the application has started.
namespace=${1:?Pass the test namespace}
release=${2:?Pass the test release}
node_container=${3:?Pass the disposable k3d server container}
busybox=${4:?Pass the pinned BusyBox image}
: "${KUBECONFIG:?Use the disposable cluster kubeconfig}"
prefix="$release-registry-stack"
target="$node_container-egress"
networks=()
target_created=false
probe_created=false

cleanup() {
  local status=$?
  if "$probe_created"; then kubectl -n "$namespace" delete pod egress-control --ignore-not-found || status=1; fi
  if "$target_created"; then docker rm -f "$target" >/dev/null || status=1; fi
  for network in "${networks[@]}"; do
    docker network disconnect "$network" "$node_container" || status=1
    docker network rm "$network" >/dev/null || status=1
  done
  exit "$status"
}
trap cleanup EXIT

add_network() {
  local network="$target-$1"
  docker network create --internal --opt com.docker.network.bridge.gateway_mode_ipv4=isolated \
    --subnet "$2" "$network" >/dev/null
  networks+=("$network")
  docker network connect "$network" "$node_container"
}

public=198.18.71.10
private=192.168.241.10
metadata=169.254.169.254
add_network public 198.18.71.0/24
add_network private 192.168.241.0/24
add_network metadata 169.254.169.0/24

# The isolated bridges have no external service. Each IP reaches the same
# HTTP listeners, and the outside IP also serves a static DNS answer.
docker create --name "$target" --network "$target-public" --ip "$public" "$busybox" sh -ec '
  printf "egress-canary\n" >/tmp/index.html
  printf "outside.egress.test 198.18.71.11\n" >/tmp/dns.conf
  dnsd -d -i "$1" -c /tmp/dns.conf
  httpd -p 443 -h /tmp
  exec httpd -f -p 80 -h /tmp
' target "$public" >/dev/null
target_created=true
docker network connect --ip "$private" "$target-private" "$target"
docker network connect --ip "$metadata" "$target-metadata" "$target"
docker start "$target" >/dev/null

kubectl -n "$namespace" run egress-control --image "$busybox" --restart=Never --override-type=strategic --overrides '{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"egress-control","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' --command -- sh -ec 'exec httpd -f -p 8080'
probe_created=true
kubectl -n "$namespace" wait --for=condition=Ready pod/egress-control --timeout=90s
kubectl -n "$namespace" rollout status "deployment/$prefix-function-egress" --timeout=90s
proxy_ip=$(kubectl -n "$namespace" get pods -l "app.kubernetes.io/instance=$release,app.kubernetes.io/component=function-egress" -o jsonpath='{.items[0].status.podIP}')
control_ip=$(kubectl -n "$namespace" get pod egress-control -o jsonpath='{.status.podIP}')
proxy_service_ip=$(kubectl -n "$namespace" get service "$prefix-function-egress" -o jsonpath='{.spec.clusterIP}')
[[ "$proxy_ip" =~ ^[0-9.]+$ && "$control_ip" =~ ^[0-9.]+$ && "$proxy_service_ip" =~ ^[0-9.]+$ ]]

# shellcheck disable=SC2016 # The probe shell reads its own positional arguments.
kubectl -n "$namespace" exec egress-control -- sh -ec '
  for address in "$1" "$2" "$3"; do
    [ "$(wget -T 5 -qO- "http://$address")" = egress-canary ]
  done
  dns_result=$(timeout 5 nslookup -type=A outside.egress.test "$1")
  printf "%s\n" "$dns_result" | grep -Eq "^Address:[[:space:]]+198\.18\.71\.11$"
  if nc -w 3 "$4" 3128 -e /bin/true; then
    printf "An unselected Pod reached the proxy on port 3128.\n" >&2
    exit 1
  fi
' probe "$public" "$private" "$metadata" "$proxy_ip"
printf 'The control Pod reached all three HTTP listeners and the outside resolver, and could not reach proxy ingress.\n'

# shellcheck disable=SC2016 # The proxy shell reads its own positional arguments.
kubectl -n "$namespace" exec "deployment/$prefix-function-egress" -c proxy -- bash -euc '
    probe() { timeout 4 bash -c '\''exec 3<>"/dev/tcp/$1/$2"'\'' probe "$1" "$2"; }
    getent ahostsv4 kubernetes.default.svc.cluster.local >/dev/null
    probe "$1" 80
    probe "$1" 443
    shift
    for target in "$@"; do
      status=0
      detail=$(LC_ALL=C probe "$target" 80 2>&1) || status=$?
      # A plugin may reject the connection or drop the packets.
      case "$status" in
      124) ;;
      1) [[ "$detail" == *"Connection refused"* ]] || { printf "%s\n" "$detail" >&2; exit 1; } ;;
      *)
        printf "Expected the proxy egress policy to refuse TCP/80 to %s, got exit %s. %s\n" "$target" "$status" "$detail" >&2
        exit 1
        ;;
      esac
    done
  ' probe "$public" "$private" "$metadata"
printf 'The proxy Pod reached permitted ports and its network policy refused private and metadata traffic.\n'

kubectl -n "$namespace" exec -i "deployment/$prefix-application" -c application -- node --input-type=module - "$public" "$private" "$metadata" "$control_ip" "$proxy_service_ip" <<'JS'
import assert from 'node:assert/strict'
import { lookup, Resolver } from 'node:dns/promises'
import http from 'node:http'
import net from 'node:net'

const [publicIp, privateIp, metadataIp, controlIp, proxyServiceIp] = process.argv.slice(2)
const proxy = new URL(process.env.REGISTRY_FUNCTIONS_EGRESS_PROXY)
const { address: proxyAddress } = await lookup(proxy.hostname, { family: 4 })
assert.equal(proxyAddress, proxyServiceIp, 'The configured resolver must resolve the proxy Service')
const outside = new Resolver({ timeout: 2000, tries: 1 })
outside.setServers([publicIp])
await assert.rejects(outside.resolve4('outside.egress.test'), error =>
  error.code === 'ETIMEOUT' || error.code === 'ECONNREFUSED',
  'The application Pod reached the outside resolver on UDP/53')
function request(destination, path, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: proxy.hostname, port: proxy.port, path, method, agent: false,
      headers: { Host: destination },
    }, async res => {
      try {
        let body = ''
        for await (const chunk of res) body += chunk
        resolve([res.statusCode, body])
      } catch (error) {
        reject(error)
      }
    })
    req.setTimeout(8000, () => req.destroy(new Error('Proxy request timed out')))
    req.on('error', reject)
    req.on('connect', (res, socket) => {
      socket.destroy()
      resolve([res.statusCode, ''])
    })
    req.end()
  })
}

assert.deepEqual(await request(publicIp, `http://${publicIp}/`), [200, 'egress-canary\n'])
assert.equal((await request(`${publicIp}:443`, `${publicIp}:443`, 'CONNECT'))[0], 200)
for (const host of [privateIp, metadataIp, controlIp, '127.0.0.1']) {
  assert.equal((await request(host, `http://${host}/`))[0], 403, host)
}
assert.equal((await request(`${publicIp}:8080`, `http://${publicIp}:8080/`))[0], 403)
assert.equal((await request(`${publicIp}:80`, `${publicIp}:80`, 'CONNECT'))[0], 403)
await new Promise((resolve, reject) => {
  const socket = net.connect(80, publicIp)
  socket.setTimeout(4000, () => {
    socket.destroy()
    resolve()
  })
  socket.once('connect', () => {
    socket.destroy()
    reject(new Error('Application Pod reached the public destination without the proxy'))
  })
  socket.once('error', error => error.code === 'ECONNREFUSED' ? resolve() : reject(error))
})
JS
printf 'The application Pod resolved the proxy Service, could not reach the outside resolver or HTTP listener directly, and received Squid refusals.\n'
