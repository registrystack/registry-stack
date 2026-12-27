#!/usr/bin/env bash
set -euo pipefail

recipe=$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
node_modules=${REFERENCE_EGRESS_NODE_MODULES:-$recipe/node_modules}
if [[ ! -r "$node_modules/pg/package.json" ]]; then
  printf 'Install the reference host npm dependencies before running this test.\n' >&2
  exit 1
fi
name="function-connections-$(openssl rand -hex 5)"
scratch=$(mktemp -d)
containers=()
networks=()
# The Compose run below creates every network of its own project.
remove_project() {
  local found=()
  while IFS= read -r item; do found+=("$item"); done < <(
    docker ps --all --quiet --filter "label=com.docker.compose.project=$name"
  )
  if (("${#found[@]}")); then docker rm -f "${found[@]}" >/dev/null; fi
  found=()
  while IFS= read -r item; do found+=("$item"); done < <(
    docker network ls --quiet --filter "label=com.docker.compose.project=$name"
  )
  if (("${#found[@]}")); then docker network rm "${found[@]}" >/dev/null; fi
}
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
    for container in "${containers[@]}"; do docker logs --tail 12 "$container" >&2 || true; done
  fi
  if (("${#containers[@]}")); then docker rm -f "${containers[@]}" >/dev/null; fi
  remove_project
  if (("${#networks[@]}")); then docker network rm "${networks[@]}" >/dev/null; fi
  command rm -f "$scratch/"{cert.pem,key.pem,mapping.yaml,overlay.json,application.json,credentials/ledger-db}
  command rm -f "$scratch/connection-mappings/"*.json
  for directory in "$scratch/"{connection-mappings,credentials,functions}; do
    if [[ -d "$directory" ]]; then rmdir "$directory"; fi
  done
  rmdir "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$scratch/mapping.yaml" <<'YAML'
apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1
kind: PlatformConnectionsConfig
connections:
  ledger:
    host: 10.205.14.21
    port: 5432
    database: postgres
    credentialRef: secret:file/ledger-db
  unused-tcp:
    host: 10.205.14.22
    port: 80
YAML
python3 -B "$recipe/render-connections.py" --manifest "$recipe/tests/connections-manifest.json" \
  --mapping "$scratch/mapping.yaml" --credential-directory "$scratch/credentials" \
  --mapping-directory "$scratch/connection-mappings" >"$scratch/overlay.json"
reference_compose() {
  REFERENCE_CONFIG="$scratch" REFERENCE_ARTIFACTS="$scratch" \
    REFERENCE_SESSION_DIGEST="sha256:$(printf '%064d' 0)" REGISTRY_FUNCTIONS_BUNDLE="$scratch" \
    REGISTRY_FUNCTIONS_BUNDLE_SHA256=unused \
    docker compose --env-file /dev/null --project-name "$name" \
    -f "$recipe/compose.yaml" -f "$scratch/overlay.json" "$@"
}
model=$(reference_compose config --format json)
tcp_config=$(jq -er '.services["connection-ledger"].command as $c | $c[($c | index("--config-yaml")) + 1]' <<<"$model")
tcp_image=$(jq -er '.services["connection-ledger"].image' <<<"$model")
tcp_ip=$(jq -er '.services["connection-ledger"].networks["function-egress"].ipv4_address' <<<"$model")
pg_image=$(jq -er '.services.postgres.image' <<<"$model")
proxy_image=$(jq -er '.services.egress.image' <<<"$model")
node_image=$(jq -er '.services["issuer-ready"].image' <<<"$model")

# Each relay must start as Compose runs it: Envoy parses the merged entrypoint
# and command and validates the configuration without opening a listener.
relays=0
while IFS= read -r relay; do
  invocation=()
  while IFS= read -r argument; do invocation+=("$argument"); done < <(printf '%s' "$model" |
    jq -r --arg relay "$relay" '.services[$relay] | (.entrypoint + .command)[]')
  if ! docker run --rm --network none --user 1000:1000 --entrypoint "${invocation[0]}" "$tcp_image" \
    "${invocation[@]:1}" --mode validate >/dev/null 2>&1; then
    printf 'The rendered relay %s does not start.\n' "$relay" >&2
    exit 1
  fi
  relays=$((relays + 1))
done < <(printf '%s' "$model" | jq -r '.services | keys[] | select(startswith("connection-"))')
((relays == 2))

# Compose refuses an inline config on the read-only application, so start it
# with the rendered mappings. Only its image, namespace and entrypoint change.
printf '%s' "$model" | jq -e '.services.application.read_only == true' >/dev/null
mkdir -m 0700 "$scratch/credentials"
install -m 0600 /dev/null "$scratch/credentials/ledger-db"
mkdir "$scratch/functions"
jq -n --arg image "$node_image" '{services: {application: {image: $image, network_mode: "none",
  entrypoint: ["cat", "/run/connections/functions/ledger.json", "/run/connections/functions/unused-tcp.json"]}}}' \
  >"$scratch/application.json"
started=true
mounted=$(reference_compose -f "$scratch/application.json" run --rm --no-deps --pull never application) || started=false
# Free the project's bridge before the relay proof below reuses its subnet.
remove_project
if ! "$started" || [[ "$mounted" != "$(printf '%s' "$model" |
  jq -r '.configs["connection-ledger", "connection-unused-tcp"].file' | xargs cat --)" ]]; then
  printf 'The read-only application does not start with the rendered mappings.\n' >&2
  exit 1
fi

docker network create --internal --subnet 172.30.51.0/28 \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated "$name-front" >/dev/null
networks+=("$name-front")
docker network create --internal --subnet 10.205.14.0/27 "$name-private" >/dev/null
networks+=("$name-private")

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=db.example.test \
  -addext subjectAltName=DNS:db.example.test -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1
chmod 0644 "$scratch/cert.pem"
docker create --name "$name-postgres" --network "$name-private" --ip 10.205.14.21 \
  -e POSTGRES_HOST_AUTH_METHOD=trust --tmpfs /var/lib/postgresql/data -v "$scratch:/tls:ro" \
  --entrypoint /bin/sh "$pg_image" -ec '
    cp /tls/key.pem /tls/cert.pem /tmp/
    chown postgres:postgres /tmp/key.pem /tmp/cert.pem
    chmod 0600 /tmp/key.pem
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/cert.pem -c ssl_key_file=/tmp/key.pem
  ' >/dev/null
containers+=("$name-postgres")
docker start "$name-postgres" >/dev/null
deadline=$((SECONDS + 60))
until docker exec "$name-postgres" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; do
  if ((SECONDS >= deadline)); then
    printf 'The postgres container did not become ready.\n' >&2
    exit 1
  fi
  sleep 0.5
done

docker create --name "$name-other" --network "$name-private" --ip 10.205.14.20 \
  --network-alias blocked.private.test "$node_image" node -e \
  'require("http").createServer((_, response) => response.end("another private service")).listen(80)' >/dev/null
containers+=("$name-other")
docker start "$name-other" >/dev/null

docker create --name "$name-proxy" --network "$name-front" --ip 172.30.51.2 --network-alias egress \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 13:13 --tmpfs /tmp \
  -v "$recipe/egress.conf:/run/reference/egress.conf:ro" -v "$recipe/egress.sh:/run/reference/egress.sh:ro" \
  --entrypoint /bin/bash "$proxy_image" /run/reference/egress.sh >/dev/null
containers+=("$name-proxy")
docker network connect "$name-private" "$name-proxy"
docker start "$name-proxy" >/dev/null

docker create --name "$name-tcp" --network "$name-front" --ip "$tcp_ip" --network-alias connection-ledger \
  --user 1000:1000 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint envoy "$tcp_image" --disable-hot-restart --config-yaml "$tcp_config" >/dev/null
containers+=("$name-tcp")
docker network connect "$name-private" "$name-tcp"
docker start "$name-tcp" >/dev/null
wait_for_line "$name-tcp" 'starting main dispatch loop'
wait_for_line "$name-proxy" 'Accepting HTTP Socket connections'
docker run --rm --name "$name-client" --network "$name-front" --ip 172.30.51.3 \
  --cap-drop ALL --security-opt no-new-privileges \
  -e REGISTRY_FUNCTIONS_EGRESS_PROXY=http://egress:3128 -e REGISTRY_FUNCTIONS_PRODUCTS_URL=127.0.0.1:8130 \
  -v "$recipe:/app:ro" -v "$node_modules:/node_modules:ro" -v "$scratch/cert.pem:/tls/pg-cert.pem:ro" \
  --entrypoint /bin/bash "$node_image" /app/function-node.sh /app/tests/connections-network-client.mjs
