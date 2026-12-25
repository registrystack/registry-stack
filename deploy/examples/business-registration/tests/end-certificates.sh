#!/usr/bin/env bash
# Give the CA and the certificates of an instance dates in the past, as if
# nobody had renewed them. Keys, names, extensions, owners and modes stay. With
# a Compose project, the two signing certificates in its issuer volume end too.
#
#   end-certificates.sh REFERENCE_CONFIG REFERENCE_CA [PROJECT]
# shellcheck disable=SC2024 # The copies belong to the caller.
set -euo pipefail
config=${1:?Pass REFERENCE_CONFIG}
ca=${2:?Pass REFERENCE_CA}/reference-ca
project=${3:-}
umask 077
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

# `openssl ca` takes the dates in every version, `openssl x509` only since 3.4.
touch "$work/index"
cat >"$work/ca.conf" <<CONF
[ca]
default_ca = past
[past]
database = $work/index
new_certs_dir = $work
rand_serial = yes
default_md = sha256
unique_subject = no
copy_extensions = copyall
policy = any
[any]
commonName = supplied
CONF
# past CERTIFICATE KEY ISSUER...: print the certificate with the dates in the past.
past() {
  openssl x509 -x509toreq -copy_extensions copyall -in "$1" -signkey "$2" -out "$work/csr"
  openssl ca -batch -notext -config "$work/ca.conf" -startdate 20260101000000Z -enddate 20260131000000Z \
    -in "$work/csr" -keyfile "$ca.key" -out "$work/past" "${@:3}"
}
{
  past "$ca.pem" "$ca.key" -selfsign
  cp "$ca.pem" "$work/live.pem"
  cat "$work/past" >"$ca.pem"
  sudo find "$config" -type f \( -name database-ca -o -name '*-ca.pem' \) ! -path '*/connection-credentials/*' -print0 >"$work/copies"
  while IFS= read -r -d '' file; do
    if sudo cmp -s "$file" "$work/live.pem"; then sudo cp "$ca.pem" "$file"; fi
  done <"$work/copies"
  for leaf in app-tls/app issuer-tls/issuer postgres/server; do
    sudo cat "$config/$leaf.crt" >"$work/crt"
    sudo cat "$config/$leaf.key" >"$work/key"
    past "$work/crt" "$work/key" -cert "$ca.pem"
    sudo cp "$work/past" "$config/$leaf.crt"
  done
} 2>"$work/log" || {
  cat "$work/log" >&2
  exit 1
}
[[ -n "$project" ]] || exit 0
image=$(sed -n 's/^ *image: \(ghcr\.io\/thunder-id\/thunderid:.*\)$/\1/p' "$(dirname -- "${BASH_SOURCE[0]}")/../compose.yaml" | sort -u)
docker run --rm --network none --volume "${project}_issuer-certs:/certs" --entrypoint sh "$image" -ec '
  for name in signing ecdsa-signing; do
    openssl x509 -in "/certs/$name.cert" -signkey "/certs/$name.key" \
      -not_before 20260101000000Z -not_after 20260131000000Z -out "/tmp/$name"
    cat "/tmp/$name" >"/certs/$name.cert"
  done'
