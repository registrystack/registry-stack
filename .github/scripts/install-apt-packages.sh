#!/usr/bin/env bash
# Install packages on a hosted Ubuntu runner from the Ubuntu archive alone.
#
# The runner image lists other archives too, and `apt-get update` fails when any
# one of them does. A job must not depend on an archive it installs nothing from.
# --postgresql adds the PostgreSQL project's archive for a server version that
# Ubuntu does not carry.
set -euo pipefail

usage='Usage: install-apt-packages.sh [--postgresql] PACKAGE...'
postgresql=false
if [[ ${1-} == --postgresql ]]; then
  postgresql=true
  shift
fi
if (($# == 0)) || [[ $1 == -* ]]; then
  printf '%s\n' "$usage" >&2
  exit 2
fi

ubuntu=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$ubuntu" ]]; then
  printf 'Missing Ubuntu package sources at %s\n' "$ubuntu" >&2
  exit 1
fi

# Use another Ubuntu mirror if the runner's Azure mirror cannot resolve.
mirrors=/etc/apt/apt-mirrors.txt
if [[ -f "$mirrors" ]] && ! timeout 10 getent ahosts azure.archive.ubuntu.com >/dev/null; then
  mirror="$(bash "$(dirname "${BASH_SOURCE[0]}")/select-ubuntu-archive.sh")"
  printf '%s\n' "$mirror" | sudo tee "$mirrors" >/dev/null
fi

sources="$(mktemp -d)"
trap 'rm -r -- "$sources"' EXIT
chmod 0755 "$sources"
cp "$ubuntu" "$sources/ubuntu.sources"
if [[ "$postgresql" == true ]]; then
  # The runner image carries postgresql-common, which ships this key.
  key=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
  if [[ ! -s "$key" ]]; then
    printf 'Missing the PostgreSQL archive key at %s\n' "$key" >&2
    exit 1
  fi
  codename="$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)"
  cat >"$sources/pgdg.sources" <<EOF
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: ${codename}-pgdg
Components: main
Signed-By: $key
EOF
fi
chmod 0644 "$sources"/*

options=(
  -o Dir::Etc::sourcelist=/dev/null
  -o "Dir::Etc::sourceparts=$sources"
  -o APT::Update::Error-Mode=any
  -o APT::Get::List-Cleanup=false
  -o Acquire::Retries=3
)
sudo apt-get "${options[@]}" update
sudo env DEBIAN_FRONTEND=noninteractive apt-get "${options[@]}" \
  install --yes --no-install-recommends "$@"
