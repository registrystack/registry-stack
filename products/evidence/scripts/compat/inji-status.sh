#!/usr/bin/env bash
set -euo pipefail

if [[ ${EVIDENCE_WALLET_COMPAT:-} != 1 ]]; then
  printf 'Set EVIDENCE_WALLET_COMPAT=1 to run the Inji and walt.id status checks.\n' >&2
  exit 2
fi
for tool in curl jq openssl sha256sum tar unzip; do
  command -v "$tool" >/dev/null || {
    printf '%s is required\n' "$tool" >&2
    exit 1
  }
done

script_dir=$(dirname "$(realpath "$0")")
INJI_STATUS_HOME=$(mktemp -d "${TMPDIR:-/tmp}/inji-status.XXXXXX")
export INJI_STATUS_HOME
cd "$INJI_STATUS_HOME"

# Inji Mobile v1.0.0-rc.1 and the five packages used by this test, at the
# exact versions and integrity hashes in the wallet's lock file. No hooks.
revision=1bd8e369ed5b39f7ed9bd03f161cd76ccaf15388
curl -fsSL "https://codeload.github.com/mosip/inji-wallet/tar.gz/$revision" -o mobile.tar.gz
printf '%s  mobile.tar.gz\n' b60fe9c6e72c87a8e29bab5d2ac8046d69188a638e647de0a87602ed6e9bcf96 | sha256sum -c -
mkdir mobile jars
tar -xzf mobile.tar.gz -C mobile --strip-components=1
for package in typescript xstate base64url jwt-decode @noble/hashes; do
  path="node_modules/$package"
  url=$(jq -er --arg path "$path" '.packages[$path].resolved' mobile/package-lock.json)
  integrity=$(jq -er --arg path "$path" '.packages[$path].integrity' mobile/package-lock.json)
  curl -fsSL "$url" -o package.tgz
  if [[ "sha512-$(openssl dgst -sha512 -binary package.tgz | openssl base64 -A)" != "$integrity" ]]; then
    printf 'Integrity mismatch for %s\n' "$package" >&2
    exit 1
  fi
  mkdir -p "$path"
  tar -xzf package.tgz -C "$path" --strip-components=1
done

# Use the Android archive the release imports and its SD-JWT dependencies.
while read -r digest path; do
  file="jars/${path##*/}"
  curl -fsSL "https://repo.maven.apache.org/maven2/$path" -o "$file"
  printf '%s  %s\n' "$digest" "$file" | sha256sum --quiet -c -
done <"$script_dir/inji-status/maven.sha256"
unzip -p jars/vcverifier-aar-1.10.0.aar classes.jar >jars/classes.jar
exec "$script_dir/waltid-status.sh"
