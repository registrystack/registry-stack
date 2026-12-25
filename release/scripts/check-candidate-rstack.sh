#!/usr/bin/env bash
# Check that a built rstack accepts a signed release and refuses a changed one.
#
# Usage: check-candidate-rstack.sh PROGRAM
#
# Installs v0.60.0 with its own installer and lets PROGRAM preview the update to
# v0.61.0. Then it changes one character of the signed list, and PROGRAM must
# refuse. The lists, signatures and manifests come from the test fixtures.
# This script runs also with the Bash 3.2 of macOS.
set -euo pipefail

if [[ "$#" -ne 1 || ! -x "$1" ]]; then
	printf 'usage: check-candidate-rstack.sh PROGRAM\n' >&2
	exit 2
fi
program="$1"
from=v0.60.0
to=v0.61.0

case "$(uname -s):$(uname -m)" in
Linux:x86_64) launcher="rstack-${from}-linux-amd64" ;;
Linux:aarch64) launcher="rstack-${from}-linux-arm64" ;;
Darwin:arm64) launcher="rstack-${from}-macos-arm64.tar.gz" ;;
*)
	printf 'No rstack is published for this platform.\n' >&2
	exit 2
	;;
esac
installer="rstack-${from}-install.sh"

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fixtures="${script_dir}/../../crates/registry-rstack/tests/fixtures/publisher"
work="$(mktemp -d "${TMPDIR:-/tmp}/check-candidate-rstack.XXXXXXXX")"
trap 'rm -r -- "${work}"' EXIT
mkdir "${work}/${from}" "${work}/${to}"
cp "${fixtures}/${from}/"* "${work}/${from}/"
cp "${fixtures}/${to}/"* "${work}/${to}/"

for name in "${installer}" "${launcher}"; do
	curl --fail --silent --show-error --location --proto '=https' \
		--proto-redir '=https' --retry 5 --retry-all-errors --max-time 120 \
		--output "${work}/${from}/${name}" \
		"https://github.com/registrystack/registry-stack/releases/download/${from}/${name}"
	(
		cd "${work}/${from}"
		awk -v name="${name}" '$2 == name' SHA256SUMS | shasum -a 256 -c -
	)
done
bash "${work}/${from}/${installer}" --asset-dir "${work}/${from}" \
	--bin-dir "${work}/bin" --install-root "${work}/lib"

# Sets answer and status.
preview() {
	status=0
	answer="$("${program}" --bin-dir "${work}/bin" --install-root "${work}/lib" \
		--asset-dir "${work}/${to}" update --dry-run --release "${to}" 2>&1)" ||
		status=$?
	printf '%s\n' "${answer}"
}

preview
if [[ "${status}" -ne 0 || "${answer}" != *"Publisher: checked"* ]]; then
	printf 'This rstack does not confirm the signed %s.\n' "${to}" >&2
	exit 1
fi

list="${work}/${to}/SHA256SUMS"
first="$(head -c 1 "${list}")"
changed=0
if [[ "${first}" == 0 ]]; then
	changed=1
fi
{
	printf '%s' "${changed}"
	tail -c +2 "${fixtures}/${to}/SHA256SUMS"
} >"${list}"

preview
if [[ "${status}" -ne 3 || "${answer}" != *"cannot confirm who published ${to}"* ]]; then
	printf 'This rstack does not refuse a changed %s.\n' "${to}" >&2
	exit 1
fi
printf 'This rstack accepts the signed %s and refuses a changed %s.\n' "${to}" "${to}"
