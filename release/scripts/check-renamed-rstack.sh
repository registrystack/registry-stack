#!/usr/bin/env bash
# Internal to check-previous-rstack.sh, which authenticates both asset directories.
# Use only a disposable installation. Never select a user's existing generation.
set -euo pipefail
previous="$1"
tag="$2"
old="$3"
new="$4"
[[ "${previous}" == v0.62.* && "${tag}" == v0.63.0 ]]
work="$(mktemp -d "${TMPDIR:-/tmp}/check-renamed-rstack.XXXXXXXX")"
trap 'rm -r -- "${work}"' EXIT
trap 'echo "::error title=Populated rstack upgrade failed::Check the v0.62 to v0.63 transition at line ${LINENO}." >&2' ERR
bin="${work}/bin"
root="${work}/lib"
export PATH="${bin}:${PATH}"
launcher=("${bin}/rstack" --bin-dir "${bin}" --install-root "${root}")
target=("${launcher[@]}" --asset-dir "${new}")

snapshot() {
	readlink "${root}/current" && sha256sum "${root}/current/selection.json"
}

doctor() {
	"${launcher[@]}" --format json doctor |
		jq -ces --arg release "$1" --arg components "$2" --arg publisher "${3:-}" \
			--arg generation "$(readlink "${root}/current")" \
			'select(length == 1) | .[0] | select(.status == "ok" and .release == $release and
			("generations/" + .generation) == $generation and .components == ($components | split(" ")) and
			($publisher == "" or .publisher == $publisher)) | {release, generation, components, publisher}'
}

plan() {
	local before
	before="$(snapshot)"
	"${target[@]}" --format json update --dry-run --release "${tag}" |
		jq -ces --arg current "$1" --arg tag "${tag}" --arg components "$2" \
			'select(length == 1) | .[0] | select(.current_release == $current and .target_release == $tag and
			.dryRun == true and .activated == false and .components == ($components | split(" ")) and
			($current != $tag or (.download_bytes == 0 and .publisher == "checked")))'
	[[ "$(snapshot)" == "${before}" ]]
}

bash "${old}/rstack-${previous}-install.sh" --asset-dir "${old}" \
	--bin-dir "${bin}" --install-root "${root}" scheduling messaging render manifest
doctor "${previous}" "manifest messaging render scheduling"
before="$(snapshot)"
status=0
answer="$("${target[@]}" update --dry-run --release "${tag}" 2>&1)" || status=$?
printf '%s\n' "${answer}"
if [[ "${status}" != 1 || "${answer}" != 'rstack: unknown component messaging' || "$(snapshot)" != "${before}" ]]; then
	echo '::error title=Populated rstack upgrade failed::Expected an unchanged selection and a retired name refusal.' >&2
	exit 1
fi

"${launcher[@]}" --asset-dir "${old}" uninstall scheduling messaging render
doctor "${previous}" manifest
plan "${previous}" manifest
"${target[@]}" update --release "${tag}"
doctor "${tag}" manifest
"${target[@]}" install booking notifications document-generation
selected="booking document-generation manifest notifications"
doctor "${tag}" "${selected}" checked
"${launcher[@]}" --format json components list |
	jq -es --arg version "${tag#v}" --arg components "${selected}" \
		'length == 1 and ([.[0].components[] | select(.installed)] |
		(map(.name) | sort) == ($components | split(" ")) and all(.version == $version))' >/dev/null
plan "${tag}" "${selected}"
