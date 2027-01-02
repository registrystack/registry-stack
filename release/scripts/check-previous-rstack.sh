#!/usr/bin/env bash
# Ask the rstack of a signed release, and the one before it, whether they accept
# the release.
#
# Usage: check-previous-rstack.sh TAG DIRECTORY
#
# DIRECTORY holds SHA256SUMS of TAG, its Sigstore bundle, the release manifest,
# the installer and the rstack for Linux amd64. BREAK_REASON is the reason in
# publisher_check_break of the release manifest, or empty.
#
# The new release must install itself, and nothing excuses a failure there. The
# previous rstack must accept TAG except across a new installation boundary.
# BREAK_REASON excuses only a refusal of its
# publisher check, or an installer of the previous release that stops.
#
# Writes accepted, refused or new-installation to GITHUB_OUTPUT and exits 0 when the
# release can go on. Exits 75 when GitHub did not answer, so that nobody could
# ask the previous rstack.
set -euo pipefail

if [[ "$#" -ne 2 || ! "$1" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
	printf 'usage: check-previous-rstack.sh vX.Y.Z DIRECTORY\n' >&2
	exit 2
fi
tag="$1"
target="[${BASH_REMATCH[1]},${BASH_REMATCH[2]},${BASH_REMATCH[3]}]"
directory="$2"
reason="${BREAK_REASON:-}"
: "${COSIGN_VERSION:?}" "${COSIGN_LINUX_AMD64_SHA256:?}"

repository=registrystack/registry-stack
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
trusted_root="${script_dir}/../../crates/registry-rstack/sigstore/trusted_root.json"

work="$(mktemp -d "${TMPDIR:-/tmp}/check-previous-rstack.XXXXXXXX")"
trap 'rm -r -- "${work}"' EXIT
mkdir "${work}/release"

# The new release cannot be installed, so it must not become public.
broken() {
	cat <<EOF
::error title=rstack ${tag} cannot install ${tag}::$1
Nobody could install this release, so no reason in the release manifest helps.
This run stops before public images, npm, PyPI and the release page.
See "The check of the previous rstack fails" in release/OPERATIONS.md.
EOF
	exit 1
}

# GitHub did not answer, so the previous rstack was not asked.
outside() {
	cat <<EOF
::error title=The check did not run::$1
This says nothing about ${tag}. The files that this run signed stay as they are.
When GitHub answers again, start this job and the jobs after it:
  gh run rerun ${GITHUB_RUN_ID:-RUN_ID} --repo ${repository} --failed
or use "Re-run failed jobs" on the page of this run. Jobs that passed do not run again.
EOF
	exit 75
}

# The previous release is not what it should be, so it cannot be asked.
unusable() {
	cat <<EOF
::error title=The previous release cannot be used::$1
This says nothing about ${tag}, but do not go on before you know the cause.
See "The check of the previous rstack fails" in release/OPERATIONS.md.
EOF
	exit 1
}

go_on() {
	if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
		printf 'answer=%s\n' "$1" >>"${GITHUB_OUTPUT}"
	fi
	exit 0
}

# try OUTPUT COMMAND...
# Three times, because GitHub sometimes fails for a moment.
try() {
	local output="$1" count
	shift
	for count in 1 2 3; do
		if timeout 45 "$@" >"${output}"; then
			return 0
		fi
		[[ "${count}" -eq 3 ]] || sleep 5
	done
	return 1
}

# names VERSION
# The files that an installation with --asset-dir reads, except for the list
# and its bundle.
names() {
	printf '%s\n' "rstack-$1-install.sh" "rstack-$1-linux-amd64" \
		"registry-stack-$1-release-manifest.json"
}

# is_listed DIRECTORY NAME
is_listed() {
	(
		cd "$1"
		awk -v name="$2" '$2 == name' SHA256SUMS | sha256sum --check --strict
	)
}

# Authenticate the checksum list independently of the code it names.
verify_list() {
	"${cosign}" verify-blob "$1/SHA256SUMS" \
		--bundle "$1/$2" \
		--trusted-root "${trusted_root}" \
		--certificate-identity "https://github.com/${repository}/.github/workflows/release.yml@refs/heads/main" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com
}

bundle="registry-stack-${tag}-SHA256SUMS.sigstore.json"
[[ -s "${directory}/${bundle}" ]] || broken "${bundle} is missing or empty."
cosign="${work}/cosign"
try "${cosign}" curl -sSfL \
	"https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" ||
	outside "GitHub did not deliver cosign ${COSIGN_VERSION}."
printf '%s  %s\n' "${COSIGN_LINUX_AMD64_SHA256}" "${cosign}" | sha256sum --check --strict || {
	echo "::error title=Unexpected verifier checksum::cosign ${COSIGN_VERSION} does not have the checksum that the workflow names."
	exit 1
}
chmod 0755 "${cosign}"
verify_list "${directory}" "${bundle}" ||
	broken "cosign does not confirm the signature of ${tag}."
for name in $(names "${tag}"); do
	is_listed "${directory}" "${name}" || broken "${name} does not match the signed SHA256SUMS."
done
bash "${directory}/rstack-${tag}-install.sh" --asset-dir "${directory}" \
	--bin-dir "${work}/new-bin" --install-root "${work}/new-lib" ||
	broken "Its installer stopped. The answer is above."
status=0
# doctor also looks for another rstack in PATH.
answer="$(PATH="${work}/new-bin:${PATH}" "${work}/new-bin/rstack" \
	--bin-dir "${work}/new-bin" --install-root "${work}/new-lib" --format json doctor)" || status=$?
printf '%s\n' "${answer}"
if [[ "${status}" -ne 0 ]] || ! jq -es --arg tag "${tag}" \
	'length == 1 and .[0].publisher == "checked" and .[0].release == $tag' <<<"${answer}" >/dev/null; then
	broken "Its rstack does not say that it checked the publisher of ${tag}."
fi

try "${work}/releases.json" gh api --paginate "repos/${repository}/releases?per_page=100" ||
	outside "GitHub did not list the releases."
previous="$(jq -rs --argjson target "${target}" '
	[.[][]
		| select(.draft == false and .prerelease == false)
		| .tag_name
		| capture("^v(?<major>0|[1-9][0-9]*)\\.(?<minor>0|[1-9][0-9]*)\\.(?<patch>0|[1-9][0-9]*)$")
		| [.major, .minor, .patch]
		| map(tonumber)
		| select(. < $target)]
	| max // empty
	| "v" + (map(tostring) | join("."))
' "${work}/releases.json")"
[[ -n "${previous}" ]] || outside "GitHub lists no stable release below ${tag}."

bundle="registry-stack-${previous}-SHA256SUMS.sigstore.json"
patterns=()
for name in SHA256SUMS "${bundle}" $(names "${previous}"); do
	patterns+=(--pattern "${name}")
done
try /dev/null gh release download "${previous}" --repo "${repository}" \
	--dir "${work}/release" --clobber "${patterns[@]}" ||
	outside "GitHub did not deliver the files of ${previous}."
verify_list "${work}/release" "${bundle}" ||
	unusable "cosign does not confirm the signature of ${previous}.
Either its published files changed, or the trust root in
crates/registry-rstack/sigstore/ is too old for this signature."
for name in $(names "${previous}"); do
	is_listed "${work}/release" "${name}" ||
		unusable "${name} does not match the signed SHA256SUMS."
done

# The files of both releases are the signed ones. So what follows is the opinion
# of the previous release, and not the result of a damaged file.
# A tagged draft may never be published. Compare the last stable release
# with the installation boundary even when the candidate is a later patch.
floor=v0.64.0
if [[ "$tag" == v0.63.* ]]; then
	floor=v0.63.0
fi
crosses_floor="$(jq -nr --arg previous "${previous}" --argjson target "${target}" --arg floor "${floor}" '
	def version: ltrimstr("v") | split(".") | map(tonumber);
	($previous | version) < ($floor | version) and $target >= ($floor | version)
')"
if [[ "${crosses_floor}" == true ]]; then
	jq -e --arg floor "${floor}" '.components.oldest_release_to_update_from == $floor' \
		"${directory}/registry-stack-${tag}-release-manifest.json" >/dev/null ||
		broken "The release manifest must require a new installation."
fi
excusable=0
if bash "${work}/release/rstack-${previous}-install.sh" --asset-dir "${work}/release" \
	--bin-dir "${work}/bin" --install-root "${work}/lib"; then
	status=0
	answer="$("${work}/bin/rstack" --bin-dir "${work}/bin" --install-root "${work}/lib" \
		--asset-dir "${directory}" update --dry-run --release "${tag}" 2>&1)" || status=$?
	printf '%s\n' "${answer}"
	if [[ "${crosses_floor}" == true ]]; then
		expected_status=1
		expected="rstack: ${tag} cannot replace the installed ${previous}. The oldest release you can update from is ${floor}. Nothing was changed. Keep ${previous} for its data. For a new installation, use new databases and run the installer with separate directories. Use bash rstack-${tag}-install.sh --install-root DIR --bin-dir DIR."
		if [[ "$floor" == v0.63.0 ]]; then
			# v0.62.0 did not know the field yet.
			expected_status=3
			# shellcheck disable=SC2016
			expected='rstack: cannot parse release manifest: unknown field `oldest_release_to_update_from`, expected one of `schema_version`, `release`, `launcher`, `components`'
		fi
		if [[ "${status}" -ne "${expected_status}" || "${answer}" != "${expected}" ]]; then
			printf '::error title=Unexpected update result::Expected rstack %s to refuse %s because of oldest_release_to_update_from. Check the signed manifest.\n' "${previous}" "${tag}"
			exit 1
		fi
		go_on new-installation
	fi
	if [[ "${status}" -eq 0 ]]; then
		if [[ -n "${reason}" ]]; then
			printf '::warning title=The announced refusal does not happen::'
			printf 'Take publisher_check_break out of the release manifest, and the reason out of the notes.\n'
		fi
		printf 'rstack %s accepts %s.\n' "${previous}" "${tag}"
		go_on accepted
	fi
	title="rstack ${previous} refuses ${tag}"
	# These are the words of the previous release, not of this source. If rstack
	# changes them, keep the old ones here until a release with the changed ones
	# is the previous release.
	if [[ "${status}" -eq 3 && ("${answer}" == *"cannot confirm who published ${tag}"* ||
		"${answer}" == *"${tag} is signed, but not by the job"*) ]]; then
		excusable=1
	fi
else
	[[ "${crosses_floor}" != true ]] || unusable "The installer of ${previous} stopped before the update check."
	title="The installer of ${previous} stops"
	excusable=1
fi

if [[ -n "${reason}" && "${excusable}" -eq 1 ]]; then
	printf '::warning title=%s::The release manifest announces it: %s\n' "${title}" "${reason}"
	go_on refused
fi
if [[ -n "${reason}" ]]; then
	printf 'The announced reason does not excuse this, because it is no refusal of the publisher check.\n'
fi
cat <<EOF
::error title=${title}::People with ${previous} cannot update to ${tag}.
The answer is above. Another try gives the same answer.
This run stops before public images, npm, PyPI and the release page.
See "The check of the previous rstack fails" in release/OPERATIONS.md.
EOF
exit 1
