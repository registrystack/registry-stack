#!/usr/bin/env bash
# manual-test: By design: it checks a prototype image, and needs a built Linux registry-compact.
set -euo pipefail

here="$(dirname "$(realpath "$0")")"
preview="$(realpath "$here/../../products/platform/examples/service-previews/permit-review")"
status=0
message="$(bash "$here/build.sh" "$preview" 2>&1)" || status=$?
if [[ "$status" != 2 || "$message" != 'Expected a regular Linux executable' ]]; then
	printf 'The build must reject a directory before starting Docker\n' >&2
	exit 1
fi
image="$(bash "$here/build.sh" "${1:?pass the absolute path to the Linux registry-compact executable}")"

metadata="$(docker image inspect --format '{{.Config.User}} {{json .Config.Entrypoint}} {{json .Config.Cmd}}' "$image")"
if [[ "$metadata" != '65532:65532 ["/usr/local/bin/service-runtime"] null' ]]; then
	printf 'Unexpected image user, entrypoint or defaults\n' >&2
	exit 1
fi

expect_refusal() {
	local reason="$1" output status=0
	shift
	output="$(docker run --rm --pull=never --network=none --read-only \
		--cap-drop=ALL --security-opt=no-new-privileges \
		--mount "type=bind,src=$preview,dst=/service,readonly" \
		"$image" "$@" 2>&1)" || status=$?
	if [[ "$status" != 1 || "$output" != "registry-compact stopped: $reason"* ]]; then
		printf 'Expected the host to refuse startup (%s), got status %s\n' "$reason" "$status" >&2
		exit 1
	fi
}

expect_refusal 'expected service.yaml'
for product in breg casework; do
	# The public preview has no prepared runtimes. Each process must ask for its own.
	expect_refusal "$product: cannot read its runtime.yaml" --development /service/service.yaml --external-functions --only "$product"
done
expect_refusal 'product is not declared or selected' --development /service/service.yaml --external-functions --only evidence
docker image inspect --format 'Passed for {{.Id}} ({{.Os}}/{{.Architecture}}, {{.Size}} bytes)' "$image"
