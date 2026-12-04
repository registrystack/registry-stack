#!/usr/bin/env bash
set -euo pipefail

stage=${1:?Pass the absolute directory produced by candidate_host_inputs.py verify}
[[ "$stage" == /* ]] || {
	printf 'Pass an absolute candidate stage path.
' >&2
	exit 2
}
recipe="$stage/source/deploy/examples/business-registration"
# The workflow profile proves the reviewed-notice service; the page profiles
# share the business-registration runner.
if [[ "$(jq -er '.profile' "$stage/inputs.json")" == workflow ]]; then
	exec bash "$recipe/tests/run-reviewed-notice.sh" --candidate "$@"
fi
exec bash "$recipe/tests/run-reference.sh" --candidate "$@"
