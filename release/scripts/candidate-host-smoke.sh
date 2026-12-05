#!/usr/bin/env bash
set -euo pipefail

stage=${1:?Pass the absolute directory produced by candidate_host_inputs.py verify}
[[ "$stage" == /* ]] || {
	printf 'Pass an absolute candidate stage path.
' >&2
	exit 2
}
recipe="$stage/source/deploy/examples/business-registration"
# The workflow profile proves the reviewed-notice service and the source
# profile the reviewed-source service; the page profiles share the
# business-registration runner.
case "$(jq -er '.profile' "$stage/inputs.json")" in
workflow) exec bash "$recipe/tests/run-reviewed-notice.sh" --candidate "$@" ;;
source) exec bash "$recipe/tests/run-reviewed-source.sh" --candidate "$@" ;;
esac
exec bash "$recipe/tests/run-reference.sh" --candidate "$@"
