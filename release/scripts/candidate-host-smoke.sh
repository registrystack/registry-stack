#!/usr/bin/env bash
set -euo pipefail

stage=${1:?Pass the absolute directory produced by candidate_host_inputs.py verify}
[[ "$stage" == /* ]] || {
	printf 'Pass an absolute candidate stage path.
' >&2
	exit 2
}
recipe="$stage/source/deploy/examples/business-registration"
# The page profiles share the business-registration runner.
case "$(jq -er '.profile' "$stage/inputs.json")" in
source) exec bash "$recipe/tests/run-reviewed-source.sh" --candidate "$@" ;;
esac
exec bash "$recipe/tests/run-reference.sh" --candidate "$@"
