#!/usr/bin/env bash
set -euo pipefail

stage=${1:?Pass the absolute directory produced by candidate_host_inputs.py verify}
[[ "$stage" == /* ]] || {
	printf 'Pass an absolute candidate stage path.
' >&2
	exit 2
}
exec bash "$stage/source/deploy/examples/business-registration/tests/run-reference.sh" --candidate "$@"
