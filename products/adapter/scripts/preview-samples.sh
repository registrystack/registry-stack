#!/usr/bin/env bash
set -euo pipefail

# Every top-level sample gets the same expectation check, including a new
# sample added to the directory after the original model was reviewed.
adapterctl_bin="${1:?expected the adapterctl binary}"
model="${2:?expected a model file}"
directory="${3:?expected a preview directory}"
shift 3

if [[ -n "${REGISTRY_CARGO_RUNTIME_LIBRARY_PATH:-}" ]]; then
  export DYLD_FALLBACK_LIBRARY_PATH="${REGISTRY_CARGO_RUNTIME_LIBRARY_PATH}"
fi

shopt -s nullglob dotglob
inputs=()
for sample in "$directory"/*; do
  if [[ -f "$sample" && "${sample##*/}" != expected.yaml ]]; then
    inputs+=(--input "$sample")
  fi
done
if [[ "${#inputs[@]}" -eq 0 ]]; then
  printf 'The preview directory has no sample files.\n' >&2
  exit 2
fi

exec "$adapterctl_bin" mapping preview "$model" "${inputs[@]}" "$@"
