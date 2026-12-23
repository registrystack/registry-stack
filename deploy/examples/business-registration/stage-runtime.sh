#!/usr/bin/env bash
# Stage a product's serving copy from its admin inputs: the runtime file, the
# sealed package and only the secrets the serving process reads. The admin and
# migration database URLs stay in admin/. Refuses an existing serving copy.
#
#   stage-runtime.sh REFERENCE_CONFIG PRODUCT [EXTRA_SECRET...]
#
# With --workspace, stage what the shared-process host reads beside those
# copies: service.yaml and the projects it names, each copied from the source
# that was packaged. PATH is where the copy goes, relative to the workspace.
#
#   stage-runtime.sh REFERENCE_CONFIG --workspace PATH=SOURCE...
set -euo pipefail

config=${1:?Pass the REFERENCE_CONFIG directory}
product=${2:?Pass the product directory name, such as breg}
shift 2
if [[ "$product" == --workspace ]]; then
  workspace="$config/compact/workspace"
  if [[ -e "$workspace" || -L "$workspace" ]]; then
    printf 'The workspace %s already exists. Move it aside first.\n' "$workspace" >&2
    exit 1
  fi
  : "${1:?Pass at least one PATH=SOURCE entry}"
  for entry in "$@"; do
    if [[ ! "$entry" =~ ^[^/=][^=]*=. || "/${entry%%=*}/" == */../* || ! -e "${entry#*=}" ]]; then
      printf 'Pass PATH=SOURCE, with PATH inside the workspace and SOURCE existing: %s\n' "$entry" >&2
      exit 1
    fi
  done
  umask 077
  for entry in "$@"; do
    target="$workspace/${entry%%=*}"
    # Not `install -d`: GNU ignores the umask and leaves directories readable.
    mkdir -p -- "$(dirname -- "$target")"
    cp -R -- "${entry#*=}" "$target"
  done
  exit 0
fi
admin="$config/$product/admin"
runtime="$config/$product/runtime"
if [[ -e "$runtime/runtime.yaml" || -e "$runtime/package" || -e "$runtime/secrets" ]]; then
  printf 'The serving copy %s already exists. Move it aside first.\n' "$runtime" >&2
  exit 1
fi
umask 077
install -d "$runtime/secrets"
cp -R "$admin/package" "$runtime/package"
install -m 0600 "$admin/runtime.yaml" "$runtime/"
for name in runtime-database-url database-ca audit-key "$@"; do
  install -m 0600 "$admin/secrets/$name" "$runtime/secrets/"
done
