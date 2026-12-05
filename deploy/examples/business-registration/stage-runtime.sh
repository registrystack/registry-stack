#!/usr/bin/env bash
# Stage a product's serving copy from its admin inputs: the runtime file, the
# sealed package and only the secrets the serving process reads. The admin and
# migration database URLs stay in admin/. Refuses an existing serving copy.
#
#   stage-runtime.sh REFERENCE_CONFIG PRODUCT [EXTRA_SECRET...]
set -euo pipefail

config=${1:?Pass the REFERENCE_CONFIG directory}
product=${2:?Pass the product directory name, such as breg}
shift 2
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
