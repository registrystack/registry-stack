#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"
checker="${script_dir}/check-release-image-oci-labels.py"
image_builder="${script_dir}/build-release-image.sh"
layout_comparator="${script_dir}/compare-release-image-layouts.py"
images=(evidence evidence-oid4vci evidence-oid4vp discovery registry-document-generation breg breg-mcp breg-review casework booking notifications adapter documents registry-session registry-service-runtime registry-service-tools registry-compact)
# The stateful product images carry their operator tool beside the runtime.
operator_tools=(evidencectl bregctl caseworkctl bookingctl notificationsctl adapterctl documentsctl)
sample_dockerfile="${repo_root}/release/docker/Dockerfile.evidence"

source_label="https://github.com/registrystack/registry-stack"
revision_label="0123456789abcdef0123456789abcdef01234567"
wrong_revision_label="89abcdef0123456789abcdef0123456789abcdef"
version_label="v0.0.0-oci-label-smoke"
source_date_epoch=0

tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/registry-stack-oci-labels.XXXXXX")"
smoke_builder="registry-stack-release-smoke-$$-${RANDOM}"
buildkit_image="ghcr.io/registrystack/buildkit:v0.31.2@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
trap 'docker buildx rm --force "${smoke_builder}" >/dev/null 2>&1 || true; rm -rf -- "${tmp_root}"' EXIT

context_dir="${tmp_root}/context"
mkdir -p \
  "${context_dir}/dist/image-bin" \
  "${context_dir}/release/scripts"
true_binary=/bin/true
if [[ ! -x "${true_binary}" ]]; then
  true_binary="$(type -P true)"
fi
operator_tool_stand_ins=()
for binary in "${images[@]}" "${operator_tools[@]}"; do
  cp "${true_binary}" "${context_dir}/dist/image-bin/${binary}"
done
for tool in "${operator_tools[@]}"; do
  operator_tool_stand_ins+=("${context_dir}/dist/image-bin/${tool}")
done
cp "${repo_root}/LICENSE" "${context_dir}/LICENSE"
cp "${repo_root}/THIRD_PARTY_NOTICES" "${context_dir}/THIRD_PARTY_NOTICES"
cp \
  "${repo_root}/release/scripts/install-runtime-packages.sh" \
  "${context_dir}/release/scripts/install-runtime-packages.sh"

docker buildx create \
  --name "${smoke_builder}" \
  --driver docker-container \
  --driver-opt "image=${buildkit_image}" \
  --bootstrap >/dev/null

build_layout() {
  local name="$1"
  local layout="$2"
  local revision="$3"
  local version="$4"
  local metadata="${layout}.metadata.json"

  RELEASE_IMAGE_CONTEXT="${context_dir}" \
    RELEASE_IMAGE_NO_CACHE=true \
    RELEASE_IMAGE_OCI_LAYOUT="${layout}" \
    RELEASE_BUILDX_BUILDER="${smoke_builder}" \
    "${image_builder}" \
      "${name}" \
      "example.invalid/${name}:oci-label-smoke" \
      "${source_label}" \
      "${revision}" \
      "${version}" \
      "${metadata}" >&2
}

build_negative_layout() {
  local dockerfile="$1"
  local layout="$2"
  local revision="$3"
  local version="${4-}"
  local -a label_args=(
    --label "org.opencontainers.image.source=${source_label}"
    --label "org.opencontainers.image.revision=${revision}"
  )
  if [[ -n "${version}" ]]; then
    label_args+=(--label "org.opencontainers.image.version=${version}")
  fi

  docker buildx build \
    --builder "${smoke_builder}" \
    --platform linux/amd64 \
    --file "${dockerfile}" \
    --provenance=false \
    --no-cache \
    --build-arg "SOURCE_DATE_EPOCH=${source_date_epoch}" \
    "${label_args[@]}" \
    --output "type=oci,dest=${layout},tar=false,rewrite-timestamp=true,compatibility-version=20" \
    "${context_dir}"
}

expect_failure() {
  local description="$1"
  shift
  if "$@"; then
    printf 'error: %s unexpectedly passed\n' "${description}" >&2
    return 1
  fi
}

# Check the standard recipe as well as the original optional image.
standard_layout="$tmp_root/correct-registry-service-runtime-standard"
build_layout registry-service-runtime "$standard_layout-first" "$revision_label" "0.64.0"
build_layout registry-service-runtime "$standard_layout-second" "$revision_label" "0.64.0"
python3 "$checker" "oci-layout://$standard_layout-first" \
  --source "$source_label" --revision "$revision_label" --version "0.64.0"
python3 "$layout_comparator" "$standard_layout-first" "$standard_layout-second"

for image in "${images[@]}"; do
  image_version="$version_label"
  if [[ "$image" == registry-service-tools ]]; then image_version="0.64.0"; fi
  first_layout="${tmp_root}/correct-${image}-first"
  second_layout="${tmp_root}/correct-${image}-second"
  touch -t 200001010101 \
    "${context_dir}/dist/image-bin/${image}" \
    "${operator_tool_stand_ins[@]}" \
    "${context_dir}/LICENSE" \
    "${context_dir}/THIRD_PARTY_NOTICES"
  build_layout "${image}" "${first_layout}" "${revision_label}" "${image_version}"
  python3 "${checker}" "oci-layout://${first_layout}" \
    --source "${source_label}" \
    --revision "${revision_label}" \
    --version "${image_version}"

  # Source mtimes and uncached RUN timestamps must not affect release-owned
  # layers. The exporter also normalizes inherited layers to the fixed epoch.
  touch -t 203001010101 \
    "${context_dir}/dist/image-bin/${image}" \
    "${operator_tool_stand_ins[@]}" \
    "${context_dir}/LICENSE" \
    "${context_dir}/THIRD_PARTY_NOTICES"
  build_layout "${image}" "${second_layout}" "${revision_label}" "${image_version}"
  python3 "${layout_comparator}" "${first_layout}" "${second_layout}"
done

correct_layout="${tmp_root}/correct-evidence-first"
missing_version_layout="${tmp_root}/missing-version"
wrong_revision_layout="${tmp_root}/wrong-revision"

expect_failure "lower-case image config template" \
  python3 "${checker}" "oci-layout://${correct_layout}" \
    --source "${source_label}" \
    --revision "${revision_label}" \
    --version "${version_label}" \
    --format-template '{{json .Image.config}}'

build_negative_layout "${sample_dockerfile}" "${missing_version_layout}" "${revision_label}"
expect_failure "image missing the version label" \
  python3 "${checker}" "oci-layout://${missing_version_layout}" \
    --source "${source_label}" \
    --revision "${revision_label}" \
    --version "${version_label}"

build_negative_layout "${sample_dockerfile}" "${wrong_revision_layout}" \
  "${wrong_revision_label}" "${version_label}"
expect_failure "image with the wrong revision label" \
  python3 "${checker}" "oci-layout://${wrong_revision_layout}" \
    --source "${source_label}" \
    --revision "${revision_label}" \
    --version "${version_label}"
python3 "${layout_comparator}" "${correct_layout}" "${wrong_revision_layout}" \
  --rootfs-only

printf 'release image OCI label smoke checks passed\n'
