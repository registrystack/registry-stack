#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"

if [[ $# -ne 6 ]]; then
  echo "usage: $0 <image-name> <image-ref> <source-label> <revision-label> <version-label> <metadata-file>" >&2
  exit 2
fi

name="$1"
image="$2"
source_label="$3"
revision_label="$4"
version_label="$5"
metadata_file="$6"
source_date_epoch=0
default_buildkit_image="ghcr.io/registrystack/buildkit:v0.31.2@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
default_buildkit_repo_digest="ghcr.io/registrystack/buildkit@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
release_buildkit_image="${default_buildkit_image}"
release_buildx_builder="${RELEASE_BUILDX_BUILDER:-}"
release_image_context="${RELEASE_IMAGE_CONTEXT:-${repo_root}}"
created_builder=false

case "${name}" in
  registry-service-runtime | registry-service-tools)
    if [[ -z "${RELEASE_IMAGE_OCI_LAYOUT:-}" ]]; then
      printf '%s requires a local RELEASE_IMAGE_OCI_LAYOUT\n' "$name" >&2
      exit 2
    fi
    # A registry cache export can upload the same layers as an image push.
    if [[ -n "${RELEASE_IMAGE_CACHE_TO:-}" ]]; then
      printf 'unset RELEASE_IMAGE_CACHE_TO for the local service runtime build\n' >&2
      exit 2
    fi
    binary="${release_image_context}/dist/image-bin/${name}"
    if [[ ! -f "${binary}" || -L "${binary}" || ! -s "${binary}" || ! -x "${binary}" ]]; then
      printf 'expected a regular executable at dist/image-bin/%s\n' "${name}" >&2
      exit 2
    fi
    for notice in LICENSE THIRD_PARTY_NOTICES; do
      if [[ ! -f "${release_image_context}/${notice}" || -L "${release_image_context}/${notice}" ]] ||
        ! cmp -s -- "${repo_root}/${notice}" "${release_image_context}/${notice}"; then
        printf 'service runtime context does not match release source: %s\n' "${notice}" >&2
        exit 2
      fi
    done
    dockerfile="${repo_root}/release/docker/Dockerfile.${name}"
    if [[ "${RELEASE_IMAGE_PLATFORM-linux/amd64}" != linux/amd64 ]]; then
      echo "service images require native Linux amd64" >&2
      exit 2
    fi
    version_label_base="${version_label#v}"
    standard="$(python3 "$script_dir/release_roster.py" standard-service-images "${version_label_base%%-*}")"
    if [[ "$name" == registry-service-tools && "$standard" != true ]]; then
      echo "tools image predates the standard roster" >&2
      exit 2
    fi
    if [[ "$name" == registry-service-runtime && "$standard" == true ]]; then
      dockerfile+="-standard"
    fi
    ;;
  functions-host)
    functions_source="deploy/examples/business-registration"
    dockerfile="${repo_root}/${functions_source}/Dockerfile"
    ;;
  discovery | evidence | evidence-oid4vci | evidence-oid4vp | registry-document-generation | breg | breg-mcp | breg-review | casework | booking | notifications | adapter | documents | registry-session | registry-compact)
    dockerfile="${repo_root}/release/docker/Dockerfile.${name}"
    ;;
  *)
    echo "unsupported release image: ${name}" >&2
    exit 2
    ;;
esac

# Images build natively for one platform per invocation. amd64 is the release
# default. An arm64 image is built on an arm64 host from arm64 binaries staged
# in dist/image-bin, never through emulation.
release_image_platform="${RELEASE_IMAGE_PLATFORM-linux/amd64}"
case "${release_image_platform}" in
  linux/amd64 | linux/arm64) ;;
  *)
    echo "RELEASE_IMAGE_PLATFORM must be linux/amd64 or linux/arm64, got: ${release_image_platform}" >&2
    exit 2
    ;;
esac

cache_args=()
if [[ -n "${RELEASE_IMAGE_CACHE_FROM:-}" ]]; then
  cache_args+=(--cache-from "${RELEASE_IMAGE_CACHE_FROM}")
fi

no_cache_args=()
if [[ "${RELEASE_IMAGE_NO_CACHE:-}" == "true" ]]; then
  no_cache_args+=(--no-cache)
elif [[ -n "${RELEASE_IMAGE_NO_CACHE:-}" ]]; then
  echo "RELEASE_IMAGE_NO_CACHE must be true when set" >&2
  exit 2
fi

provenance_args=()
if [[ -n "${RELEASE_IMAGE_OCI_LAYOUT:-}" ]]; then
  if [[ "${RELEASE_IMAGE_OCI_LAYOUT}" != /* || "${RELEASE_IMAGE_OCI_LAYOUT}" == *','* ]]; then
    echo "RELEASE_IMAGE_OCI_LAYOUT must be an absolute path without commas" >&2
    exit 2
  fi
  if [[ -n "${RELEASE_IMAGE_REGISTRY_INSECURE:-}" ]]; then
    echo "RELEASE_IMAGE_REGISTRY_INSECURE is incompatible with RELEASE_IMAGE_OCI_LAYOUT" >&2
    exit 2
  fi
  output="type=oci,dest=${RELEASE_IMAGE_OCI_LAYOUT},tar=false,rewrite-timestamp=true,compatibility-version=20"
  # Timestamped BuildKit attestations make retained comparison layouts vary.
  # Registry-pushed release images keep BuildKit provenance; only the local
  # exact-reproduction layout suppresses it.
  provenance_args+=(--provenance=false)
else
  output="type=registry,push=true,rewrite-timestamp=true,compatibility-version=20"
  if [[ "${RELEASE_IMAGE_REGISTRY_INSECURE:-}" == "true" ]]; then
    output+=",registry.insecure=true"
  elif [[ -n "${RELEASE_IMAGE_REGISTRY_INSECURE:-}" ]]; then
    echo "RELEASE_IMAGE_REGISTRY_INSECURE must be true when set" >&2
    exit 2
  fi
fi

if [[ ! -d "${release_image_context}" ]]; then
  echo "RELEASE_IMAGE_CONTEXT must name an existing directory" >&2
  exit 2
fi
runtime_package_installer="${release_image_context}/release/scripts/install-runtime-packages.sh"
if [[ ! -f "${runtime_package_installer}" || -L "${runtime_package_installer}" ]]; then
  echo "RELEASE_IMAGE_CONTEXT must contain the regular fixed runtime package installer" >&2
  exit 2
fi
if [[ ( "$name" == registry-service-runtime || "$name" == registry-service-tools ) && ! -x "${runtime_package_installer}" ]]; then
  echo "The service runtime package installer must be executable in RELEASE_IMAGE_CONTEXT" >&2
  exit 2
fi
if ! cmp -s -- \
  "${repo_root}/release/scripts/install-runtime-packages.sh" \
  "${runtime_package_installer}"; then
  echo "RELEASE_IMAGE_CONTEXT fixed runtime package installer does not match the release source" >&2
  exit 2
fi

build_context="."
image_args=()
if [[ "${name}" == functions-host ]]; then
  build_context="${release_image_context}/${functions_source}"
  image_args+=(--build-arg "FUNCTIONS_HOST_VERSION=${version_label}")
  for input in .dockerignore package.json package-lock.json host.mjs migrations.mjs store.mjs static-types.json egress-fetch.mjs; do
    if [[ ! -f "${build_context}/${input}" || -L "${build_context}/${input}" ]] ||
      ! cmp -s -- "${repo_root}/${functions_source}/${input}" "${build_context}/${input}"; then
      printf 'Functions host build context does not match release source: %s\n' "${input}" >&2
      exit 2
    fi
  done
fi

buildx_version="$(docker buildx version)"
if ! grep -Eq ' v0\.33\.0([[:space:]]|$)' <<<"${buildx_version}"; then
  echo "release build requires docker buildx v0.33.0, got: ${buildx_version}" >&2
  exit 1
fi

if [[ -z "${release_buildx_builder}" ]]; then
  release_buildx_builder="registry-stack-release-$$-${RANDOM}"
  builder_args=(
    --name "${release_buildx_builder}"
    --driver docker-container
    --driver-opt "image=${release_buildkit_image}"
  )
  if [[ -n "${RELEASE_BUILDKIT_NETWORK:-}" ]]; then
    builder_args+=(--driver-opt "network=${RELEASE_BUILDKIT_NETWORK}")
  fi
  docker buildx create \
    "${builder_args[@]}" \
    --bootstrap >/dev/null
  created_builder=true
fi

cleanup_builder() {
  if [[ "${created_builder}" == true ]]; then
    docker buildx rm --force "${release_buildx_builder}" >/dev/null 2>&1 || true
  fi
}
trap cleanup_builder EXIT

buildkit_details="$(docker buildx inspect "${release_buildx_builder}" --bootstrap)"
if ! grep -Eq '^[[:space:]]*Driver:[[:space:]]+docker-container[[:space:]]*$' <<<"${buildkit_details}"; then
  echo "release builder ${release_buildx_builder} must use the docker-container driver" >&2
  exit 1
fi
if ! grep -Eq 'BuildKit( version:)?[[:space:]]+v0\.31\.2([[:space:]]|$)' <<<"${buildkit_details}"; then
  echo "release builder ${release_buildx_builder} is not BuildKit v0.31.2" >&2
  exit 1
fi

expected_builder_container="buildx_buildkit_${release_buildx_builder}0"
builder_container_prefix="buildx_buildkit_${release_buildx_builder}"
builder_containers=()
while IFS= read -r container; do
  if [[ "${container}" == "${builder_container_prefix}"* ]]; then
    builder_containers+=("${container}")
  fi
done < <(docker ps --all --format '{{.Names}}')
if [[ "${#builder_containers[@]}" -ne 1 || "${builder_containers[0]}" != "${expected_builder_container}" ]]; then
  echo "release builder ${release_buildx_builder} must have exactly one standard BuildKit container named ${expected_builder_container}" >&2
  exit 1
fi

if ! builder_container_image="$(docker inspect --format '{{.Config.Image}}' "${expected_builder_container}")"; then
  echo "could not inspect release builder container ${expected_builder_container}" >&2
  exit 1
fi
if [[ "${builder_container_image}" != "${release_buildkit_image}" ]]; then
  echo "release builder ${release_buildx_builder} must use ${release_buildkit_image}" >&2
  exit 1
fi
if ! buildkit_repo_digests="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${release_buildkit_image}")"; then
  echo "could not inspect the pinned BuildKit image ${release_buildkit_image}" >&2
  exit 1
fi
if ! grep -Fxq "${default_buildkit_repo_digest}" <<<"${buildkit_repo_digests}"; then
  echo "release builder ${release_buildx_builder} must resolve ${default_buildkit_repo_digest}" >&2
  exit 1
fi

if [[ -n "${RELEASE_IMAGE_CACHE_TO:-}" ]]; then
  cache_args+=(--cache-to "${RELEASE_IMAGE_CACHE_TO}")
fi

mkdir -p "$(dirname -- "${metadata_file}")"
cd -- "${release_image_context}"
docker buildx build \
  --builder "${release_buildx_builder}" \
  --platform "${release_image_platform}" \
  --file "${dockerfile}" \
  --tag "${image}" \
  "${provenance_args[@]}" \
  --label "org.opencontainers.image.source=${source_label}" \
  --label "org.opencontainers.image.revision=${revision_label}" \
  --label "org.opencontainers.image.version=${version_label}" \
  --build-arg "SOURCE_DATE_EPOCH=${source_date_epoch}" \
  "${image_args[@]}" \
  --metadata-file "${metadata_file}" \
  "${no_cache_args[@]}" \
  "${cache_args[@]}" \
  --output "${output}" \
  "${build_context}"
