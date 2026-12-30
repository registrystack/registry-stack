#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"

group=all
exclude_unit=""
include_casework_override=0
nightly_tag=""
while [[ "$#" -gt 1 ]]; do
  case "$1" in
    --exclude-unit)
      exclude_unit="${2:-}"
      shift 2
      ;;
    --group)
      group="${2:-}"
      shift 2
      ;;
    --include-casework)
      include_casework_override=1
      shift
      ;;
    --nightly-tag)
      nightly_tag="${2:-}"
      shift 2
      ;;
    *) break ;;
  esac
done
if [[ "$#" -eq 1 ]]; then
  version="$1"
else
  printf 'usage: %s [--include-casework] [--exclude-unit discovery] [--nightly-tag TAG] [--group core|breg|casework|booking|notifications|discovery|service-runtime] <release-version>\n' "$0" >&2
  exit 2
fi
if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ||
  ("${group}" != all && "${group}" != core && "${group}" != breg &&
  "${group}" != casework && "${group}" != booking &&
  "${group}" != scheduling && "${group}" != messaging &&
  "${group}" != notifications && "${group}" != discovery && "${group}" != service-runtime) ]]; then
  printf 'usage: %s [--include-casework] [--exclude-unit discovery] [--nightly-tag TAG] [--group core|breg|casework|booking|notifications|discovery|service-runtime] <release-version>\n' "$0" >&2
  exit 2
fi
names="$(python3 "${script_dir}/release_roster.py" product-names "${version}")"
read -r booking notifications generation gateway confirmation <<<"${names}"
case "${group}" in
  booking | scheduling) [[ "${group}" == "${booking}" ]] || exit 2 ;;
  notifications | messaging) [[ "${group}" == "${notifications}" ]] || exit 2 ;;
esac
if [[ "${group}" == service-runtime && (-n "${nightly_tag}" || -n "${exclude_unit}" || "${include_casework_override}" -ne 0) ]]; then
  printf 'service-runtime is a standalone local image build only\n' >&2
  exit 2
fi
if [[ "${group}" == discovery && -n "${nightly_tag}" ]]; then
  printf 'independent Discovery candidates do not use Stack nightly tags\n' >&2
  exit 2
fi
if [[ -n "${exclude_unit}" && ("${exclude_unit}" != discovery || "${group}" == discovery) ]]; then
  printf 'only Discovery may be carried forward in a Stack distribution\n' >&2
  exit 2
fi
tag="v${version}"
nightly_source_sha=""
if [[ -n "${nightly_tag}" ]]; then
  if [[ ! "${nightly_tag}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)-nightly\.([0-9]{8})\.([0-9a-f]{40})$ ||
    "${BASH_REMATCH[1]:-}" != "${version}" ]]; then
    printf 'nightly tag must match v%s-nightly.<YYYYMMDD>.<40-character lowercase source SHA>\n' "${version}" >&2
    exit 2
  fi
  nightly_date="${BASH_REMATCH[2]}"
  nightly_source_sha="${BASH_REMATCH[3]}"
  if ! python3 -c 'import datetime, sys; datetime.datetime.strptime(sys.argv[1], "%Y%m%d")' "${nightly_date}" 2>/dev/null; then
    printf 'nightly tag contains an invalid YYYYMMDD date\n' >&2
    exit 2
  fi
  if [[ -n "${RELEASE_SOURCE_SHA:-}" &&
    "${RELEASE_SOURCE_SHA}" != "${nightly_source_sha}" ]]; then
    printf 'nightly tag source SHA does not match RELEASE_SOURCE_SHA\n' >&2
    exit 2
  fi
  tag="${nightly_tag}"
fi
# The Discovery binary joins the release payload at 0.24.0. A candidate rebuilt
# for an earlier version must stage exactly the assets its recorded inventory
# names, so seal-candidate keeps accepting it.
IFS=. read -r version_major version_minor _version_patch <<<"${version}"
include_discovery=0
if ((version_major > 0 || version_minor >= 24)); then
  include_discovery=1
fi
include_discoveryctl=0
discoveryctl_in_release="$(python3 "${script_dir}/release_roster.py" \
  discoveryctl-in-release "${version}")"
if [[ "${discoveryctl_in_release}" == true ]]; then
  include_discoveryctl=1
fi
include_rstack=0
rstack_in_release="$(python3 "${script_dir}/release_roster.py" \
  rstack-in-release "${version}")"
if [[ "${rstack_in_release}" == true ]]; then
  include_rstack=1
fi
include_language_server=0
language_server_in_release="$(python3 "${script_dir}/release_roster.py" \
  language-server-in-release "${version}")"
if [[ "${language_server_in_release}" == true ]]; then
  include_language_server=1
fi
include_breg=0
if ((version_major > 0 || version_minor >= 26)); then
  include_breg=1
fi
# release_roster.py names the first release that ships the citizen MCP
# gateway and its review page in the BReg set; until it does, no version
# builds or stages them.
include_breg_services=0
breg_services_in_release="$(python3 "${script_dir}/release_roster.py" \
  breg-services-in-release "${version}")"
if [[ "${breg_services_in_release}" == true ]]; then
  include_breg_services=1
fi
include_casework=0
if ((version_major > 0 || version_minor >= 30)) \
  || [[ "${include_casework_override}" -eq 1 ]]; then
  include_casework=1
fi
include_booking=0
if ((version_major > 0 || version_minor >= 33)); then
  include_booking=1
fi
include_booking_binary=0
booking_binary_in_release="$(python3 "${script_dir}/release_roster.py" \
  scheduling-binary-in-release "${version}")"
if [[ "${booking_binary_in_release}" == true ]]; then
  include_booking_binary=1
fi
# From 0.36.0 the operator CLI is a release binary and each stateful product
# image carries its operator tool beside the runtime binary.
include_operator_tools=0
if ((version_major > 0 || version_minor >= 36)); then
  include_operator_tools=1
fi
# release_roster.py names the first release that ships Notifications; until it
# does, no version builds or stages the Notifications binaries.
include_notifications=0
notifications_in_release="$(python3 "${script_dir}/release_roster.py" \
  messaging-in-release "${version}")"
if [[ "${notifications_in_release}" == true ]]; then
  include_notifications=1
fi
# Registry Document Generation first ships as both a release binary and image in the release
# named by release_roster.py.
include_document_generation=0
render_in_release="$(python3 "${script_dir}/release_roster.py" \
  render-in-release "${version}")"
if [[ "${render_in_release}" == true ]]; then
  include_document_generation=1
fi
# The Evidence OID4VCI binary predates its image. Keep publishing the binary for
# historical versions and stage it as image input only from its first image
# release.
include_evidence_oid4vci_image=0
evidence_oid4vci_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  evidence-oid4vci-image-in-release "${version}")"
if [[ "${evidence_oid4vci_image_in_release}" == true ]]; then
  include_evidence_oid4vci_image=1
fi
standard_services="$(python3 "${script_dir}/release_roster.py" standard-service-images "${version}")"
# The shared runtime also needs the verifier on nightlies, where it is
# an image input only. The core shard carries it to the merger.
include_evidence_oid4vp=0
evidence_oid4vp_in_release="$(python3 "${script_dir}/release_roster.py" \
  evidence-oid4vp-in-release "${version}")"
if [[ "$standard_services" == true || (-z "$nightly_tag" && "$evidence_oid4vp_in_release" == true) ]]; then
  include_evidence_oid4vp=1
fi
# Coordinator binaries have an independent boundary from image publication.
include_coordinator=0
coordinator_in_release="$(python3 "${script_dir}/release_roster.py" \
  coordinator-binaries-in-release "${version}")"
if [[ "${coordinator_in_release}" == true ]]; then
  include_coordinator=1
fi
include_coordinator_image=0
coordinator_image_predicate=coordinator-in-release
if [[ -n "${nightly_tag}" ]]; then
  coordinator_image_predicate=coordinator-nightly-image-in-release
fi
coordinator_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  "${coordinator_image_predicate}" "${version}")"
if [[ "${coordinator_image_in_release}" == true ]]; then
  include_coordinator_image=1
fi
include_session=0
session_in_release="$(python3 "${script_dir}/release_roster.py" \
  session-in-release "${version}")"
if [[ -z "${nightly_tag}" && "${session_in_release}" == true ]]; then
  include_session=1
fi
# The Session image packages the same canonical Linux amd64 executable.
include_session_image=0
session_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  session-image-in-release "${version}")"
if [[ "${include_session}" -eq 1 && "${session_image_in_release}" == true ]]; then
  include_session_image=1
fi
# The standalone local recipe also works before the first numbered image.
include_service_runtime_image=false
if [[ "${group}" == service-runtime ]]; then
  if [[ "$standard_services" == true ]]; then
    echo "The standard images require all product binaries. Build all groups or merge their shards." >&2
    exit 2
  fi
  include_service_runtime_image=true
elif [[ "$standard_services" == true && ("$group" == all || "$group" == core) ]]; then
  include_service_runtime_image=true
elif [[ -z "$nightly_tag" && ("$group" == all || "$group" == core) ]]; then
  include_service_runtime_image="$(python3 "${script_dir}/release_roster.py" \
    service-runtime-image-in-release "${version}")"
fi
# The shared process binary and its image join numbered releases only.
include_compact=0
compact_in_release="$(python3 "${script_dir}/release_roster.py" \
  compact-in-release "${version}")"
if [[ -z "${nightly_tag}" && "${compact_in_release}" == true ]]; then
  include_compact=1
fi
include_compact_image=0
compact_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  compact-image-in-release "${version}")"
if [[ "${include_compact}" -eq 1 && "${compact_image_in_release}" == true ]]; then
  include_compact_image=1
fi
# Adapter binaries have an independent boundary from image publication.
include_adapter=0
adapter_in_release="$(python3 "${script_dir}/release_roster.py" \
  adapter-in-release "${version}")"
if [[ "${adapter_in_release}" == true ]]; then
  include_adapter=1
fi
include_adapter_image=0
adapter_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  adapter-image-in-release "${version}")"
if [[ "${adapter_image_in_release}" == true ]]; then
  include_adapter_image=1
fi
# Document Store binaries have an independent boundary from image publication,
# and a nightly never carries the image.
include_documents=0
documents_in_release="$(python3 "${script_dir}/release_roster.py" \
  documents-in-release "${version}")"
if [[ "${documents_in_release}" == true ]]; then
  include_documents=1
fi
include_documents_image=0
documents_image_in_release="$(python3 "${script_dir}/release_roster.py" \
  documents-image-in-release "${version}")"
if [[ "$standard_services" == true || (-z "$nightly_tag" && "$documents_image_in_release" == true) ]]; then
  include_documents_image=1
fi

if [[ "${group}" == discovery ]]; then
  include_discovery=1
  include_discoveryctl=1
fi

if [[ "${exclude_unit}" == discovery ]]; then
  if [[ "$standard_services" == true ]]; then
    printf 'The standard images require Discovery and discoveryctl from this build.\n' >&2
    exit 2
  fi
  include_discovery=0
  include_discoveryctl=0
fi

# Compile and link every product binary through Zig against the glibc stubs of
# the release floor. The builder carries a much newer glibc, and without this
# the highest symbol version it happens to export becomes the floor by
# accident: the binaries start here and refuse to start on a supported
# distribution, with a dynamic linker error at the adopter's first run.
release_zig_wrapper_root=""
cleanup_zig_toolchain() {
  if [[ -n "${release_zig_wrapper_root}" ]]; then
    rm -rf -- "${release_zig_wrapper_root}"
  fi
}

prepare_zig_toolchain() {
  # shellcheck source-path=SCRIPTDIR
  # shellcheck source=zig-glibc-toolchain.sh
  . "${script_dir}/zig-glibc-toolchain.sh"

  local zig_arch
  zig_arch="$(zig_glibc_arch)" || exit 2

  # Cargo fingerprints the compiler/linker paths. An identical pinned recipe
  # must expose the same paths in each fresh container, including after a lock
  # update. Changed compiler inputs get different paths and invalidate native
  # build outputs even when a build script does not track those files itself.
  local wrapper_key wrapper_root
  wrapper_key="$(
    {
      printf '%s\0' "${zig_arch}" /usr/bin/python3
      (
        cd -- "${repo_root}"
        sha256sum \
          rust-toolchain.toml \
          release/scripts/build-release-binaries.sh \
          release/docker/Dockerfile.builder \
          release/requirements/ziglang-0.12.1.txt \
          release/glibc-floor.env \
          release/scripts/zig-glibc-compiler \
          release/scripts/zig-glibc-toolchain.sh
      )
    } | sha256sum | cut -d ' ' -f 1
  )"
  wrapper_root="/tmp/registry-release-zig-${wrapper_key}"
  # /tmp belongs to this disposable container. Claim the exact directory
  # exclusively; never follow, reuse, or remove an unexpected existing path.
  if ! mkdir -m 0700 -- "${wrapper_root}"; then
    printf 'cannot create canonical compiler directory: %s\n' "${wrapper_root}" >&2
    exit 2
  fi
  release_zig_wrapper_root="${wrapper_root}"
  trap cleanup_zig_toolchain EXIT
  # The builder image carries the pinned Zig in its system interpreter. The
  # Zig caches land under the wrapper root, which the exit trap removes.
  select_zig_glibc_toolchain /usr/bin/python3 "${release_zig_wrapper_root}"
}

# A release binary must be a function of the source tree, not of the checkout
# it was built in. Several vendored build scripts run `git rev-parse HEAD` and
# bake the answer into the crate they build, and CARGO_HOME sits inside the
# mounted repository, so without the discovery ceiling the outer invocation
# sets they resolve this repository's own HEAD. Every commit then produces
# different release bytes, and an image advisory fingerprint recorded in one
# commit can never match the candidate built from the next one.
#
# The ceiling is the control; this reads the staged payload back and refuses a
# build where a commit reached the output anyway, through a path the ceiling
# does not cover. It looks for the exact commit, so a build script that embeds
# only an abbreviation of it passes here and is caught by the ceiling instead.
check_source_commit_absent() {
  local commit="${RELEASE_SOURCE_COMMIT:-}"
  if [[ -n "${nightly_tag}" &&
    "${REGISTRY_NIGHTLY_TAG:-}" == "${nightly_tag}" &&
    -z "${REGISTRY_RELEASE_TAG:-}" &&
    "${nightly_source_sha}" == "${commit}" ]]; then
    printf 'nightly tag %s intentionally embeds source commit %s; source commit absence check skipped\n' \
      "${nightly_tag}" "${commit}"
    return 0
  fi
  if [[ ! "${commit}" =~ ^[0-9a-f]{40}$ ]]; then
    # A checkout with no commit has none to embed, so there is nothing to find.
    printf 'source commit unknown, so staged binaries were not checked for it\n' >&2
    return 0
  fi
  local failures=0
  local binary
  for binary in "$@"; do
    if grep -qaF -- "${commit}" "${binary}"; then
      printf '%s embeds the source commit %s; the build read the checkout git state\n' \
        "${binary}" "${commit}" >&2
      failures=$((failures + 1))
    fi
  done
  if [[ "${failures}" -ne 0 ]]; then
    printf 'source commit check failed for %d of %d binaries\n' "${failures}" "$#" >&2
    return 1
  fi
  printf 'no staged binary embeds the source commit %s\n' "${commit}"
}

# Compare a staged executable's version line with the release identity and
# name both when they differ, so a failed check says which binary and why.
check_version() {
  local executable="$1"
  local expected="$2"
  local observed
  observed="$("${executable}" --version)"
  if [[ "${observed}" != "${expected}" ]]; then
    printf '%s reports "%s"; the release identity expects "%s"\n' \
      "$(basename -- "${executable}")" "${observed}" "${expected}" >&2
    return 1
  fi
}

build_payload() {
  export RUSTFLAGS="${RELEASE_RUSTFLAGS:?RELEASE_RUSTFLAGS is required}"
  prepare_zig_toolchain

  if [[ "${include_service_runtime_image}" == true ]]; then
    if [[ "$standard_services" == true ]]; then
      # This image-only selector uses std and the canonical release linker.
      rustc --edition 2024 -O -C strip=symbols -C linker="$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER" \
        --remap-path-prefix=/workspace=/source release/docker/service-entrypoint.rs \
        -o dist/image-bin/registry-service-runtime
      cp dist/image-bin/registry-service-runtime dist/image-bin/registry-service-tools
      check_version dist/image-bin/registry-service-tools "registry-service-tools ${RELEASE_TAG#v}"
    else
      cargo build --release --locked \
        -p registry-service-runtime --bin registry-service-runtime
      cp target/release/registry-service-runtime dist/image-bin/registry-service-runtime
    fi
    check_version dist/image-bin/registry-service-runtime "registry-service-runtime ${RELEASE_TAG#v}"
    # Only bin/ travels between jobs. The merger consumes this shard input
    # exclusively for the image, keeping it out of the download inventory.
    if [[ "${group}" == core ]]; then
      cp dist/image-bin/registry-service-runtime "dist/bin/registry-service-runtime-${RELEASE_TAG}-linux-amd64"
    fi
  fi

  if [[ "${group}" == all || "${group}" == core ]]; then
    if [[ "${include_rstack}" -eq 1 ]]; then
      cargo build --release --locked -p registry-rstack --bin rstack
      cp target/release/rstack "dist/bin/rstack-${RELEASE_TAG}-linux-amd64"
      check_version "dist/bin/rstack-${RELEASE_TAG}-linux-amd64" \
        "rstack ${RELEASE_TAG#v}"
    fi
    if [[ "${include_language_server}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-language-server --bin registry-language-server
      cp target/release/registry-language-server \
        "dist/bin/registry-language-server-${RELEASE_TAG}-linux-amd64"
      check_version \
        "dist/bin/registry-language-server-${RELEASE_TAG}-linux-amd64" \
        "registry-language-server ${version}"
    fi
    cargo build --release --locked \
      -p registry-manifest-cli
    cp target/release/registry-manifest "dist/bin/registry-manifest-${RELEASE_TAG}-linux-amd64"
    check_version "dist/bin/registry-manifest-${RELEASE_TAG}-linux-amd64" \
      "registry-manifest ${RELEASE_TAG#v}"

    cargo build --release --locked \
      -p registry-evidence \
      -p registry-evidencectl \
      -p registry-evidence-oid4vci
    cp target/release/evidence "dist/bin/evidence-${RELEASE_TAG}-linux-amd64"
    cp target/release/evidencectl "dist/bin/evidencectl-${RELEASE_TAG}-linux-amd64"
    cp target/release/evidence-oid4vci "dist/bin/evidence-oid4vci-${RELEASE_TAG}-linux-amd64"
    cp target/release/evidence dist/image-bin/evidence
    if [[ "$standard_services" == true ]]; then
      cp target/release/evidencectl dist/image-bin/evidencectl
    fi
    if [[ "${include_evidence_oid4vci_image}" -eq 1 ]]; then
      cp target/release/evidence-oid4vci dist/image-bin/evidence-oid4vci
    fi
    if [[ "${include_evidence_oid4vp}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-evidence-oid4vp --bin evidence-oid4vp
      cp target/release/evidence-oid4vp dist/image-bin/evidence-oid4vp
      check_version dist/image-bin/evidence-oid4vp "evidence-oid4vp ${RELEASE_TAG#v}"
      if [[ -z "$nightly_tag" || "$group" == core ]]; then
        cp target/release/evidence-oid4vp "dist/bin/evidence-oid4vp-${RELEASE_TAG}-linux-amd64"
      fi
    fi

    if [[ "${include_document_generation}" -eq 1 ]]; then
      cargo build --release --locked \
        -p "${generation}" --bin "${generation}"
      cp "target/release/${generation}" \
        "dist/bin/${generation}-${RELEASE_TAG}-linux-amd64"
      if [[ "${generation}" == registry-document-generation ]]; then
        cp target/release/registry-document-generation dist/image-bin/registry-document-generation
      else
        cp target/release/registry-render dist/image-bin/registry-render
      fi
    fi

    if [[ "${include_coordinator}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-coordinator --bin coordinator --bin coordinatorctl
      cp target/release/coordinator \
        "dist/bin/coordinator-${RELEASE_TAG}-linux-amd64"
      cp target/release/coordinatorctl \
        "dist/bin/coordinatorctl-${RELEASE_TAG}-linux-amd64"
      if [[ "${include_coordinator_image}" -eq 1 ]]; then
        cp target/release/coordinator dist/image-bin/coordinator
        cp target/release/coordinatorctl dist/image-bin/coordinatorctl
      fi
    fi

    if [[ "${include_session}" -eq 1 ]]; then
      cargo build --release --locked -p registry-session --bin registry-session
      cp target/release/registry-session "dist/bin/registry-session-${RELEASE_TAG}-linux-amd64"
      check_version "dist/bin/registry-session-${RELEASE_TAG}-linux-amd64" \
        "registry-session ${RELEASE_TAG#v}"
      if [[ "${include_session_image}" -eq 1 ]]; then
        cp target/release/registry-session dist/image-bin/registry-session
      fi
    fi

    # One invocation per binary keeps each product's feature boundary.
    if [[ "${include_adapter}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-adapter --bin adapter
      cp target/release/adapter "dist/bin/adapter-${RELEASE_TAG}-linux-amd64"
      cargo build --release --locked \
        -p registry-adapterctl --bin adapterctl
      cp target/release/adapterctl "dist/bin/adapterctl-${RELEASE_TAG}-linux-amd64"
      if [[ "${include_adapter_image}" -eq 1 ]]; then
        cp target/release/adapter dist/image-bin/adapter
        cp target/release/adapterctl dist/image-bin/adapterctl
      fi
    fi

    if [[ "${include_documents}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-documents --bin documents
      cp target/release/documents "dist/bin/documents-${RELEASE_TAG}-linux-amd64"
      cargo build --release --locked \
        -p registry-documentsctl --bin documentsctl
      cp target/release/documentsctl "dist/bin/documentsctl-${RELEASE_TAG}-linux-amd64"
      if [[ "${include_documents_image}" -eq 1 ]]; then
        cp target/release/documents dist/image-bin/documents
        cp target/release/documentsctl dist/image-bin/documentsctl
      fi
    fi

    if [[ "$standard_services" == true ]]; then
      cargo build --release --locked -p registry-flowctl --bin flow
      # Vendored OpenSSL embeds the build time in its generated version data.
      SOURCE_DATE_EPOCH=0 cargo build --release --locked --manifest-path crates/registry-flow/Cargo.toml \
        -p "registry-flow@$version" -p "registry-flow-host@$version" --bins
      cp target/release/flow dist/image-bin/flow
      cp target/release/flow-host dist/image-bin/flow-host
      cp target/release/flow-runtime dist/image-bin/flow-runtime
      dist/image-bin/flow check products/flow/examples/quote --deny-warnings
      local binary
      for binary in flow flow-host flow-runtime; do
        cp "target/release/$binary" "dist/bin/$binary-${RELEASE_TAG}-linux-amd64"
        check_version "dist/bin/$binary-${RELEASE_TAG}-linux-amd64" "$binary ${RELEASE_TAG#v}"
      done
    fi
    if [[ "${include_compact}" -eq 1 ]]; then
      cargo build --release --locked -p registry-compact --bin registry-compact
      cp target/release/registry-compact "dist/bin/registry-compact-${RELEASE_TAG}-linux-amd64"
      check_version "dist/bin/registry-compact-${RELEASE_TAG}-linux-amd64" \
        "registry-compact ${RELEASE_TAG#v}"
      if [[ "${include_compact_image}" -eq 1 ]]; then
        cp target/release/registry-compact dist/image-bin/registry-compact
      fi
    fi

  fi

  if [[ "${group}" == all || "${group}" == core || "${group}" == discovery ]]; then
    if [[ "${include_discovery}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-discovery \
        --bin discovery
      cp target/release/discovery "dist/bin/discovery-${RELEASE_TAG}-linux-amd64"
      cp target/release/discovery dist/image-bin/discovery
    fi
    if [[ "${include_discoveryctl}" -eq 1 ]]; then
      cargo build --release --locked \
        -p registry-discoveryctl --bin discoveryctl
      cp target/release/discoveryctl \
        "dist/bin/discoveryctl-${RELEASE_TAG}-linux-amd64"
      if [[ "$standard_services" == true && "$group" != discovery ]]; then
        cp target/release/discoveryctl dist/image-bin/discoveryctl
      fi
    fi
  fi

  if [[ ("${group}" == all || "${group}" == breg) && "${include_breg}" -eq 1 ]]; then
    cargo build --release --locked \
      -p registry-breg \
      --bin breg \
      --features runtime
    cargo build --release --locked \
      -p registry-bregctl
    cp target/release/breg "dist/bin/breg-${RELEASE_TAG}-linux-amd64"
    cp target/release/bregctl "dist/bin/bregctl-${RELEASE_TAG}-linux-amd64"
    cp target/release/breg dist/image-bin/breg
    if [[ "${include_operator_tools}" -eq 1 ]]; then
      cp target/release/bregctl dist/image-bin/bregctl
    fi
    if [[ "${include_breg_services}" -eq 1 ]]; then
      if [[ "${gateway}" == registry-mcp ]]; then
        cargo build --release --locked \
          -p registry-mcp --bin registry-mcp
        cargo build --release --locked \
          -p registry-confirmation --bin confirmation
        cp target/release/registry-mcp dist/image-bin/registry-mcp
        cp target/release/confirmation dist/image-bin/confirmation
      else
        cargo build --release --locked \
          -p registry-breg-mcp --bin breg-mcp
        cargo build --release --locked \
          -p registry-breg-review --bin breg-review
        cp target/release/breg-mcp dist/image-bin/breg-mcp
        cp target/release/breg-review dist/image-bin/breg-review
      fi
      cp "target/release/${gateway}" "dist/bin/${gateway}-${RELEASE_TAG}-linux-amd64"
      cp "target/release/${confirmation}" "dist/bin/${confirmation}-${RELEASE_TAG}-linux-amd64"
    fi
  fi

  if [[ ("${group}" == all || "${group}" == casework) && "${include_casework}" -eq 1 ]]; then
    cargo build --release --locked \
      -p registry-casework --bin casework
    cargo build --release --locked \
      -p registry-caseworkctl --bin caseworkctl
    cp target/release/casework "dist/bin/casework-${RELEASE_TAG}-linux-amd64"
    cp target/release/caseworkctl "dist/bin/caseworkctl-${RELEASE_TAG}-linux-amd64"
    cp target/release/casework dist/image-bin/casework
    if [[ "${include_operator_tools}" -eq 1 ]]; then
      cp target/release/caseworkctl dist/image-bin/caseworkctl
    fi
  fi

  if [[ ("${group}" == all || "${group}" == "${booking}") && "${include_booking}" -eq 1 ]]; then
    cargo build --release --locked \
      -p "registry-${booking}" --bin "${booking}"
    if [[ "${booking}" == booking ]]; then
      cp target/release/booking dist/image-bin/booking
    else
      cp target/release/scheduling dist/image-bin/scheduling
    fi
    if [[ "${group}" == "${booking}" || "${include_booking_binary}" -eq 1 ]]; then
      cp "target/release/${booking}" \
        "dist/bin/${booking}-${RELEASE_TAG}-linux-amd64"
    fi
    if [[ "${include_operator_tools}" -eq 1 ]]; then
      cargo build --release --locked \
        -p "registry-${booking}ctl" --bin "${booking}ctl"
      cp "target/release/${booking}ctl" \
        "dist/bin/${booking}ctl-${RELEASE_TAG}-linux-amd64"
      if [[ "${booking}" == booking ]]; then
        cp target/release/bookingctl dist/image-bin/bookingctl
      else
        cp target/release/schedulingctl dist/image-bin/schedulingctl
      fi
    fi
  fi

  if [[ ("${group}" == all || "${group}" == "${notifications}") && "${include_notifications}" -eq 1 ]]; then
    cargo build --release --locked \
      -p "registry-${notifications}" --bin "${notifications}"
    cargo build --release --locked \
      -p "registry-${notifications}ctl" --bin "${notifications}ctl"
    cp "target/release/${notifications}" "dist/bin/${notifications}-${RELEASE_TAG}-linux-amd64"
    cp "target/release/${notifications}ctl" "dist/bin/${notifications}ctl-${RELEASE_TAG}-linux-amd64"
    if [[ "${notifications}" == notifications ]]; then
      cp target/release/notifications dist/image-bin/notifications
    else
      cp target/release/messaging dist/image-bin/messaging
    fi
    if [[ "${include_operator_tools}" -eq 1 ]]; then
      if [[ "${notifications}" == notifications ]]; then
        cp target/release/notificationsctl dist/image-bin/notificationsctl
      else
        cp target/release/messagingctl dist/image-bin/messagingctl
      fi
    fi
  fi

  # Nothing but the staged payload is in these directories yet: the checksum
  # files and the builder image record are written by the outer invocation
  # after this container exits. Every staged binary is checked, so a build that
  # slipped past the Zig toolchain fails here instead of at an adopter's first
  # run.
  shopt -s nullglob
  local staged_binaries=(dist/bin/* dist/image-bin/*)
  shopt -u nullglob
  if [[ "${#staged_binaries[@]}" -gt 0 ]]; then
    "${script_dir}/check-glibc-floor.sh" "${staged_binaries[@]}"
    check_source_commit_absent "${staged_binaries[@]}"
  fi
}

# The outer invocation prepares the pinned container. The inner invocation is
# re-executed inside it as the host uid/gid so mounted release outputs are never
# owned by root on either GitHub-hosted runners or an operator workstation.
if [[ "${RELEASE_BUILDER_READY:-0}" -eq 1 ]]; then
  identity_matches=0
  if [[ "${group}" == discovery &&
    "${REGISTRY_PRODUCT_RELEASE_TAG:-}" == "discovery/${tag}" &&
    -z "${REGISTRY_RELEASE_TAG:-}" && -z "${REGISTRY_NIGHTLY_TAG:-}" ]]; then
    identity_matches=1
  elif [[ -n "${nightly_tag}" &&
    "${REGISTRY_NIGHTLY_TAG:-}" == "${tag}" &&
    -z "${REGISTRY_RELEASE_TAG:-}" ]]; then
    identity_matches=1
  elif [[ -z "${nightly_tag}" &&
    "${REGISTRY_RELEASE_TAG:-}" == "${tag}" &&
    -z "${REGISTRY_NIGHTLY_TAG:-}" ]]; then
    identity_matches=1
  fi
  if [[ "${repo_root}" != "/workspace" ||
    "${CARGO_HOME:-}" != "/workspace/.cargo-home" ||
    "${CARGO_TARGET_DIR:-}" != "/workspace/target" ||
    "${GIT_CEILING_DIRECTORIES:-}" != "/workspace" ||
    "${RELEASE_TAG:-}" != "${tag}" ||
    "${identity_matches}" -ne 1 ]]; then
    printf 'RELEASE_BUILDER_READY is internal to the canonical builder container\n' >&2
    exit 2
  fi
  build_payload
  exit 0
fi

default_builder_image="rust:1.95-trixie@sha256:f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3"
if [[ -n "${RELEASE_BUILDER_IMAGE:-}" && "${RELEASE_BUILDER_IMAGE}" != "${default_builder_image}" ]]; then
  printf 'RELEASE_BUILDER_IMAGE must remain pinned to %s\n' "${default_builder_image}" >&2
  exit 2
fi
release_builder_recipe="${repo_root}/release/docker/Dockerfile.builder"
# The recipe is the Dockerfile plus every file it installs from, so a change to
# either names a different builder image.
release_builder_recipe_sha="$(
  cat \
    "${release_builder_recipe}" \
    "${repo_root}/release/requirements/ziglang-0.12.1.txt" \
    | sha256sum \
    | cut -d ' ' -f 1
)"
release_builder_image="registry-stack-release-builder:${release_builder_recipe_sha}"
release_cargo_home="${RELEASE_CARGO_HOME:-${repo_root}/.cargo-home}"
release_target_dir="${RELEASE_TARGET_DIR:-${repo_root}/target}"

if [[ "${release_cargo_home}" != /* ]]; then
  release_cargo_home="${repo_root}/${release_cargo_home}"
fi
if [[ "${release_target_dir}" != /* ]]; then
  release_target_dir="${repo_root}/${release_target_dir}"
fi

mkdir -p "${release_cargo_home}" "${release_target_dir}"
if [[ "${group}" == service-runtime ]]; then
  if [[ ! "${RELEASE_SOURCE_SHA:-}" =~ ^[0-9a-f]{40}$ ||
    "${RELEASE_SOURCE_SHA}" != "$(git --no-optional-locks -C "${repo_root}" rev-parse HEAD)" ]]; then
    printf 'service-runtime requires RELEASE_SOURCE_SHA matching this checkout\n' >&2
    exit 2
  fi
  # Do not overwrite a release payload or reuse another candidate's staging.
  mkdir "${repo_root}/dist"
else
  rm -rf -- \
    "${repo_root}/dist/bin" \
    "${repo_root}/dist/image-bin" \
    "${repo_root}/dist/RELEASE_BINARY_SHARD" \
    "${repo_root}/dist/RELEASE_BUILDER_IMAGE"
fi
mkdir -p "${repo_root}/dist/bin" "${repo_root}/dist/image-bin"

# Rust retains dependency source paths in panic and diagnostic strings even
# when release binaries are stripped. Mount host state at canonical container
# paths and remap those paths so independent hosts produce identical bytes.
release_rustflags="--remap-path-prefix=/workspace/.cargo-home=/cargo-home --remap-path-prefix=/workspace=/source"
# Build scripts must not read this checkout's git state: see
# check_source_commit_absent above. GIT_CEILING_DIRECTORIES below stops
# repository discovery at the mount point, which reaches every build script
# because Cargo runs them below the repository root, and RELEASE_SOURCE_COMMIT
# is the commit the staged payload is then checked against. A release build is
# told its exact source commit; a local build reads the checkout it is in.
release_source_commit="${RELEASE_SOURCE_SHA:-}"
if [[ ! "${release_source_commit}" =~ ^[0-9a-f]{40}$ ]]; then
  release_source_commit="$(git -C "${repo_root}" rev-parse HEAD 2>/dev/null || true)"
fi
if [[ -n "${nightly_tag}" && "${release_source_commit}" != "${nightly_source_sha}" ]]; then
  printf 'nightly tag source SHA does not match the checked-out source commit\n' >&2
  exit 2
fi
casework_args=()
if [[ -n "${exclude_unit}" ]]; then
  casework_args+=(--exclude-unit "${exclude_unit}")
fi
if [[ "${include_casework_override}" -eq 1 ]]; then
  casework_args+=(--include-casework)
fi
nightly_args=()
identity_env_args=()
if [[ "${group}" == discovery ]]; then
  identity_env_args+=(--env REGISTRY_PRODUCT_RELEASE_TAG="discovery/${tag}")
elif [[ -n "${nightly_tag}" ]]; then
  nightly_args+=(--nightly-tag "${nightly_tag}")
  identity_env_args+=(--env REGISTRY_NIGHTLY_TAG="${nightly_tag}")
else
  identity_env_args+=(--env REGISTRY_RELEASE_TAG="${tag}")
fi

docker build \
  --platform linux/amd64 \
  --file "${release_builder_recipe}" \
  --tag "${release_builder_image}" \
  "${repo_root}"

docker run --rm \
  --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  --volume "${repo_root}:/workspace" \
  --volume "${release_cargo_home}:/workspace/.cargo-home" \
  --volume "${release_target_dir}:/workspace/target" \
  --workdir /workspace \
  --env CARGO_HOME=/workspace/.cargo-home \
  --env CARGO_TARGET_DIR=/workspace/target \
  --env GIT_CEILING_DIRECTORIES=/workspace \
  --env RELEASE_SOURCE_COMMIT="${release_source_commit}" \
  --env CARGO_INCREMENTAL=0 \
  --env CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}" \
  --env HOME=/workspace \
  --env RELEASE_INCLUDE_DISCOVERY="${include_discovery}" \
  --env RELEASE_INCLUDE_DISCOVERYCTL="${include_discoveryctl}" \
  --env RELEASE_INCLUDE_BREG="${include_breg}" \
  --env RELEASE_INCLUDE_BREG_SERVICES="${include_breg_services}" \
  --env RELEASE_INCLUDE_CASEWORK="${include_casework}" \
  --env RELEASE_INCLUDE_BOOKING="${include_booking}" \
  --env RELEASE_INCLUDE_BOOKING_BINARY="${include_booking_binary}" \
  --env RELEASE_INCLUDE_OPERATOR_TOOLS="${include_operator_tools}" \
  --env RELEASE_INCLUDE_NOTIFICATIONS="${include_notifications}" \
  --env RELEASE_INCLUDE_DOCUMENT_GENERATION="${include_document_generation}" \
  --env RELEASE_INCLUDE_COORDINATOR="${include_coordinator}" \
  --env RELEASE_INCLUDE_COORDINATOR_IMAGE="${include_coordinator_image}" \
  --env RELEASE_INCLUDE_ADAPTER="${include_adapter}" \
  --env RELEASE_INCLUDE_ADAPTER_IMAGE="${include_adapter_image}" \
  --env RELEASE_INCLUDE_DOCUMENTS="${include_documents}" \
  --env RELEASE_INCLUDE_DOCUMENTS_IMAGE="${include_documents_image}" \
  --env RELEASE_INCLUDE_LANGUAGE_SERVER="${include_language_server}" \
  --env RELEASE_INCLUDE_EVIDENCE_OID4VCI_IMAGE="${include_evidence_oid4vci_image}" \
  --env RELEASE_TAG="${tag}" \
  "${identity_env_args[@]}" \
  --env RELEASE_RUSTFLAGS="${release_rustflags}" \
  --env RELEASE_BUILDER_READY=1 \
  "${release_builder_image}" \
  /workspace/release/scripts/build-release-binaries.sh \
  "${casework_args[@]}" \
  "${nightly_args[@]}" \
  --group "${group}" "${version}"

if [[ "${group}" == all || "${group}" == service-runtime ]]; then
  printf '%s\n' "${default_builder_image}" >"${repo_root}/dist/image-bin/RELEASE_BUILDER_IMAGE"
else
  if [[ ! "${RELEASE_SOURCE_SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'RELEASE_SOURCE_SHA must be the exact source commit for a binary shard\n' >&2
    exit 2
  fi
  printf '%s\n' "${default_builder_image}" >"${repo_root}/dist/RELEASE_BUILDER_IMAGE"
  if [[ -n "${nightly_tag}" ]]; then
    printf '%s\nsource_sha=%s\nversion=%s\nnightly_tag=%s\ngroup=%s\n' \
      registry-stack.release-binary-shard.v2 \
      "${RELEASE_SOURCE_SHA}" "${version}" "${nightly_tag}" "${group}" \
      >"${repo_root}/dist/RELEASE_BINARY_SHARD"
  else
    printf '%s\nsource_sha=%s\nversion=%s\ngroup=%s\n' \
      registry-stack.release-binary-shard.v1 \
      "${RELEASE_SOURCE_SHA}" "${version}" "${group}" \
      >"${repo_root}/dist/RELEASE_BINARY_SHARD"
  fi
fi
# The staged asset lists follow the same gate as the build above, so a version
# that predates an asset neither checksums nor chmods a file it never built.
bin_assets=()
image_bin_binaries=()
if [[ ("${group}" == all || "${group}" == core || "${group}" == discovery) && "${include_discovery}" -eq 1 ]]; then
  bin_assets+=("discovery-${tag}-linux-amd64")
  image_bin_binaries+=(discovery)
fi
if [[ ("${group}" == all || "${group}" == core || "${group}" == discovery) && "${include_discoveryctl}" -eq 1 ]]; then
  bin_assets+=("discoveryctl-${tag}-linux-amd64")
  if [[ "$standard_services" == true && "$group" != discovery ]]; then
    image_bin_binaries+=(discoveryctl)
  fi
fi
if [[ ("${group}" == all || "${group}" == breg) && "${include_breg}" -eq 1 ]]; then
  bin_assets+=(
    "breg-${tag}-linux-amd64"
    "bregctl-${tag}-linux-amd64"
  )
  image_bin_binaries+=(breg)
  if [[ "${include_operator_tools}" -eq 1 ]]; then
    image_bin_binaries+=(bregctl)
  fi
  if [[ "${include_breg_services}" -eq 1 ]]; then
    bin_assets+=(
      "${gateway}-${tag}-linux-amd64"
      "${confirmation}-${tag}-linux-amd64"
    )
    image_bin_binaries+=("${gateway}" "${confirmation}")
  fi
fi
if [[ ("${group}" == all || "${group}" == casework) && "${include_casework}" -eq 1 ]]; then
  bin_assets+=(
    "casework-${tag}-linux-amd64"
    "caseworkctl-${tag}-linux-amd64"
  )
  image_bin_binaries+=(casework)
  if [[ "${include_operator_tools}" -eq 1 ]]; then
    image_bin_binaries+=(caseworkctl)
  fi
fi
if [[ ("${group}" == "${booking}" || ("${group}" == all && "${include_booking_binary}" -eq 1)) && "${include_booking}" -eq 1 ]]; then
  bin_assets+=("${booking}-${tag}-linux-amd64")
fi
if [[ ("${group}" == all || "${group}" == "${booking}") && "${include_operator_tools}" -eq 1 ]]; then
  bin_assets+=("${booking}ctl-${tag}-linux-amd64")
fi
if [[ "${group}" == all && "${include_booking}" -eq 1 ]]; then
  image_bin_binaries+=("${booking}")
  if [[ "${include_operator_tools}" -eq 1 ]]; then
    image_bin_binaries+=("${booking}ctl")
  fi
fi
if [[ ("${group}" == all || "${group}" == "${notifications}") && "${include_notifications}" -eq 1 ]]; then
  bin_assets+=(
    "${notifications}-${tag}-linux-amd64"
    "${notifications}ctl-${tag}-linux-amd64"
  )
  image_bin_binaries+=("${notifications}")
  if [[ "${include_operator_tools}" -eq 1 ]]; then
    image_bin_binaries+=("${notifications}ctl")
  fi
fi
if [[ "${group}" == all || "${group}" == core ]]; then
  if [[ "${include_rstack}" -eq 1 ]]; then
    bin_assets+=("rstack-${tag}-linux-amd64")
  fi
  if [[ "${include_language_server}" -eq 1 ]]; then
    bin_assets+=("registry-language-server-${tag}-linux-amd64")
  fi
  bin_assets+=(
    "evidence-${tag}-linux-amd64"
    "evidencectl-${tag}-linux-amd64"
    "evidence-oid4vci-${tag}-linux-amd64"
    "registry-manifest-${tag}-linux-amd64"
  )
  image_bin_binaries+=(evidence)
  if [[ "$standard_services" == true ]]; then
    image_bin_binaries+=(evidencectl)
  fi
  if [[ "${include_evidence_oid4vci_image}" -eq 1 ]]; then
    image_bin_binaries+=(evidence-oid4vci)
  fi
  if [[ "${include_evidence_oid4vp}" -eq 1 ]]; then
    if [[ -z "$nightly_tag" || "$group" == core ]]; then
      bin_assets+=("evidence-oid4vp-${tag}-linux-amd64")
    fi
    image_bin_binaries+=(evidence-oid4vp)
  fi
  if [[ "${include_document_generation}" -eq 1 ]]; then
    bin_assets+=("${generation}-${tag}-linux-amd64")
    image_bin_binaries+=("${generation}")
  fi
  if [[ "${include_coordinator}" -eq 1 ]]; then
    bin_assets+=(
      "coordinator-${tag}-linux-amd64"
      "coordinatorctl-${tag}-linux-amd64"
    )
    if [[ "${include_coordinator_image}" -eq 1 ]]; then
      image_bin_binaries+=(coordinator coordinatorctl)
    fi
  fi
  if [[ "${include_session}" -eq 1 ]]; then
    bin_assets+=("registry-session-${tag}-linux-amd64")
    if [[ "${include_session_image}" -eq 1 ]]; then
      image_bin_binaries+=(registry-session)
    fi
  fi
  if [[ "${include_adapter}" -eq 1 ]]; then
    bin_assets+=(
      "adapter-${tag}-linux-amd64"
      "adapterctl-${tag}-linux-amd64"
    )
    if [[ "${include_adapter_image}" -eq 1 ]]; then
      image_bin_binaries+=(adapter adapterctl)
    fi
  fi
  if [[ "${include_documents}" -eq 1 ]]; then
    bin_assets+=(
      "documents-${tag}-linux-amd64"
      "documentsctl-${tag}-linux-amd64"
    )
    if [[ "${include_documents_image}" -eq 1 ]]; then
      image_bin_binaries+=(documents documentsctl)
    fi
  fi
  if [[ "$standard_services" == true ]]; then
    for binary in flow flow-host flow-runtime; do
      bin_assets+=("$binary-${tag}-linux-amd64")
      image_bin_binaries+=("$binary")
    done
  fi
  if [[ "${include_compact}" -eq 1 ]]; then
    bin_assets+=("registry-compact-${tag}-linux-amd64")
    if [[ "${include_compact_image}" -eq 1 ]]; then
      image_bin_binaries+=(registry-compact)
    fi
  fi
fi

if [[ "${include_service_runtime_image}" == true ]]; then
  image_bin_binaries+=(registry-service-runtime)
  if [[ "$standard_services" == true ]]; then
    image_bin_binaries+=(registry-service-tools)
  fi
  if [[ "${group}" == core ]]; then
    bin_assets+=("registry-service-runtime-${tag}-linux-amd64")
  fi
fi

for asset in "${bin_assets[@]}"; do
  chmod 0755 "${repo_root}/dist/bin/${asset}"
done
for asset in "${image_bin_binaries[@]}"; do
  chmod 0755 "${repo_root}/dist/image-bin/${asset}"
done

(
  cd -- "${repo_root}/dist/bin"
  if [[ "${#bin_assets[@]}" -eq 0 ]]; then
    : >SHA256SUMS
  else
    sha256sum -- "${bin_assets[@]}" >SHA256SUMS
  fi
)
if [[ "${group}" == all || "${group}" == service-runtime ]]; then
  (
    cd -- "${repo_root}/dist/image-bin"
    sha256sum -- RELEASE_BUILDER_IMAGE "${image_bin_binaries[@]}" >SHA256SUMS
  )
fi

printf 'built %s release binaries for %s with canonical container paths\n' \
  "${group}" "${tag}"
