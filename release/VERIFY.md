# Verify a Registry Stack release

Current Beta releases use two linked controls. The candidate workflow attests
the exact candidate manifest and bundle. The protected-main publication
workflow verifies those attestations, then keyless-signs one
`SHA256SUMS` file covering every public payload, including the release
manifest, consolidated SPDX SBOM, and security-evidence archive, and publishes
SLSA build provenance for that checksum file. Before promoting any image, it
checks the signature, provenance and complete draft inventory. Registry Stack
Both v0.63.0 and v0.64.0 support new installations only. Verify and install each in separate directories with new databases.

This page is the full audit. To install or update `rstack`, the five steps in
[Check a release](https://docs.registrystack.org/dev/operate/advanced/check-a-release/)
are enough.

## Independent Discovery releases

For a `discovery/vX.Y.Z` release, run the same public verifier:

```sh
release/scripts/registry-release verify-public --tag discovery/vX.Y.Z
```

Its signed inventory names `registry-discovery-vX.Y.Z-release-manifest.json`,
`registry-discovery-vX.Y.Z-SHA256SUMS.sigstore.json`, and
`registry-discovery-vX.Y.Z-SHA256SUMS.intoto.jsonl`. The Git tag includes the
product prefix; asset filenames and image tags do not. Verification checks
the original source, exact artifact closure, signing workflow, provenance,
and Discovery image digest. It does not require this product release to be
GitHub's latest Stack release or require unrelated SDK packages. Binary smoke
verification runs on the unit's supported Linux amd64 platform.

For a Stack release carrying Discovery forward, first authenticate the Stack
checksum chain and its `registry-stack-vX.Y.Z-distribution.json` payload. The
lock records the original Discovery release source, tag, assets, and image
digest. Install that exact pair on Linux amd64 with:

```sh
python3 release/scripts/release_distribution.py install \
  --lock registry-stack-vX.Y.Z-distribution.json --install-dir ./bin
```

The installer checks every downloaded byte against the authenticated lock.
Do not pass an unauthenticated lock: this command consumes the checksum trust
established above; it does not establish the Stack signature itself.

## Install tools

The commands require GitHub CLI, Cosign, `jq`, `crane`, GNU `sha256sum`,
`python3`, and `base64`. GitHub CLI must be 2.68.0 or later: the one that a Linux
distribution packages can be older and lacks `gh attestation verify` or its
options. Pin and record the tool versions used for an audit.

## Download one release

Set an exact published tag and use a fresh directory:

```sh
tag="${RELEASE_TAG:?set RELEASE_TAG to vMAJOR.MINOR.PATCH}"
case "${tag}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "invalid release tag" >&2; exit 1 ;;
esac

mkdir "verify-${tag}"
cd "verify-${tag}"

gh release download "${tag}" \
  --repo registrystack/registry-stack
```

Confirm that GitHub reports a public, non-prerelease release:

```sh
gh release view "${tag}" \
  --repo registrystack/registry-stack \
  --json isDraft,isPrerelease,tagName \
  | jq -e --arg tag "${tag}" \
      '.tagName == $tag and .isDraft == false and .isPrerelease == false'
```

## Authenticate the checksum chain

Verify the one Sigstore bundle before trusting a checksum. Current publication
runs from protected `main`, so that branch is part of the signer identity:

```sh
checksum_bundle="registry-stack-${tag}-SHA256SUMS.sigstore.json"

cosign verify-blob SHA256SUMS \
  --bundle "${checksum_bundle}" \
  --certificate-identity \
    "https://github.com/registrystack/registry-stack/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer \
    https://token.actions.githubusercontent.com
```

Then verify every covered payload:

```sh
sha256sum --check --strict SHA256SUMS
```

`SHA256SUMS` intentionally excludes itself, its Sigstore bundle, and its
provenance bundle.

A release covers many platform assets, and `gh release download` can leave some of them absent,
for example after an interrupted download or a rerun that only fetched a subset. Plain
`--check --strict` then reports each absent file as a failure and exits nonzero alongside the
files it did verify. Verify only the files you downloaded with `--ignore-missing`, then confirm
by name that the files you meant to verify were the ones checked:

```sh
sha256sum --check --strict --ignore-missing SHA256SUMS
```

`--ignore-missing` silently skips an absent file; it does not prove that file is safe to trust
unseen. Before relying on the result, list the checksum file's names and confirm every asset your
deployment path depends on is among the ones actually checked, not among the ones skipped.

## Verify macOS native bundles

Starting with v0.33.0, each macOS arm64 native executable asset is a
checksum-covered `.tar.gz` archive. Its name is the executable asset stem plus
`.tar.gz`, except Registry Manifest, which retains its historical flat
executable format. Every archive is flat and contains exactly one same-stem
executable and `THIRD_PARTY_NOTICES`. Archives for commands linked to
AWS-LC-FIPS contain one or more shared libraries. Starting with v0.44.0,
`rstack` and `discovery` use plain two-file archives. `discoveryctl` requires
its FIPS libraries. `registry-language-server` uses a two-file archive through
v0.62 and requires its FIPS library from v0.63. From v0.63.0, `flow` uses a
plain two-file archive. Both `flow-host` and `flow-runtime` require the FIPS
libraries.
Linux assets and releases through v0.32.0 retain their existing formats.

After authenticating `SHA256SUMS` and checking every payload, run this Bash
check in the download directory. It stops at the first invalid archive and
prints its name without extracting files.

```bash
(
  set -euo pipefail
  : "${tag:?set tag to vMAJOR.MINOR.PATCH}"
  version="${tag#v}"
  IFS=. read -r major minor _ <<<"${version}"
  if ((major > 0 || minor >= 33)); then
    bundles=(*-"${tag}"-macos-arm64.tar.gz)
    test -e "${bundles[0]}"
    for bundle in "${bundles[@]}"; do
      stem="${bundle%.tar.gz}"
      require_libraries=1
      case "${stem}" in
        rstack-* | discovery-v* | flow-v*) require_libraries=0 ;;
        registry-language-server-v*)
          if ((major == 0 && minor < 63)); then require_libraries=0; fi
          ;;
      esac
      if ! tar -tzf "${bundle}" | awk \
        -v executable="${stem}" \
        -v require_libraries="${require_libraries}" '
        {
          if (seen[$0]++) { bad = 1; exit }
          if ($0 == executable) { binaries++; next }
          if ($0 == "THIRD_PARTY_NOTICES") { notices++; next }
          if ($0 ~ /^libaws_lc_fips_[A-Za-z0-9_]+\.dylib$/) {
            libraries++; next
          }
          bad = 1; exit
        }
        END {
          exit (bad || binaries != 1 || notices != 1 ||
            (require_libraries ? libraries < 1 : libraries != 0))
        }
      '; then
        printf 'Invalid macOS archive %s\n' "${bundle}" >&2
        exit 1
      fi
    done
  fi
)
```

Keep every extracted bundle together. The executable loads the adjacent dylibs;
copying only the executable breaks its authenticated runtime closure. On macOS
arm64, `release/scripts/registry-release verify-public --tag "${tag}"` also
extracts one maintained bundle through the closed-roster verifier and runs its
version smoke with loader override variables removed. This proves the packaged
layout starts on that host. The bundled programs use the FIPS build of AWS-LC
with no non-FIPS fallback, but this packaging and smoke test are not a
certification claim about Registry Stack. The bundled `rstack` is the
exception: it needs no library, and links the non-FIPS build of AWS-LC to check
release signatures. `registry-manifest` is not bundled:
it ships as one file and links the non-FIPS build of AWS-LC for its
connection to an X-Road Security Server.

## Authenticate the checksum provenance

Releases from `v0.27.1` publish `registry-stack-${tag}-SHA256SUMS.intoto.jsonl`,
a Sigstore bundle carrying a SLSA build provenance statement whose subject is
`SHA256SUMS`. Verify that it was produced by the protected-main publication
workflow of this repository:

```sh
provenance_bundle="registry-stack-${tag}-SHA256SUMS.intoto.jsonl"

gh attestation verify SHA256SUMS \
  --bundle "${provenance_bundle}" \
  --repo registrystack/registry-stack \
  --signer-workflow \
    registrystack/registry-stack/.github/workflows/release.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
```

Verify both this attestation and the checksums to authenticate the complete
payload inventory. The attestation records the protected-main publication
execution that assembled `SHA256SUMS`; its source revision is the publication
workflow revision, which can differ from the release tag's source. The
candidate attestations and release manifest retain the binding to the payload
build. This checksum attestation alone does not prove how each binary was
compiled.

The asset is required from `v0.27.1`. Published releases through `v0.27.0`
remain verifiable without it. If an earlier release carries the asset, the
public verifier authenticates it too.

## Verify release identity and image bindings

Inspect the compact public release manifest:

```sh
manifest="registry-stack-${tag}-release-manifest.json"

jq -e --arg tag "${tag}" '
  ($tag | capture("^v(?<major>[0-9]+)\\.(?<minor>[0-9]+)\\.(?<patch>[0-9]+)$") |
    {major: (.major | tonumber), minor: (.minor | tonumber), patch: (.patch | tonumber)}) as $version |
  (if ($version.major > 0 or $version.minor >= 63)
   then []
   elif $version.minor >= 39
   then ["breg", "breg-mcp", "breg-review", "casework", "discovery", "evidence", "evidence-oid4vci", "messaging", "registry-render", "scheduling"]
   elif $version.minor >= 38
   then ["breg", "breg-mcp", "breg-review", "casework", "discovery", "evidence", "evidence-oid4vci", "messaging", "registry-render", "relay", "scheduling"]
   elif $version.minor >= 33
   then ["breg", "casework", "discovery", "evidence", "relay", "scheduling"]
   elif $version.minor >= 31
   then ["breg", "casework", "discovery", "evidence", "relay"]
   elif $version.minor >= 30 then ["breg", "casework", "discovery", "evidence", "mint", "relay"]
   elif $version.minor >= 26 then ["breg", "discovery", "evidence", "mint", "relay"]
   elif $version.minor >= 24 then ["discovery", "evidence", "mint", "relay"]
   elif $version.minor >= 21 then ["evidence", "mint", "relay"]
   else ["relay"] end) as $roster |
  ([.distribution_components[]?.images[].name]) as $carried |
  (if ($version.major > 0 or $version.minor >= 63) then ["registry-session"]
   elif $version.minor >= 52 then ["coordinator", "registry-session"]
   else [] end) as $host_images |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 56, 1])
   then ["functions-host"] else [] end) as $functions_host |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 56, 1] and
       $version.major == 0 and $version.minor < 63)
   then ["evidence-oid4vp"] else [] end) as $oid4vp_image |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 57, 0] and
       $version.major == 0 and $version.minor < 63)
   then ["documents"] else [] end) as $documents_image |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 61, 0])
   then ["registry-service-runtime"] else [] end) as $service_runtime |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 61, 0])
   then ["registry-compact"] else [] end) as $compact |
  (if ([$version.major, $version.minor, $version.patch] >= [0, 63, 0])
   then ["registry-service-tools"] else [] end) as $service_tools |
  (($roster + $host_images + $functions_host + $oid4vp_image + $documents_image + $service_runtime + $service_tools + $compact - $carried) | sort) as $image_names |
  ((.schema_version == "registry-stack.release-candidate.v2" and
    (has("distribution_components") | not)) or
   (.schema_version == "registry-stack.release-candidate.v3" and
    (.distribution_components | type == "array" and length > 0))) and
  .repository == "registrystack/registry-stack" and
  .release.tag == $tag and
  (.release.source_sha | test("^[0-9a-f]{40}$")) and
  .workflow.path == ".github/workflows/release-candidate.yml" and
  (.workflow.revision | test("^[0-9a-f]{40}$")) and
  (.workflow.run_id | type == "number") and
  (.workflow.run_attempt | type == "number") and
  (.images | map(.name) | sort == $image_names) and
  all(.images[];
    .final_ref == ("ghcr.io/registrystack/" + .name + ":" + $tag) and
    .candidate_ref ==
      ("ghcr.io/registrystack/" + .name + "-candidate@" + .digest)) and
  .advisory.verdict == "passed"
' "${manifest}"
```

A Stack release that carries a unit forward (see the Discovery section above)
is a schema v3 candidate with a `distribution_components` array. The filter
above accepts that shape and removes each carried-forward unit's images from the
expected Stack roster, so Discovery is absent from `.images` in such a release.
Its identity is instead recorded in `.distribution_components`, and that array
must equal the `components` of the authenticated distribution lock:

```sh
lock="registry-stack-${tag}-distribution.json"

jq -e --arg tag "${tag}" --slurpfile lock "${lock}" '
  $lock[0].schema_version == "registry-stack.distribution-lock.v1" and
  $lock[0].stack_version == ($tag | ltrimstr("v")) and
  $lock[0].components == .distribution_components
' "${manifest}"
```

Equality covers each component's unit, version, `release_tag`, `source_sha`,
manifest name and SHA-256, payload names and hashes, and image `final_ref` and
digest. Verify each carried-forward unit's own release with
`release/scripts/registry-release verify-public --tag <release_tag>`.
A manifest without `distribution_components` skips this step.

Starting with `v0.21.0`, the exact image set is Registry Evidence, Registry
Mint, and Registry Relay. Registry Discovery joins at `v0.24.0`, and Base
Registry Engine joins at `v0.26.0`, Registry Casework joins at `v0.30.0`,
and Registry Scheduling joins at `v0.33.0`. The citizen MCP gateway and review
page (`breg-mcp` and `breg-review`), Registry Messaging, Registry Render, and
the separate Evidence OID4VCI adapter image join at `v0.38.0`.
Registry Relay's final numbered release is `v0.38.0`; releases from `v0.39.0`
omit it from the image and payload rosters. Registry Coordinator binaries join
in `v0.44.0`, as set by `COORDINATOR_BINARY_FIRST_RELEASE`. Its unified Node.js
and Python client namespace also joins in `v0.44.0`, under
`COORDINATOR_CLIENT_FIRST_RELEASE`. Its image, `ghcr.io/registrystack/coordinator`, joins the numbered roster in
`v0.52.0` under `COORDINATOR_FIRST_RELEASE`. From `v0.63.0`,
`COORDINATOR_RETIREMENT_RELEASE` excludes its binaries, installer, component,
client namespaces, image and image evidence. Earlier releases keep their
original inventory. From `v0.63.0`, require exactly five Stack images and
their evidence. These are `registry-service-runtime`, `registry-service-tools`,
`registry-session`, `functions-host` and `registry-compact`. Check the
[shared commands](SERVICE-RUNTIME.md#coverage-and-exceptions) against the
matching native programs. The shared services no longer have individual
image digests. From `v0.63.0`, the citizen services are `registry-mcp` and
`confirmation`, as binaries and as commands in `registry-service-runtime`.
Earlier releases keep `breg-mcp` and `breg-review`. Never edit a signed
manifest or checksum list to translate a name.

Registry Adapter binaries join in `v0.46.0`, as set by
`ADAPTER_FIRST_RELEASE`. Its image is authored and remains held while
`ADAPTER_IMAGE_FIRST_RELEASE` is unset.
The Registry Document Store runtime `documents` and operator tool
`documentsctl` join the payload on all three platforms, with their installer
pair and `rstack` component, from `v0.57.0` under `DOCUMENTS_FIRST_RELEASE`.
Its image, `ghcr.io/registrystack/documents`, packages both binaries and
joins the numbered roster in `v0.57.0` under `DOCUMENTS_IMAGE_FIRST_RELEASE`.
Nightlies never carry it.
`SESSION_FIRST_RELEASE` controls the `registry-session` binary for numbered
Linux amd64, Linux arm64 and macOS arm64 payloads from `v0.51.0`. It is a
standalone asset outside the `rstack` component inventory. The Session image,
`ghcr.io/registrystack/registry-session`, packages that same Linux amd64
executable from `v0.52.0` under `SESSION_IMAGE_FIRST_RELEASE`.
`FUNCTIONS_HOST_IMAGE_FIRST_RELEASE` selects `ghcr.io/registrystack/functions-host`
from `v0.56.1`. It packages the reference Node host with its locked production
dependencies. `EVIDENCE_OID4VP_FIRST_RELEASE` selects the `evidence-oid4vp`
binary (Linux amd64, Linux arm64, and macOS arm64) and
`ghcr.io/registrystack/evidence-oid4vp` image from `v0.56.1`. The frozen
nightly profiles keep their existing inventory.
`BREG_SERVICES_FIRST_RELEASE`, `MESSAGING_FIRST_RELEASE`,
`RENDER_FIRST_RELEASE`, `EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE`, and
the Coordinator release constants in `release/scripts/release_roster.py`
own these boundaries. v0.38.0 also adds the
Linux amd64 Scheduling runtime and `discoveryctl` assets
beside the existing Discovery runtime asset. Earlier releases require a source
build of `discoveryctl`. Mint is retired from `v0.31.0`; historical releases
retain their original roster.

From `v0.61.0`, `SERVICE_RUNTIME_IMAGE_FIRST_RELEASE` selects the Linux amd64
`registry-service-runtime` image for numbered releases. Deploying it is
optional through v0.62.x. Starting with v0.63.0,
verify both the standard runtime and `registry-service-tools`. Each needs
its own digest and SPDX, Syft and Grype reports. Native downloads remain available. Neither selector has a separate download. Nightlies
use their own versioned roster in [NIGHTLY.md](NIGHTLY.md).

From `v0.61.0`, `COMPACT_FIRST_RELEASE` selects the Linux amd64
`registry-compact` binary for numbered releases, which `rstack` installs as the
`compact` component. `COMPACT_IMAGE_FIRST_RELEASE` selects the image
`ghcr.io/registrystack/registry-compact`, which packages that same executable.
Nightlies carry neither.

The final release tags recorded in the manifest must resolve to the same digests
as their candidate bindings:

```sh
while IFS=$'\t' read -r name digest final_ref; do
  case "${name}" in
    breg|breg-mcp|breg-review|casework|coordinator|discovery|documents|evidence|evidence-oid4vci|evidence-oid4vp|functions-host|messaging|mint|registry-compact|registry-render|registry-service-runtime|registry-service-tools|registry-session|relay|scheduling) ;;
    *) echo "unexpected release image: ${name}" >&2; exit 1 ;;
  esac
  resolved_digest="$(crane digest "${final_ref}")"
  if [[ "${resolved_digest}" != "${digest}" ]]; then
    echo "digest mismatch for ${name}: manifest ${digest}, resolved ${resolved_digest}" >&2
    exit 1
  fi
done < <(jq -r '(.images[], .distribution_components[]?.images[]) | [.name,.digest,.final_ref] | @tsv' "${manifest}")
```

For a release that includes the common image, finish the evidence checks
below before using [the verified image digest](SERVICE-RUNTIME.md#use-a-numbered-release).
Stop if the expected image is missing or a tag resolves to a different digest.

## Verify SBOM and security evidence

The consolidated SBOM must identify SPDX 2.3 JSON:

```sh
sbom="registry-stack-${tag}.sbom.spdx.json"

jq -e '
  .spdxVersion == "SPDX-2.3" and
  (.SPDXID | type == "string") and
  (.name | type == "string") and
  (.packages | type == "array")
' "${sbom}"
```

List the security-evidence archive without extracting it over existing files:

```sh
evidence="registry-stack-${tag}-security-evidence.tar.gz"
tar -tzf "${evidence}"
```

Starting with `v0.21.0`, the archive contains image-specific SPDX and Syft
reports and Grype reports for `evidence`, `mint`, and `relay`, joined by
`discovery` from `v0.24.0`, `breg` from `v0.26.0`, and `casework` from
`v0.30.0`, with `scheduling` from `v0.33.0`. Reports for `breg-mcp`,
`breg-review`, `messaging`, `registry-render`, and `evidence-oid4vci` join from
`v0.38.0`, and `evidence-oid4vp` and `functions-host` join from `v0.56.1`. Reports for `documents` join
from `v0.57.0`. From `v0.61.0`, expect the SPDX, Syft and Grype reports for
`registry-service-runtime` and `registry-compact` too. From v0.63.0,
verify all three reports for each of the five images above. Reports for the
individual product images end with v0.62.x.
Coordinator reports apply from
`v0.52.0` until retirement in `v0.63.0`. Mint reports are excluded from `v0.31.0` onward; `v0.19.x` and
`v0.20.x` archives contain those reports for `relay`
only. For a Stack release that carries a unit forward, the archive holds reports
only for the images in `.images`; the carried-forward unit's reports (for
example `discovery`) are in that unit's own release evidence, which
`verify-public --tag <release_tag>` checks. The archive also
contains the advisory verdict used for candidate acceptance. Each report names
the exact candidate digest that was promoted. The archive hash is covered by
the authenticated checksum chain. The candidate workflow also evaluates any
version-4 exception against a temporary export of that exact image rootfs and
requires each inspected file to match the native Syft SHA-256 evidence. The
workflow independently resolves the current candidate digest, cross-checks it
against both scan reports, and verifies the protected source revision in the OCI
labels. The checker also requires the full OCI config's authoritative ordered
`.rootfs.diff_ids` to equal both reports. The libc exceptions then require that
complete ordered DiffID list, the closed production runtime configuration
(`User`, `Entrypoint`, `Cmd`, `WorkingDir`, `Env`, `Healthcheck`, `ArgsEscaped`,
`ExposedPorts`, `StopSignal`, the three current OCI identity labels, and the
fixed runtime UID/GID labels), and each
reviewed file digest in both Syft and the exported rootfs. These are uncompressed
rootfs DiffIDs, not compressed manifest layer digests, and they cover the complete
filesystem, including libraries, interpreters, loader inputs, and symlinks. Each
baseline records the exact reviewed reference image, source revision and
provenance. A reference may be a local reproduction from the read-only rehearsal;
the candidate independently verifies its own image identity and protected source.
A changed DiffID, configuration, path, or digest requires a fresh review and
renewed definition digest. This DiffID-based contract avoids an in-tree manifest-digest self-reference
when the source revision label changes. The temporary rootfs is deleted after the
decision and is not a release asset. `release/OPERATIONS.md` gives the exact
private-candidate recovery and evidence-regeneration procedure for a failed gate.

From `v0.38.0` through `v0.43.0`, the checksum-covered Linux amd64 binary
payload also includes `discoveryctl` and the standalone Scheduling runtime,
alongside their existing runtime and operator artifacts. The full Stack build
roster from `v0.44.0` ships all 20 binary names for Linux amd64, Linux arm64,
and macOS arm64, with all 12 installer pairs, including the `rstack` launcher
and its bootstrap installer. An independent numbered
Discovery release currently ships its two binaries and installer pair for
Linux amd64 only. A Stack release that selects that release carries its exact
published platform inventory forward through the distribution lock and does
not rebuild or relabel Discovery assets for other platforms. The Coordinator
runtime `coordinator`, operator tool `coordinatorctl` and unified Node.js and
Python `coordinator` namespace apply from v0.44.0 until retirement in v0.63.0.
From `v0.46.0`, the Adapter runtime `adapter` and author tool `adapterctl`
join that payload on all three platforms with their installer pair, under
`ADAPTER_FIRST_RELEASE`. The ingestion-job host `adapter-job` is not
released; build it from the release source.
From `v0.57.0`, the Document Store runtime `documents` and operator tool
`documentsctl` join that payload on all three platforms with their installer
pair, under `DOCUMENTS_FIRST_RELEASE`. Earlier releases require a source build.
The v0.63.0 roster adds `flow`, `flow-host` and `flow-runtime` on all
three platforms. Verify all three downloads for your platform and check
each `--version` against the release. The `flow` component of `rstack`
groups these commands. On Linux amd64 the [shared images](SERVICE-RUNTIME.md)
carry the same executables. There is no separate Flow image.

## Verify client registries

Registry Stack v0.22.0 publishes the checksum-covered Evidence and Relay client
packages to npm and PyPI. Registry Stack v0.23.0 and later also publish the
Discovery clients. Starting with v0.26.1, Registry Stack publishes unified
native Node and Python packages. The native Node package is
`@registrystack/client-node` from v0.49.0, when the separate browser and edge package
`@registrystack/client` joins the release. Earlier releases
through v0.26.0 keep their immutable product-specific packages, and those are
not republished under the unified names. With the release assets still in the
current directory, compare every registry version with its release tarball or
wheel:

```sh
version="${tag#v}"
IFS=. read -r major minor patch <<<"${version}"
if (( major > 0 || minor > 26 || (minor == 26 && patch >= 1) )); then
  clients=(stack)
else
  clients=(evidence relay)
  if (( major > 0 || minor >= 23 )); then
    clients=(discovery "${clients[@]}")
  fi
fi

gh api \
  "repos/registrystack/registry-stack/contents/release/scripts/client_registry.py?ref=${tag}" \
  --jq .content \
  | base64 --decode > client_registry.py

for client in "${clients[@]}"; do
  if [[ "${client}" == stack ]]; then
    if (( major > 0 || minor >= 49 )); then
      stem="registrystack-client-node"
    else
      stem="registrystack-client"
    fi
  else
    stem="registrystack-${client}-client"
  fi
  for tarball in \
    "${stem}-darwin-arm64-${version}.tgz" \
    "${stem}-linux-arm64-gnu-${version}.tgz" \
    "${stem}-linux-x64-gnu-${version}.tgz" \
    "${stem}-${version}.tgz"; do
    npm_state="$(python3 client_registry.py npm-state --tarball "${tarball}")"
    if [[ "${npm_state}" != present ]]; then
      echo "missing npm package: ${tarball}" >&2
      exit 1
    fi
  done
  if [[ "${client}" == stack ]] && (( major > 0 || minor >= 49 )); then
    tarball="$(python3 client_registry.py web-npm-name --version "${version}")"
    npm_state="$(python3 client_registry.py npm-state --tarball "${tarball}")"
    if [[ "${npm_state}" != present ]]; then
      echo "missing npm package: ${tarball}" >&2
      exit 1
    fi
  fi
  pypi_state="$(python3 client_registry.py pypi-state \
    --directory . --version "${version}" --client "${client}")"
  if [[ "${pypi_state}" != present ]]; then
    echo "missing pypi package: ${client} ${version}" >&2
    exit 1
  fi
done
```

The npm comparison uses the registry's SHA-512 integrity. The PyPI comparison
uses each file's SHA-256 digest and rejects missing, additional, changed, or
repeated release files.

## Provenance boundary

The candidate manifest records the candidate workflow revision, run, attempt,
source, scans, advisory verdict, and image promotion binding. GitHub artifact
attestations authenticate the candidate manifest and bundle before promotion.
The signed checksum chain authenticates the exact public release inventory.

Releases from `v0.27.1` add one SLSA build provenance bundle for `SHA256SUMS`.
Its absence from an earlier release is not missing release evidence.

## Legacy releases

Historical assets remain immutable. Earlier releases may use per-file `.sig`
and `.pem` pairs, release capsules, candidate receipts, separate digest files,
multiple SPDX files, generic SLSA provenance, or no provenance asset.

Use the verification document committed at the historical tag:

```sh
gh api \
  "repos/registrystack/registry-stack/contents/release/VERIFY.md?ref=${tag}" \
  --jq .content \
  | base64 --decode > "VERIFY-${tag}.md"
```

Do not infer current guarantees for a historical release when its asset
inventory does not provide the required evidence. `v0.8.0` remains an unsigned
historical release.
