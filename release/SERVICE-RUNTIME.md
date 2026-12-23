# Use the optional service runtime

The same image can run BReg, Casework, Coordinator, Messaging or Evidence.
Start one container per product with its own identity, runtime file, state,
secrets and network policy. The only application executable is
`registry-service-runtime`. Its arguments must select one product and an
absolute runtime file, for example `casework --runtime-config /etc/registry-service-runtime/runtime.yaml`.
The image has no administrative CLI, Functions host or compact mode.
To serve several products from one process, see [`registry-compact`](../crates/registry-compact/README.md),
a separate program, in numbered releases from `v0.61.0`.
Use the existing product tools for migrations and administration.

Keep the process environment and mounts under operator control. The
[image review](security/registry-service-runtime-advisory-baseline.json)
assumes the default locale settings and libraries. Review any locale
overrides, extra locale data or native extensions before deployment.

For Evidence in this image, leave `EVIDENCE_LOG` unset for `info`, or set
it to `error`, `warn` or `info`. Replace any native tracing directives
before switching images. The serving executable refuses other values
with exit status 2. It keeps audit writer warnings visible on stderr even
at `error` and excludes dependency traces. The native `evidence serve`
command retains its tracing filter.

## Use a numbered release

The numbered release roster includes this Linux amd64 image from `v0.61.0`.
The default deployment still uses the individual product images. Use those
on earlier releases and nightlies. The tag `bootstrap` is only a
setup marker. It contains no server.

Follow [release verification](VERIFY.md) through the authenticated manifest,
image bindings and security evidence. Stop on any failure. With `tag` and
`manifest` from that procedure, select the published digest for this release.

```bash
set -euo pipefail
runtime_image="$(jq -er --arg tag "$tag" '
  "ghcr.io/registrystack/registry-service-runtime" as $repo |
  [.images[] | select(.name == "registry-service-runtime")] |
  if length == 1 and .[0].final_ref == ($repo + ":" + $tag)
     and (.[0].digest | type == "string" and test("^sha256:[0-9a-f]{64}\\z"))
     and .[0].digest != ("sha256:" + ("0" * 64))
  then $repo + "@" + .[0].digest
  else error("invalid serving image for " + $tag) end
' "$manifest")"
printf '%s\n' "$runtime_image"
```

Use the matching source and add `--service-runtime-image "$runtime_image"`
to the [API-only values helper](../deploy/helm/registry-stack/README.md#one-serving-image-with-separate-processes)
or the [service bundle generator for applications](../deploy/README.md#generate-and-review-a-helm-service-bundle).
Both read `service.yaml`. Keep native product image pins for Jobs,
including migrations and maintenance tasks. Never copy the live serving
image into an administrative Job. Keep Session and the Node.js 24 Functions
host on their own images. Only the serving images and arguments of the
selected products should change.

## Build locally

The following check exports a local OCI layout and refuses registry output.
Run it from the root of a fresh, clean Linux amd64 checkout with no `dist`
directory, Python 3.11 or later, Docker, Buildx v0.33.0 and access to the
[pinned release prerequisites](OPERATIONS.md#pull-pinned-prerequisite-images).

```bash
set -euo pipefail
revision="$(git rev-parse HEAD)"
version="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"
name=registry-service-runtime
RELEASE_SOURCE_SHA="$revision" release/scripts/build-release-binaries.sh \
  --group service-runtime "$version"
binary_sha="$(awk -v name="$name" '$2 == name { print $1 }' dist/image-bin/SHA256SUMS)"
layout="$PWD/dist/$name.oci"
metadata="$PWD/dist/$name.metadata.json"
RELEASE_IMAGE_OCI_LAYOUT="$layout" release/scripts/build-release-image.sh \
  "$name" "localhost/${name}:local" https://github.com/registrystack/registry-stack \
  "$revision" "$version" "$metadata"
python3 release/scripts/verify-service-runtime-image.py \
  --layout "$layout" --metadata "$metadata" --revision "$revision" \
  --version "$version" --binary-sha256 "$binary_sha" --smoke
```

The verifier checks both BuildKit digests, the ordered uncompressed layer
hashes, OCI labels, non-root user, entrypoint, environment, private working
directory, staged executable and notices. It rejects built-in runtime settings,
state files and health checks. Each deployment supplies its own probes.
The smoke loads the checked bytes into Docker
without a tag and runs it by the verified manifest or configuration digest,
depending on the local Docker image store. It checks the version,
refusal of missing or unsupported commands, and refusal of a missing runtime
file for each product. It leaves the untagged image available for local testing.
Use a fresh checkout to repeat the build without overwriting prior outputs.

## Check serving and rollback

The v0.61 advisory rehearsal runs the verified local image by its full Docker
image ID in a disposable internal network. It checks signed Evidence over HTTP,
authorization denials, audit and clean shutdown. The value-free receipt at
`service-runtime/signed-evidence.json` binds that result to the source revision,
canonical image digest and local image ID. Review it with the OCI and scan
evidence, and renew it from the final release source.

Before admitting traffic, compare native and common renders. Check the
workload count, product arguments, endpoints, probes, network policies,
secrets, mounts and native operation images. Verify a BReg-only deployment
without Node. For Evidence, keep the signing proxy and signer isolated.
Pull a published image by the verified digest and use the corresponding
local Docker image ID for local exercises only.

For a positive serving check, use the verified local image ID in the
[signed Evidence exercise](../prototypes/compact/README.md#check-the-serving-image-with-a-signed-answer).
The [reviewed-notice rehearsal](../deploy/examples/business-registration/reviewed-notice/README.md)
checks the other four servers and can resume a waiting review on native
binaries. The [Coordinator example](../deploy/examples/business-registration/README.md#run-with-a-local-service-runtime-image)
exercises the separate Functions host. Retain both image sets with the
reviewed configuration for recovery. A database backup excludes images.

Pass the reviewed-notice receipt from the same image to the
[permit review exercise](../prototypes/compact/README.md#replay-a-reviewed-notice-as-a-permit-review)
to check both signed outcomes against a disposable register. On a disposable
Coordinator host, set `REFERENCE_SERVICE_RUNTIME_CRASH=1` alongside
`REFERENCE_SERVICE_RUNTIME_IMAGE` to check recovery after a committed write
and an interrupted Functions reply.

These checks establish local consistency only. Keep the metadata and staged
checksum with the trusted build. Never treat a copy supplied alongside an
untrusted image as authentication.

For a private source deployment, approve the build under your own policy.
Copy the verified OCI layout to your registry with a tool that preserves
digests. Check that the registry serves the exact `containerimage.digest`
from the verified metadata, including the index if present. Use that
`registry/repository@sha256:…` reference in the
[separate workload procedure](../deploy/helm/registry-stack/README.md#one-serving-image-with-separate-processes).
The local Docker image ID may identify only the configuration.

To roll back, stop admission, drain work and wait for the old Pods to stop.
Regenerate from the same `service.yaml` without `--service-runtime-image`.
Keep the generated product enablement, endpoints, database state and audit
history. Check native readiness, an in-flight request and audit delivery
before reopening. A release downgrade requires a separate review.

These steps return to native images of the same release. They do not return to
an earlier release. Coordinator v0.61.0 creates database schema 10, and an
earlier image cannot open it. It also refuses the schema 8 database of v0.60.x.
To go back across that change, use the old database with the old image. See
[Roll back](../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#roll-back).
