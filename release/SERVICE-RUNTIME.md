# Build the optional service runtime locally

The same image can run BReg, Casework, Coordinator, Messaging or Evidence.
Start one container per product with its own identity, runtime file, state,
secrets and network policy. The only application executable is
`registry-service-runtime`. Its arguments must select one product and an
absolute runtime file, for example `casework --runtime-config /etc/registry-service-runtime/runtime.yaml`.
The image has no administrative CLI, Functions host or compact mode.
Use the existing product tools for migrations and administration.

For Evidence in this image, leave `EVIDENCE_LOG` unset for `info`, or set
it to `error`, `warn` or `info`. Replace any native tracing directives
before switching images. The serving executable refuses other values
with exit status 2. It keeps audit writer warnings visible on stderr even
at `error` and excludes dependency traces. The native `evidence serve`
command retains its tracing filter.

This image is outside both the numbered release and nightly inventories.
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

If your policy requires a published image, use the native images in the
[authenticated release manifest](VERIFY.md#verify-release-identity-and-image-bindings).
Publishing the common image first requires
[image onboarding](OPERATIONS.md#onboard-a-new-release-image), including the
versioned inventory, advisory review and private candidate.
