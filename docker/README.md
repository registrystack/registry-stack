# Development images

Distroless container images for the `evidence` and `casework` services, built
entirely inside Docker from the repository root:

```sh
docker build -f docker/Dockerfile --target evidence -t registry-evidence .
docker build -f docker/Dockerfile --target casework -t registry-casework .
```

These locally built images are **not release evidence**. From `v0.63.0`,
releases publish the Evidence and Casework servers in
`ghcr.io/registrystack/registry-service-runtime:<tag>`. Pass the server name
before its arguments, as
[Choose a service image](../release/SERVICE-RUNTIME.md) shows. Releases from
`v0.21.0` through the 0.62 line publish `ghcr.io/registrystack/evidence:<tag>`.
Take `<tag>` from the
[latest release](https://github.com/registrystack/registry-stack/releases/latest)
or the release you run.
Published images are assembled from
`release/docker/` with byte-reproducible binaries built outside Docker by
`release/scripts/build-release-binaries.sh`. Published deployments should pin
the selected image by the digest recorded in the release manifest.

Releases from `v0.21.0` up to and including the 0.38 line also published
`ghcr.io/registrystack/relay:<tag>`. No later release does, and the tooling in
this directory does not support that image; the
[Registry Relay retirement decision](../docs/site/src/content/docs/decisions/registry-relay-retirement-2026-10-03.mdx)
gives the support boundary.

## Build architecture

All targets share one multi-stage file using
[cargo-chef](https://github.com/LukeMathWalker/cargo-chef) so dependency
compilation is an ordinary image layer, cacheable by registry-backed or CI
layer caches across ephemeral runners (which BuildKit `--mount=type=cache`
mounts are not). Each binary has its own recipe filtered to its transitive
dependency closure (`cargo chef prepare --bin`), so a manifest change in an
unrelated workspace member (for example Scheduling) invalidates none of these images, and
none of the images compiles heavyweight dependencies it does not use.

## Running Casework locally

Create and validate an authored project, then package its exact policy inputs:

```sh
cargo run --locked -p registry-caseworkctl -- init deploy/casework-authoring \
  --template standalone-decision
cargo run --locked -p registry-caseworkctl -- check deploy/casework-authoring
cargo run --locked -p registry-caseworkctl -- package \
  deploy/casework-authoring --output deploy/casework-package
```

Copy the generated `runtime.example.yaml` to a private runtime file and set its
`package.root` to `/etc/registry-casework/package`, its file secret root to
`/run/secrets/registry-casework`, its audit path below
`/var/lib/registry-casework`, and `listener.bind` to a container-private address.
Supply PostgreSQL URLs through the secret references already declared in that
file. The runtime file and secrets stay outside the image.

Startup refuses the runtime file unless it and every directory above it, as the
container sees them, are owned by root or the runtime user (UID 65532 in the
images) and not writable by group or others. A symbolic link anywhere in the path
is refused. Casework and Evidence both apply this rule. A single-file mount sits
under directories the image owns, so when you have finished editing the file,
give it to that user:

```sh
sudo chown 65532:65532 '<runtime-file>'
sudo chmod 0400 '<runtime-file>'
```

Build and run the source image directly, or use the maintained Compose adapter:

```sh
docker build -f docker/Dockerfile --target casework -t registry-casework .
docker compose -f docker/compose/docker-compose.casework.yaml up
```

The Compose adapter requires `CASEWORK_RUNTIME_CONFIG_FILE`, `CASEWORK_PACKAGE_DIR`,
and `CASEWORK_SECRET_ROOT`. It mounts the local audit directory on a named
volume and publishes no host port by default.

The builder and runtime base images are pinned to the same digests the rest
of the repository uses: `rust:1.95-trixie` and
`gcr.io/distroless/cc-debian13:nonroot`. Both final images run as the
distroless `nonroot` user (UID and GID 65532) with no shell or package tools.
The official images have the same nonroot runtime identity and publish it as
the machine-readable `org.registrystack.runtime.uid` and
`org.registrystack.runtime.gid` OCI labels.

## Running Evidence locally

The runtime file, governed bundle, and secret root are startup-only
artifacts; mount them read-only under `/etc/registry-evidence`. The image
expects the operator runtime at `/etc/registry-evidence/runtime.yaml`, which
its default command passes as `--runtime-config`. The runtime's `package.root`, secret
provider `root`, audit `path`, and any `trustProfiles.*.caBundleFile` are
validated absolute paths, interpreted inside the container: every one of
them must resolve to a mount. Point the audit destination under
`/var/lib/registry-evidence`, which is writable by the nonroot user, and
give it a named volume; the audit file is durable state that must outlive
the container.

The default Evidence listener accepts only loopback, RFC 1918 private IPv4,
or IPv6 unique-local addresses. A container deployment may instead declare
`listener.networkExposure: container-private` and bind `0.0.0.0` or `::`.
That explicit mode treats the container network and upstream TLS proxy as the
operator-owned exposure boundary. It still rejects concrete public addresses,
hostnames, and multicast addresses. The metrics listener follows the same rule through `metricsListener.networkExposure`, so `container-private` also lets it bind a wildcard address.

This example mounts a whole directory, so the
[runtime file rule](#running-casework-locally) covers that directory as well as
`runtime.yaml`. Give both to the runtime user first:

```sh
sudo chown 65532:65532 deploy/evidence deploy/evidence/runtime.yaml
sudo chmod 0755 deploy/evidence
sudo chmod 0400 deploy/evidence/runtime.yaml
docker network create registry-evidence-net
docker run --rm \
  --network registry-evidence-net \
  -v "$PWD/deploy/evidence:/etc/registry-evidence:ro" \
  -v evidence-audit:/var/lib/registry-evidence \
  registry-evidence
```

with `listener.bind: 0.0.0.0:8080` and
`listener.networkExposure: container-private` in `runtime.yaml`. TLS and
public exposure are upstream concerns by design; front this listener with your
operator-network proxy. `evidence check` validates the bundle offline, without serving.
Add `--require-runtime-dependencies` in the target container to prove audit
writability, signer readiness, source credentials, and JWKS reachability:

```sh
docker run --rm -v "$PWD/deploy/evidence:/etc/registry-evidence:ro" \
  -v evidence-audit:/var/lib/registry-evidence \
  registry-evidence check --runtime-config /etc/registry-evidence/runtime.yaml \
  --require-runtime-dependencies \
  --require-audit-under /var/lib/registry-evidence
```

`--require-audit-under ABSOLUTE_DIRECTORY` adds one further proof: the
configured audit sink has to resolve at or below the directory the deployment
declares persistent. Evidence resolves its own configured destination exactly
as startup does, canonicalizing the declared root and the deepest existing
ancestor of the sink before comparing, so a sink configured outside the
declared root, and an existing symlink inside the root that leads out of it,
both fail closed. The option proves containment only; the destination writability
checks still have to pass.

For a Compose deployment containing one or more Evidence services, use
`docker/runtime-preflight.py` to verify the container posture first and
then run each service's native check in its actual mounts and network. The
preflight rejects host or shared network namespaces, entrypoint or command
overrides, alternate Evidence configuration paths, privileged mode,
replacement builds, added capabilities or supplementary groups, host devices,
any security option other than one `no-new-privileges` entry, multiple
replicas, lifecycle hooks, dynamic-loader overrides, inherited mounts,
executable- or library-shadowing mounts, writable configuration or secret
trees, anonymous audit volumes, service-level tmpfs, any long-form
tmpfs except the required read-only mount at `/dev/shm`,
driver-option-backed named volumes, and healthchecks that run anything but the
product's own executable as a command. Docker's
implicit writable `/dev/shm` would otherwise let an unused durable audit
volume hide an ephemeral configured sink. With `/dev/shm` read-only, the fixed
nonroot identity, and the read-only root filesystem, the audit root is the only
usable regular-file write lane. It may be a Docker-managed local named volume
with no driver options or an explicit bind outside known ephemeral host paths.
The preflight then hands that validated root to each
native check as `--require-audit-under`, which splits the proof along the
ownership boundary: the adapter owns storage persistence and never reads
product configuration, while the product owns configuration resolution and
never infers which mounts are durable. Neither a durable mount sitting unused
beside an ephemeral configured sink nor an existing symlink leading out of the
mount satisfies both halves. The root handed over must be an absolute directory
below `/`, since `/` would be a containment assertion no configured sink can
fail. A passing run states the limit of that proof: each sink resolves inside
the declared mount, and whether the storage behind the mount survives is not
proven. An image whose check command does not support
`--require-audit-under` fails the preflight, which names that service and the
missing support instead of reporting a generic failure. The preflight never
drops the assertion to accommodate such an image.

Every native check runs under a bounded deadline. It defaults to 1800 seconds
to allow runtime dependency checks to complete, and `--native-check-timeout-seconds SECONDS` selects
any deadline from 30 to 21600 seconds. An expired deadline names the service
that exceeded it and fails the preflight.

The preflight never starts Compose services or their declared dependencies.
Each native check uses `docker compose run --rm --no-deps` and consumes the
exact rendered Compose JSON already validated by the static pass, rather than
re-reading mutable Compose or environment files. Dependencies required by a
native check must already be available in the deployment network.

## Health probes

Evidence serves `GET /health` and expects an operator-owned HTTP probe. The
image does not guess which listener address is reachable from the container
namespace.

A Compose healthcheck is a command Docker runs inside the container as the
service identity, so the preflight validates it: absent, explicitly disabled,
or the product's own executable run through `CMD`. A shell form is refused,
and the distroless images have no shell to run it with.

For an approved Evidence release or candidate, use the operator-owned
[Compose adapter](compose/README.md), pin the reviewed image digest, and run
`evidence check --require-runtime-dependencies` inside the target container context.
