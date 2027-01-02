# Registry Stack

[![CI](https://github.com/registrystack/registry-stack/actions/workflows/ci.yml/badge.svg)](https://github.com/registrystack/registry-stack/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/registrystack/registry-stack/badge)](https://scorecard.dev/viewer/?uri=github.com/registrystack/registry-stack)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13372/badge)](https://www.bestpractices.dev/projects/13372)
[![Release](https://img.shields.io/github/v/release/registrystack/registry-stack?include_prereleases&sort=semver)](https://github.com/registrystack/registry-stack/releases)
[![Docs](https://img.shields.io/badge/docs-docs.registrystack.org-blue)](https://docs.registrystack.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Registry Stack helps institutions run registry-facing services over the data
they already hold and the registries they do not hold yet: a
configuration-defined writable registry, signed minimum-disclosure assertions,
a provider index, portable metadata, and audit records, without
turning the registry into a shared database.

This repository is the monorepo source of truth for Registry Stack product code,
release manifests, and docs.

> **Status:** Registry Stack ships versioned `v0.x` releases for self-hosted
> deployments. APIs and deployment contracts may still change before 1.0.
> Adopters should use matching release artifacts and documentation for one
> version.

## Start Here

| Goal | Start here |
|---|---|
| Understand the product | [registrystack.org](https://registrystack.org/) |
| Read the technical docs | [docs.registrystack.org](https://docs.registrystack.org/) |
| Run a product locally with `rstack` (`rstack dev start`) | [Run a project with rstack dev](https://docs.registrystack.org/dev/configure/run-a-project-with-rstack-dev/) |
| Get a first minimum-disclosure assertion | [Registry Evidence overview](https://docs.registrystack.org/dev/start/evidence-quickstart/) |
| Build a writable registry backed by PostgreSQL | [Create and query your first registry](https://docs.registrystack.org/dev/tutorials/first-breg/) |
| Check a permit decision or deploy a procedure for one office | [Registry Flow](products/flow/README.md) |
| Read the reference Kubernetes deployment on K3s | [Reference Helm chart](deploy/README.md) |
| Publish an index of registry providers | [Publish and consume a Registry Discovery index](https://docs.registrystack.org/dev/tutorials/publish-and-consume-discovery-index/) |
| Explore separate and combined product projects | [Individual and combined examples](#explore-individual-and-combined-examples) |
| Read how Registry Studio navigates project documents | [Registry Stack language server](crates/registry-language-server/README.md) |
| Work on the monorepo | See [Development](#development) |
| Review the public roadmap | [ROADMAP.md](ROADMAP.md) |
| Review release evidence | See [Release And External Inputs](#release-and-external-inputs) |

## What It Includes

Choose the products you need. Each has its own deployment contract and tools.

- **Base Registry Engine:** a configuration-defined writable registry backed by
  PostgreSQL. A registry project declares Record Types, relationships,
  constraints, access profiles, Actions, Proposals, and events; the compiler turns it into a
  PostgreSQL schema, a REST API, per-profile permissions, revision history, and
  an audit journal.
  Docs: [Base Registry Engine overview](https://docs.registrystack.org/dev/start/breg-quickstart/).
  Two supporting services run beside it: `registry-mcp`, an MCP gateway a chat
  host uses to read one verified citizen's own data and draft a Proposal,
  and Registry Confirmation (`confirmation`), the page where that citizen
  reviews and submits the draft.
  Docs: [Citizen chat assistant](https://docs.registrystack.org/dev/configure/citizen-chat-assistant/).
- **Registry Evidence:** signed, minimum-disclosure assertions from fixed
  requests to authoritative sources. Version 1 excludes credential lifecycles,
  documents, federation, and a general policy engine.
  Docs: [Registry Evidence overview](https://docs.registrystack.org/dev/start/evidence-quickstart/).
- **Registry Casework:** a bounded human-review service with policies fixed at acceptance,
  accountable tasks, and correlated results. It runs with submitted snapshots
  or read-only current-source context; the producer authorizes later changes.
  Docs: [Registry Casework overview](https://docs.registrystack.org/dev/start/casework/).
- **Registry Booking:** lets people reserve an appointment. It supports
  published openings, exact-time offerings, arrival windows with channel
  subquotas, holds, and accountable appointments, with every capacity decision
  made inside one transaction under a task grant.
  Docs: [Registry Booking API](https://docs.registrystack.org/dev/reference/apis/registry-booking/).
- **Registry Notifications:** sends one email or SMS to one recipient for an
  authorized caller, rendered from a reviewed template through a provider the
  operator connected, and reports what is known about delivery. Why and when
  to send, who the recipient is, and consent to be contacted stay with the
  caller's source of record.
  Docs: [Registry Notifications API](https://docs.registrystack.org/dev/reference/apis/registry-notifications/).
- **Registry Document Generation:** renders a PDF from registry data to the same bytes every
  time, and can seal it with a PAdES signature.
  Docs: [Registry Document Generation overview](https://docs.registrystack.org/dev/start/registry-document-generation/).
- **Registry Adapter:** a governed facade that exposes a standard registry API
  over a source an institution already operates, from reviewed, digest-pinned
  packs. Binaries and installer ship from v0.46.0.
  Docs: [Registry Adapter](products/adapter/README.md).
- **Document Store:** holds document bytes in custody for an owning system
  and releases one exact, verified version to the recipient a document grant
  names. In Beta: binaries and installer ship from v0.57.0.
  Docs: [Document Store](products/documents/README.md).

Registry Evidence reads its sources through reviewed Adapter pack routes, such
as a fixed Base Registry Engine route or another bounded HTTP endpoint, and
keeps its own authorization either way. The stack also
includes Registry Platform shared primitives, the `bregctl`, `caseworkctl`,
`bookingctl`, `notificationsctl`, `adapterctl`,
`evidencectl`, and `discoveryctl` adopter tools, unified Node.js and Python
clients, and release tooling for validating the public source model.

### Explore individual and combined examples

Use the product-owned projects to inspect each component separately:

| Product | Example entry point |
|---|---|
| Base Registry Engine | [Minimal directory, reviewed change, and facility registry](products/breg/examples/README.md) |
| Registry Evidence | [Standalone HTTP assertions](products/evidence/examples/standalone/README.md) |
| Registry Casework | [Standalone snapshot review](products/casework/examples/standalone-decision/casework.yaml) and [current-source review](products/casework/examples/canonical-review/README.md) |
| Registry Flow | [Check a permit decision](products/flow/README.md#check-a-project-offline) or [configure a question for an office](products/flow/owner-exports.md) |
| Registry Booking | [Exact-time project](products/booking/examples/standalone-exact-time/) and [arrival-window project](products/booking/examples/standalone-arrival-window/), with [setup instructions](products/booking/README.md#start-from-an-authored-project) |
| Registry Notifications | [Starter project](products/notifications/examples/starter/) and [local development instructions](products/notifications/README.md) |
| Document Store | [Starter project](products/documents/examples/starter/) with three document policies and event hooks, in Beta from v0.57.0 ([product notes](products/documents/README.md)) |
| Registry Discovery | [Offline catalog project](products/discovery/fixtures/project/README.md) |
| Registry Manifest | [Static publication examples](products/manifest/examples/README.md) |
| Registry Document Generation | [Receipt, certificate, and card bundles](products/document-generation/bundles/), with [compile instructions](products/document-generation/README.md#the-10-minute-path) |

For a combined service, try the [Flow renewal example](products/flow/examples/renewal/).
The register supplies a filing, Casework records a decision and the register
checks the approval before updating the licence. Follow the
[local host guide](products/flow/README.md#run-a-local-permit-decision)
and select `renewal` in place of `permits` in the last command.
You can also try [BReg and Evidence](products/breg/evidence/README.md) or
[BReg and Casework review](products/casework/examples/canonical-review/README.md).

[Registry Flow](products/flow/README.md) runs procedures for one office.
From v0.63.0, `rstack install flow` installs the preview checker and both hosts on Linux amd64, Linux arm64 and macOS arm64.
There is no migration from Coordinator. Keep existing cases on their original installation.
For earlier releases, use the [source instructions](products/flow/README.md#check-a-project-offline).

### Publication and Discovery

Use either component on its own.

- [Registry Manifest](products/manifest/docs/validate-and-render.md) is a publishing toolkit. Check a description offline and publish files such as DCAT 3 JSON-LD without running an index.
- [Registry Discovery](products/discovery/README.md) is a building block for applications. Search a read-only index of sources your operator approved. You can use [independently authored DCAT and OpenAPI files](products/discovery/examples/evidence-dcat/).

Finding a provider grants no access to its records.

### Install a released build

Both v0.63.0 and v0.64.0 require fresh installations. Keep existing work on the original release and use separate databases and directories.
For Linux amd64 containers, [verify both shared images](release/SERVICE-RUNTIME.md) and run one server per container with its own secrets and network rules.

For a server, [check the release](https://docs.registrystack.org/dev/operate/advanced/check-a-release/) first
and install it with `rstack`. From v0.63.0, `rstack` then checks who published each later release.
The installers below compare checksums only.
Check that your release lists the component under the name shown here.
For an earlier release, follow its versioned documentation.

```bash
# Base Registry Engine: breg and bregctl
curl -fsSL https://github.com/registrystack/registry-stack/releases/latest/download/breg-install.sh | bash

# Registry Casework: casework and caseworkctl
curl -fsSL https://github.com/registrystack/registry-stack/releases/latest/download/casework-install.sh | bash

# Registry Booking: booking and bookingctl
curl -fsSL https://github.com/registrystack/registry-stack/releases/latest/download/booking-install.sh | bash

# Registry Evidence: evidence, evidencectl, and evidence-oid4vci
curl -fsSL https://github.com/registrystack/registry-stack/releases/latest/download/evidencectl-install.sh | bash
```

Each installer verifies the binaries against the published `SHA256SUMS` before
writing them to `$HOME/.local/bin`, or to the directory `BREG_INSTALL_DIR`,
`CASEWORK_INSTALL_DIR`, `BOOKING_INSTALL_DIR`, or `EVIDENCECTL_INSTALL_DIR`
names. For other products and the BReg citizen services, find their installers
and check binary availability for your platform in the assets for your
[release tag](https://github.com/registrystack/registry-stack/releases).

From v0.63.0, the servers and operator commands share the container images
`ghcr.io/registrystack/registry-service-runtime` and
`ghcr.io/registrystack/registry-service-tools`. `registry-session`,
`functions-host` and `registry-compact` keep their own. See
[platform support](https://docs.registrystack.org/dev/explanation/known-limitations/#platform-support)
for runtime and installer requirements.
Check the [verified release inventory](release/VERIFY.md#verify-release-identity-and-image-bindings)
before [choosing the optional serving image](https://docs.registrystack.org/dev/operate/#choose-a-serving-image).

```mermaid
flowchart LR
    source["Existing registry source<br/>file, extract, database, platform"]
    manifest["Registry Manifest<br/>describe"]
    breg["Base Registry Engine<br/>hold and update records"]
    evidence["Registry Evidence<br/>minimum-disclosure assertions"]
    discovery["Registry Discovery<br/>index published providers"]
    caller["Approved service or verifier"]

    breg --> caller
    source -. fixed request .-> evidence
    breg -. protected fixed request .-> evidence
    evidence -. signed assertion .-> caller
    evidence -. advertisement .-> discovery
    discovery -. index lookup .-> caller
```

## Repository Layout

- `crates/`: Rust crates and runnable binaries for Base Registry Engine,
  Registry Evidence, Registry Casework, Registry Booking,
  Registry Notifications, Registry Adapter, Registry Document Generation,
  the Document Store, Registry Discovery, Registry Manifest, Registry Platform,
  and the `bregctl`, `caseworkctl`, `bookingctl`, `notificationsctl`,
  `adapterctl`, `documentsctl`, `evidencectl`, and
  `discoveryctl` adopter tools. Base Registry Engine lives in
  `crates/registry-breg` with one `breg` binary, Registry Evidence in
  `crates/registry-evidence` with one `evidence` binary, Registry Casework in
  `crates/registry-casework` with one `casework` binary, Registry Booking
  in `crates/registry-booking` with one `booking` binary, Registry
  Notifications in `crates/registry-notifications` with one `notifications` binary,
  Registry Adapter in
  `crates/registry-adapter` (`adapter`) and `crates/registry-adapter-job`
  (`adapter-job`), Registry Document Generation in `crates/registry-document-generation` with one
  `registry-document-generation` binary, and the Document Store in
  `crates/registry-documents` with one `documents` binary. The citizen
  services beside the Base Registry Engine live in `crates/registry-mcp`
  (`registry-mcp`) and `crates/registry-confirmation` (`confirmation`).
- `products/`: product-owned docs, examples, Docker inputs, specs, security
  material, scripts, performance harnesses, and fixtures that are not normal
  workspace crates.
- `docs/site/`: the public Registry Stack docs site.
- `deploy/`: a reference Helm chart, K3s host bootstrap, and
  installation and recovery tooling for a single-server Kubernetes deployment.
  It sits outside the 1.0 compatibility promise. Release tags carry it in the
  source tree, and no packaged chart is published as a release artifact. See
  the [chart tested scope](deploy/helm/registry-stack/README.md#tested-scope)
  and [GH#497](https://github.com/registrystack/registry-stack/issues/497).
- `release/`: stack release manifests, schemas, import audit records, and public
  release and conformance tooling.
- `external/`: notes for external inputs that intentionally stay outside this
  source tree.

## Development

Prerequisites:

- Rust toolchain from `rust-toolchain.toml`.
- Python 3.11 or later for release helper tests and conformance tooling.
- Node.js 24.11.0 and npm for `docs/site`.

Useful first checks:

```bash
cargo metadata --locked --format-version 1
cargo fmt --check
cargo check --locked --workspace --all-targets
cargo test --locked -p registry-evidence
```

Release source checks:

```bash
python3 -m unittest release/scripts/test_registry_release.py
release/scripts/registry-release validate release/manifests/registry-stack-beta-28.yaml
release/scripts/registry-release audit release/manifests/import-map-2026-06-24.yaml
release/scripts/check-release-source-model.sh
python3 -m unittest release/scripts/test_check_release_source_model.py
```

Docs checks:

```bash
cd docs/site
npm ci
npm test
npm run check
```

The GitHub Actions workflow in `.github/workflows/ci.yml` is the reference for
the current pull request gate.

Major new functionality must include automated tests with the change proposal.
Release candidates are built from exact protected-main source and lockfiles.
Independent repeatability exercises run outside ordinary Beta publication. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the formal test and repeatability
policies.

## Release And External Inputs

Crosswalk remains an external pinned input and is not imported into this
repository. Release builds use the pinned Git dependency declared in the root
workspace manifest and record the exact ref in `release/manifests/*.yaml`.

Historical release manifests retain immutable Registry Atlas and eSignet relay
authenticator refs for releases that used them as lab-only external inputs.

Release evidence lives in:

- `release/manifests/`
- `release/notes/`
- `release/conformance/`
- `release/scripts/`

Release assets are published with an authenticated SHA256 checksum chain. The
exact candidate manifest and bundle are attested and verified before promotion.
See [release/VERIFY.md](release/VERIFY.md) for verification commands and
[release/REPEATABLE-BUILDS.md](release/REPEATABLE-BUILDS.md) for asynchronous
repeatable-build evidence.

## Support And Contribution

Use [GitHub issues](https://github.com/registrystack/registry-stack/issues) for
non-security bugs, questions, and feature discussion. See [SUPPORT.md](SUPPORT.md)
for support expectations and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution
workflow. Before opening a pull request, run the relevant checks from
[Development](#development) and keep changes scoped to the owning crate,
product, docs, or release area. Open issues are triaged with public labels
described in [CONTRIBUTING.md](CONTRIBUTING.md#issue-labels).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md) before opening
a public issue for suspected minimum-disclosure failure, auth bypass, audit
redaction failure, source connector data leakage, or signing key handling bugs.

## License

Registry Stack is released under the [Apache License 2.0](LICENSE).
