# Changelog

## Unreleased

## 0.63.0

- Usage errors of `discoveryctl` are consistent with those of the other
  operator CLIs. They name the declared argument that is wrong with its value
  name, list the accepted values or the range where these are declared, show
  the usage except when only a value was refused, and point to `--help`. They
  do not repeat what was typed as a value.

## 0.61.0

- BREAKING: `listener.tlsTermination` is now required (adopting the shared
  `PrivateListenerConfig` posture check). Plaintext listeners are limited to
  loopback addresses (`loopback-plaintext` or `development-loopback`); private
  non-loopback binds require `operator-controlled-upstream`. A wildcard
  address also needs `networkExposure: container-private`, and the refusal
  names both settings. v0.60.x refuses `tlsTermination`, so change the binary
  and its runtime file together, including on rollback.
- Use the [DCAT example](examples/evidence-dcat/README.md) to find the signed
  Evidence operation offline. A catalogue listing grants no access.
- The starter declares Discovery in `service.yaml`. Keep the development
  issuer and audience in `dev.yaml`.

## 0.60.0

- Add public DCAT 3 JSON-LD (`dcat-jsonld`) and unauthenticated Eclipse
  Dataspace Protocol 2025-1 (`dsp-2025-1`) catalog sources. Configure each
  source in `origins.yaml` and approve OpenAPI sources in its `contracts`
  list. Upgrade all readers before activating a package with these origins.
- Add `GET /v1/catalog` to browse Evidence, data services and DSP connectors
  with language tags and dataset links. Only DSP connectors carry a
  `participantId`. List DCAT and DSP origins, including those without
  services, with `GET /v1/participants`.
- Add `GET /v1/operations` for public operations from approved OpenAPI
  sources. Each indexed contract has a `contractUrl` and `openapiDigest`.
  Operations without an `operationId` remain visible.
- Add `GET /v1/catalog.jsonld` to export DCAT 3 catalogue records with one
  JSON-LD 1.1 named graph per record. Preserve original service and dataset
  IRIs, isolate claims from distinct origins and omit ODRL offers and policies.
- Add `discoveryctl dsp-dataset` to retrieve and verify a single public dataset
  from a DSP 2025-1 connector (`GET <base>/catalog/datasets/{id}`). Use the
  original dataset ID for retrieval. The command refuses `.` and `..` because
  URL normalization changes the request path. Use `--format json` for the
  versioned report with a `dataset` member. Treat both public origin profiles,
  `contracts`, `dsp`, the four directory routes and `dsp-dataset` as experimental
  in 0.60.
- BREAKING: Startup now requires the full JSON catalogue and JSON-LD
  export to fit the configured limits, including on Evidence-only deployments.
  Before upgrading, mount the candidate package and run the new
  `discoveryctl check --runtime-config runtime.yaml --environment` with the
  deployment variables. Raise `limits.maximumResultRecords` (up to 10,000)
  or `limits.maximumResponseBytes` (up to 16 MiB per response) as needed.
  If either ceiling is too low, reduce the catalogue and build a smaller
  package. Keep the previous deployment running until the check succeeds.
- Identify a failed fetch or invalid publication by its configured origin ID
  in `discoveryctl package`. The diagnostic omits the URL and response body.
- Browse the catalogue, DCAT export, participants and operations through the
  generated TypeScript Discovery client.

- BREAKING: `discoveryctl check` and `discoveryctl package` take the project
  directory as the positional argument `PROJECT` instead of `--project`
  (CFG-CLI-1). Before: `discoveryctl check --project <PROJECT>` and
  `discoveryctl package --project <PROJECT> --output <DIRECTORY>`. After:
  `discoveryctl check <PROJECT>` and
  `discoveryctl package <PROJECT> --output <DIRECTORY>` (and the same positional
  form through `rstack discovery check` and `rstack discovery package`). All
  other flags (`--runtime-config`, `--index`, `--environment`, `--posture`,
  `--format`, `--deny-warnings`, `--output`, and `--revision`) are unchanged.
  Passing `--project` now exits `2` (`discovery.usage.invalid-arguments`)
  without reading or writing files. To recover, remove `--project` and pass the
  project directory positionally. Verify updated scripts offline with
  `discoveryctl check <PROJECT> --posture development` (or `--posture production`
  for production origins), confirming exit `0` and no unexpected diagnostics,
  and verify packaging with
  `discoveryctl package <PROJECT> --output <DIRECTORY>`.

## 0.50.0 to 0.59.0

- BREAKING: Discovery origins, evidence mappings, runtime configuration, and
  packaged indexes now use the `/v1` format IDs. Upgrade Evidence publishers
  so their packages serve `registry-discovery-v1` catalogs, change the
  origins' `profile` values and each authored `apiVersion` to the stable
  spelling, and remove any Relay origins. Build a fresh index with
  `discoveryctl package`, update `package.root` and any
  `package.expectedDigest` pin, and deploy the v1 runtime. Revalidate saved
  selections against the rebuilt catalog and apply current local acceptance
  before using them. The v1alpha1 publication resources remain available for
  offline historical validation.
- Discovery OpenAPI reports the Discovery package version in `info.version`.
- BREAKING: The Rust client's `DiscoveryClientError::UnrecognizedProblem` keeps the problem `type` and the optional `code`, and the Node (`problemType`, `code`) and Python (`problem_type`, `code`) errors carry them. Migration: Match the Rust variant with `{ status, .. }`.
- The Rust, Node, Python, and TypeScript Discovery clients classify a problem by its status, `type`, and `code`, and no longer refuse a known problem whose `title` was reworded.
- A known Discovery problem type that carries a newer code is reported as an unrecognized problem with its `type` and `code` instead of a protocol failure, in the Rust, Node, Python, and TypeScript clients. A code that names a different known problem is still a protocol failure.
- The Node and Python Discovery errors set `code` for a known problem too, from `DiscoveryProblem::code()` in Rust.
- Rust, Node, and Python Discovery errors retain the correlated trace identifier for unrecognized problems when both the body and response header provide it.
- Discovery clients require a string Problem title and classify the response by status, type, and code. Native diagnostics redact unfamiliar identifiers, which callers can still read as structured fields.
- Discovery response records and persisted selection records require named objects. Persisted matched capabilities accept only kind and id.

## 0.49.0 - 2026-12-01

- Add a credential-free TypeScript client for the public Discovery API.

- The Node and Python Discovery clients accept development-marked catalog responses by default. Pass `refuseDevelopmentPeer: true` in Node or `refuse_development_peer=True` in Python to reject them.

- `discoveryctl serve` passes the resolved posture explicitly to the runtime.

- BREAKING: Rust client configurations take a peer policy in `DiscoveryClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- `discoveryctl check --runtime-config` exits 3 with `discovery.runtime.package-refused` for package root lookup failures and unreadable files during package verification. A root lookup failure points to `/package/root` in the offline check and at startup.

- Start a local development run from the starter with `rstack dev start`.

- BREAKING: An undeclared posture is production. Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs. `rstack dev` sets it for you.
- BREAKING: `check` without a declared posture reports development settings as errors. Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: `discoveryctl --allow-loopback` is removed and the runtime refuses loopback URLs in production. Migration: Use --posture development for local catalogs, and publish https URLs for production.
- BREAKING: `/ready` gains `posture` and `developmentSettings`. Migration: No change for probes that read the status code.
- BREAKING: Development responses carry `Registry-Posture: development` and production refuses development peers. Migration: Point production runtimes at production peers.
- `discoveryctl package` names a development-marked provider as the cause when it refuses one in production.

## 0.47.0 - 2026-11-21

- BREAKING: in `origins.yaml` (`DiscoveryOrigins`), `origins` is a mapping
  from each origin id to the rest of its entry, held in id order, not a list
  of entries with an `id` member. The list form and an inner `id` are
  refused with a finding that names the replacement. A repeated key is a
  `yaml.duplicate-key` finding at the repeat, replacing
  `discovery.origins.duplicate-origin-id`. Findings name the origin by id,
  `/origins/evidence-one/catalogUrl`, not by index. The schema bounds the
  mapping with `maxProperties` 128. The published provider-publication
  profile is unchanged.
- BREAKING: in `origins.yaml` (`DiscoveryOrigins`), `origins[].originId` ->
  `origins[].id`, as a pre-1.0 cleanup. The old key is refused as an unknown
  key. The id is now a local identifier: a lowercase letter, then up to 63
  lowercase letters, digits, `_` or `-`. Uppercase letters, `.`, a leading
  digit and ids longer than 64 characters were accepted before and are now
  refused at `/origins/N/id`. The `discovery.origins.invalid-origin-id` finding
  is gone; the shared local identifier check reports instead.
- `origins[].enabled` is optional and defaults to `true`. `enabled: false`
  still leaves an origin out of `discoveryctl package`.
- For an origin whose id already fits, the index, the resolve API and record
  ids are unchanged: the published member stays `originId`, and a record id
  hashes the same inputs as before. An origin renamed to fit publishes its new
  id as `originId`, so its record ids change too. Tell consumers that pin that
  `originId` to re-pin it.

- BREAKING: `discoveryctl api --client` is removed. Pass `--url URL --header @FILE`
  with a bearer header file, or use a saved `--connection`.

## 0.46.0 - 2026-11-08

- The serving binary installs its stop-signal handlers before it binds the
  listener, so a handler that cannot be installed refuses startup. If a signal
  stream later ends because the runtime's signal driver is gone, shutdown now
  proceeds gracefully instead of failing with the Discovery shutdown signal
  error. SIGTERM and Ctrl-C remain the signals that stop the process.

## 0.45.0 - 2026-11-03

- BREAKING: `discoveryctl` adopts the shared report envelope. `status` `passed`
  and `failed` become `complete` and `domain-refusal`. Machine-readable reports
  open with `ok`, `command`, `status`, `apiVersion` and `kind`, command members
  are flat, and every report carries the binary's displayed `version` and a
  `diagnostics` array. `status` is `complete`, `domain-refusal`, `usage-error`
  or `operational-failure`, matching exit codes 0 through 3. Command-specific
  results such as `declined` or `ready` move to `outcome`. An internal failure
  is reported as `discoveryctl.internal-error` and exits 3.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.

## 0.44.0 - 2026-10-27

- `discoveryctl check --project` reads an optional `check-acceptances.yaml`.
  An exact, reasoned acceptance keeps its warning visible while allowing
  `--deny-warnings` to pass; errors remain refusals.

## 0.43.0 - 2026-10-21

- BREAKING: the current provider-publication parser rejects prohibited display
  controls and Unicode noncharacters in `title` and `description`. Remove the
  character from the field named by the current tooling before rebuilding the index. The
  immutable v1alpha1 schema, context, and SHACL bytes are unchanged; historical
  schema acceptance alone does not establish current parser acceptance.

## 0.42.0 - 2026-10-20

- BREAKING: the Discovery Node.js binding and the `@registrystack/client`
  facade no longer export `validateSelection`, and the Python binding no
  longer exports `validate_selection`. Both were deprecated aliases for the
  structural check, and the name read like a trust decision. Migration: call
  `validateSelectionStructure` in Node.js and `validate_selection_structure`
  in Python; the behavior is unchanged.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Registry Discovery client, requires Python 3.11 or later: its
  `Requires-Python` is `>=3.11` (was `>=3.10`), and its wheels are built
  against the Python 3.11 stable ABI and named `cp311-abi3` (was `cp310-abi3`).
  Python 3.10 is no longer supported. Migration: run Python 3.11 or later.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Registry Discovery client, requires Node.js 24.11.0 or later:
  its `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.

## v0.40.0 - 2026-10-11

- Runtime file flags use the help text "Runtime configuration file" and
  show `ABSOLUTE_FILE` wherever an absolute input path is required.

- BREAKING: the Node.js and Python bindings carry the transport kind
  `response-too-large` (was `response_too_large`), the word the shared HTTP
  primitives now write (CFG-NAME-2). Migration: compare against the new
  word. No file an adopter writes changes.
- BREAKING: `origins.yaml` and mapping files are read by the shared
  configuration reader. They refuse `${...}`, unknown, duplicate, and null
  keys, and a repeated `evidenceTypeIds` entry, at the line and column of
  each; each file holds at most 1 MiB (a mapping file was allowed 20 MiB,
  and a mapping above 1 MiB is not supported in this release) and
  `catalogUrl` at most 2048 characters.
- BREAKING: the index opens with
  `apiVersion: id.registrystack.org/formats/discovery/index/v1alpha1` and
  `kind: DiscoveryIndex`. Rebuild every package with `discoveryctl package`
  and repin `package.expectedDigest`.
- BREAKING: `discoveryctl check` prints the shared diagnostics and a summary
  line, writes the shared ctl report with `--format json`, and checks one
  runtime file (`--runtime-config`) or one index (`--index`) on its own.
- BREAKING: the Node and Python Discovery bindings spell `DiscoveryClientError`
  `kind` values (`no-matching-service`, `ambiguous-selection`,
  `no-matching-alternative`, `ambiguous-alternative`, `capability-mismatch`,
  `local-acceptance-refused`, `selection-changed`) and `problem` values
  (`invalid-request`, `not-found`, `result-bound-exceeded`) in kebab-case.
- The origins, evidence-mapping, and runtime JSON Schemas are generated from
  the reader types and take their identifiers on id.registrystack.org.
- BREAKING: `runtime.yaml` declares
  `apiVersion: id.registrystack.org/formats/discovery/runtime/v1alpha1`.
  The earlier `registry.registrystack.org/discovery-runtime/v1alpha1` is
  refused as `config.retired-api-version` at `/apiVersion`, and the message
  names the replacement. Edit the first line of every runtime file.
- BREAKING: `origins.yaml` and mapping files open with `apiVersion` and
  `kind` instead of `schemaVersion`: an origins file writes
  `apiVersion: id.registrystack.org/formats/discovery/origins/v1alpha1` and
  `kind: DiscoveryOrigins`, a mapping file
  `apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1alpha1`
  and `kind: DiscoveryEvidenceMapping`. `schemaVersion` is refused as
  `config.removed-key`, and the message names the two lines to write.
  Replace the first line of each file; the packaged index is unchanged.
- BREAKING: the two `runtime.yaml` timeouts are written in milliseconds.
  `limits.requestTimeoutSeconds` is `listener.requestTimeoutMilliseconds`
  and `limits.shutdownTimeoutSeconds` is `limits.shutdownGraceMilliseconds`,
  each from 1000 to 300000. The old keys are refused as
  `config.removed-key` with the replacement named. Move the request timeout
  under `listener`, rename both keys, and multiply each value by 1000.

Migration steps and the diagnostic code table:
[`release/notes/config-conventions/discovery.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/discovery.md).
