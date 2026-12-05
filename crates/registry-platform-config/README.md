# registry-platform-config

Shared runtime configuration for maintained Registry Stack runtimes: one
loader for the operator `runtime.yaml`, the configuration blocks every runtime
spells the same way, and the `secret:` reference resolver. Each product still
owns and validates the rest of its configuration contract.

Secret consumers use `SecretResolver::resolve_reference` for bounded values
without NUL bytes. Cryptographic consumers use `resolve_binary_reference` for
opaque key files, which preserves every byte, including zero bytes. Both paths
apply the same provider allowlist, regular-file checks, size bounds, redacted
diagnostics, and zeroization. The consumer validates its key format and
length; the resolver does not decode, trim, or reinterpret file contents.

A secret file is read through one rule, with two explicit widenings described
below. The name may be a relative link that
stays below `secretProviders.file.root` (downward steps only, at most 8 links,
no `..`, no absolute target). The file it reaches must be a regular file with
one hard link and no write access for others, and either owned by the runtime
user with mode 0400 or 0600, or owned by root with no bit outside 0640 when the
runtime is not root. A process that declared development loads a file whose
read or mode bits are too loose and logs one warning per check. Every other
refusal holds in both postures. A refusal is a `SecretError::UnsafeFile`
carrying a `SecretFileCheck`, whose `code()` is `platform.secret-file.<check>`,
and `SecretError::suggested_action()` gives the fix for any failure.
`SecretResolver::inspect_reference` runs the same checks without reading the
bytes.

The file provider's `mountPolicy: compose-native` also accepts a root-owned,
single-link file at mode exactly 0444, the Docker Compose secret mount shape.
It is an explicit production setting: startup, `check` and the `provision`
tools report it. A public document, such as a static JWKS or a CA bundle, is
read with `resolve_public_document`, which keeps the walk, owner, link and
write checks but lets group and others read the file. Its refusals are
`SecretError::UnsafePublicDocument`, worded for a public document, and it
refuses a file holding a PEM private key block
(`SecretError::PrivateKeyInPublicDocument`). `inspect_public_document` checks
one without reading it.

## Service authoring

`service_compiler` projects authored service inventory into development plans.
The opt-in `service-authoring` feature exposes `service_authoring`, which
inspects the owning products' offline compiler reports to resolve review
wiring. The CLI selects the local authoring executables.

## Loader

`RuntimeConfigLoader` reads one runtime configuration file named by an
absolute path, through the shared configuration reader in
`registry-platform-yaml`. It refuses:

- a relative path, or one with `.` or `..` components;
- a symbolic link in any path component;
- anything but a regular file, or one over the size bound (1 MiB,
  `yaml.too-large`; the reader refuses a larger document whatever the
  bound);
- an empty file, or one that holds only comments, as a missing envelope
  (`config.missing-envelope` at line 1, column 1);
- text that is not UTF-8, and YAML outside the reader's subset: more than one
  document, a root that is not a mapping, a non-string key, a duplicate key,
  a YAML tag, or an anchor or alias;
- an `apiVersion` or `kind` other than the product's literal envelope, before
  anything else in the document is looked at;
- a key the product removed, naming the key that replaced it;
- a key the product's configuration type does not declare;
- a null member (`null`, `~`, or a key with nothing after it): leave the key
  out instead.

A product may also require trusted ownership: every ancestor directory and
the file must be owned by root or the runtime user. Production refuses group
and other write permission. Development allows group write permission. Both
postures allow a root-owned sticky ancestor.

Every refusal names the file, the field, and the fix, and never repeats a
configured value. A `RuntimeConfigError` carries the reader's diagnostics
(`diagnostics()`), each with a two-segment code, a JSON pointer, a line and
column, a message, and a suggested action; its `Display` renders every one of
them in the human form `error[code] file:line:col /pointer`. A consumer
classifies a refusal by a diagnostic's `code`; `deciding_diagnostic()` is the
one it words the refusal from, and `UNAVAILABLE_CODE` is the code of a file
that cannot be read. A refusal found before the reader ran carries one
`platform.runtime-config.*` diagnostic.

## Environment substitution

While reading, the loader substitutes environment expressions inside string
values of `runtime.yaml`, in place, so a diagnostic about a substituted value
points at the expression in the file:

- `${VAR}` requires `VAR` to be set and non-empty;
- `${VAR:-default}` uses `default` when `VAR` is unset or empty;
- `${VAR:?message}` refuses when `VAR` is unset or empty. The refusal names
  `VAR` and withholds `message`, because the message is configured text.

Comments are never substituted, a substituted value stays a string, so it
never fills a number or a boolean, and substitution runs once, so a value that
itself looks like an expression is kept as written. A `${` followed by
anything but a name character or `}` is text; an expression without its
closing brace, or with a name that is not letters, digits, and underscores
starting with a letter or underscore, is refused. There is no escape syntax:
a literal `${...}` reaches the configuration as the value of a variable. An expression is refused in a key, in `apiVersion` or `kind`, inside
a field whose name ends in `Ref` or `Refs` or anywhere beneath one (a secret
reference names a provider, and the provider reads the value), and anywhere
under `secretProviders`, because a provider setting chooses which secret a
reference resolves to. A refusal names the variable but never its value or a
`${NAME:?message}` message.

Authored package files are not substituted.
`reject_environment_expressions_in_authored_yaml` reads an authored document
with the same reader and refuses one that carries an expression in a key or
a value, and refuses text it cannot read rather than letting it pass
unchecked. Its refusals carry the `authored_config.environment_expression` and
`authored_config.syntax` codes.

The effective digest of a loaded file is the `sha256:` label of the canonical
JSON of the substituted document, so a comment or formatting change does not
change it.

## Secret references

`registry-platform-yaml` owns the pure `SecretReference` grammar, provider
discriminator, redacted debug form, serialization, and schema. This crate keeps
the runtime facade that maps parse failures to `SecretError` and resolves an
accepted reference through the explicitly enabled environment or file provider.

## Shared blocks

`blocks` holds the sections each runtime embeds unchanged:

- `SecretProvidersConfig`: `file.root` enables `secret:file/name`, and
  `environment: {}` enables `secret:env/NAME`. At least one must be declared,
  and a reference to an undeclared provider is refused. `file.mountPolicy`
  is the Compose mount setting above, and `compose_native_mounts()` lets a
  product whose contract keeps the strict rule refuse it.
- `StrictSecretProvidersConfig`: the same providers without `mountPolicy`, for
  operator-local files read outside any runtime, such as saved CLI
  connections and task connections.
- `DatabaseConfig`: `runtimeUrlRef`, `migrationUrlRef`, and an optional
  `caBundleRef`. `DatabaseMember` names each of them and reads it with the
  rule it takes: the CA bundle as a public document that must be UTF-8 text,
  each URL as a secret.
- `DestinationTransport`: `verified-tls`, `loopback-plaintext` or
  `private-network-plaintext`. Only the last is an explicit production setting.
- `PrivateRanges`: the `allowedPrivateCidrs` list of `PrivateRange` values from
  `registry-platform-loopback`, canonical, private, unrepeated, at most 16. A
  repeated range is refused at decode. Every other refusal is a
  `platform.destination.*` diagnostic from `check` or `check_file`, and
  `ranges` returns the ranges only when none is refused.
- `JwksSource`: `type: discovery` (the default) with no other member,
  `type: uri` with checked `Url` member `uri`, or `type: static` with `documentRef`.
- `OidcIssuerConfig`: a checked `Url` issuer, audience, and `JwksSource`.
  The issuer text stays exactly as written for token comparison. Rust callers
  constructing either URL field use `registry_platform_yaml::Url::new`; the
  product's HTTPS and supervised loopback rules still apply afterward.
- `CallerIssuers`: the `issuers` map from an issuer id to an entry that holds a
  `CallerIssuerCore` (issuer, audience, key source, `accessTokenType`,
  `scopeClaim`, `allowedClients`, an optional `actorKind` or
  `clientActorKinds`). The members that relax something are `Stated` values:
  they never refuse, and the loader hands each one to the posture report with
  its pointer and position. `CallerIssuers::check` reports the problems of the
  set, such as two entries naming one issuer or a client admitted by two.
- `PackageConfig`: an absolute `root` and an optional `expectedDigest` pin.
- `ListenerConfig` and `PrivateListenerConfig`: `bind` as `host:port` with an
  IP address host, and for private listeners the declared TLS termination and
  network exposure.
- `MetricsListenerConfig`: `bind` as `host:port` and an optional
  `networkExposure` (`private-address` by default, or `container-private`,
  which also permits the unspecified address). `check_metrics_bind` and
  `check_metrics_bind_address` take the exposure.
- `TaskGrantStatusConfig`: one `taskGrantStatus` entry naming a task
  authority's issuer, its base URL and status route, and the runtime's own
  private-key JWT credentials for the status check. `statusPath` and
  `statusScope` default to Casework's route and scope.

- `ObjectStorageConfig`: one S3-compatible bucket: a checked `url`, `bucket`,
  `region`, `pathStyle` (default `true`), `accessKeyIdRef`,
  `secretAccessKeyRef`, optional `sessionTokenRef` and `caBundleRef`, and
  `attemptTimeoutMilliseconds` (default 10000, from 100 to 60000).
  `registry-platform-objectstore` applies the HTTPS and loopback rules.
- `AttachmentVerifierConfig`: one HTTP content verifier: a checked `url`,
  `authorizationRef`, `policyId`, and `attemptTimeoutMilliseconds`. The block
  has no default; a product that makes verification optional states its own
  disabled form beside it.
- `UrlHookDestinationConfig`: one signed URL hook destination: a checked
  `url`, an optional `transport`, `allowedPrivateCidrs`, `hmacSha256KeyRef`,
  optional `previousHmacSha256KeyRef` for rotation,
  `attemptTimeoutMilliseconds` (default 5000, from
  100 to 10000), and `maximumAttempts` (default 8, from 1 to 20). A product
  holds them as a map of at most 128 entries keyed by a local identifier
  through `url_hook_destinations`. `registry-platform-hooks` activates the
  block through the shared destination selector: https, http on a loopback
  host, or http inside the declared ranges under
  `transport: private-network-plaintext`.
  Keep `hmacSha256KeyRef` stable during rotation because the binding digest
  includes it. The digest excludes `previousHmacSha256KeyRef`. Omit that
  member when there is no previous key. Activation resolves both references
  as exact binary keys when both are configured and refuses reused key bytes.

## Project check acceptances

Adopter tooling calls `apply_check_acceptances(project_root, &mut report)`
once after collecting project diagnostics. It adds portable scopes and reads
the optional `check-acceptances.yaml` under the shared authored-file policy.
The file must be a readable regular file; a missing file means no acceptances.
Each entry accepts one exact warning code and scope, with a required reason.
Invalid files add errors to the report. Errors remain blocking; accepted
warnings retain their severity and explanation in the report and do not
contribute to `--deny-warnings`. There is no expiry or automatic reapproval.

## Package

`package` is the one package format every runtime serves from
`package.root`. A product's `package` command either writes its files from
memory with `write_package`, or populates a new directory itself and calls
`write_sum_file`; `plan_package` reports the digest a package would have
without writing it. The package carries `SHA256SUMS` at the root: one line per
file in the `sha256sum` text format, sorted by path, LF line endings, listing
every file but itself. An optional `REVISION` file holds one free-text line
(at most 256 bytes) and is listed and hashed like every other file. The
package digest is the `sha256:` label of the `SHA256SUMS` bytes, and is what
`package.expectedDigest` pins. The same files and revision always give the
same digest, and `sha256sum -c SHA256SUMS` checks a package by hand.

At startup `PackageConfig::verify_package` recomputes every digest and
refuses, in one message naming each file and the command that rebuilds the
package:

- a changed, missing, or extra file, including a hidden file and an empty
  directory;
- a missing or malformed `SHA256SUMS`, by line;
- a symbolic link or special file anywhere in the package, or a `package.root`
  that is a link;
- a path with a backslash or control character, or two paths that differ only
  in letter case;
- a package over its file count, per-file, total, depth, or path-length bound;
- a package whose digest is not `package.expectedDigest`, showing both
  digests in the `PackageDigestMismatch` shape every runtime shares.

Only file bytes are hashed. Modes, owners, and timestamps are not, because
copies, source control, and image layers do not preserve them the same way on
every platform, and hashing them would give one package several digests.
Line endings are not normalized. `is_envelope_file` names `SHA256SUMS` and
`REVISION` so a product loader that enumerates its package can skip them.

With the `schema` feature, the `shared-blocks-schema` example writes the
canonical JSON Schema of these blocks to
`products/platform/generated/runtime-config-blocks.schema.json`:

```bash
cargo run -p registry-platform-config --features schema \
  --example shared-blocks-schema -- --output products/platform/generated
```

`products/platform/scripts/check-config-conformance.py` holds each runtime that
reads `runtime.yaml` through `RuntimeConfigLoader` to this surface: its
generated runtime schema embeds the shared blocks it uses unchanged, it does
not call a text-level `expand_config_env_vars` expansion, and named tests prove a `*Ref` field and
an authored project file both refuse `${VAR}`. `--check-generated` also
regenerates the canonical schema and fails when the committed copy differs. A
product that adopts the loader adds a row to the gate.
