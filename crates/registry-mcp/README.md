# Configurable MCP gateway

`registry-mcp` serves one protected MCP resource over explicit provider bindings.
Each binding has its own downstream authorization factory and a fixed public tool ceiling.
The shared edge authenticates the caller and brackets invocation with durable audit; each product authorizes the operation and the data it returns.

This is a supporting service, with no registry, assignment, legal-policy or workflow authority of its own.
Deploy citizen and staff endpoints separately with distinct resources, admitted clients, scopes and credentials.
The gateway never forwards its inbound bearer token to a provider.
There is no generic URL, SQL, connector-authoring or arbitrary product-action tool.

## Available providers

| Provider | Executable scope |
|---|---|
| BReg | The seven citizen tools of [`registry-breg-mcp`](../registry-breg-mcp/README.md), with the same caller-derived targets, Proposal drafts, revisions, retry identity and browser review boundary |
| Adapter (experimental) | Configured GET and read-only POST operations from a pinned effective contract, using a machine connection and an unchecked operator data classification |
| Casework | Two assigned-work reads through the dedicated delegated-reader API; the backend must explicitly admit the configured gateway and staff subject |

A tool catalog is the intersection of configured bindings and the provider's executable catalog.
It grants no authority.
A direct call to an unconfigured name is refused before provider execution.
Public names must be unique across the deployment.

The Casework binding requires the explicit contract selector
`authority: delegated-staff-read` and `readerPolicy`,
which names one Casework `delegatedStaffReaders` policy. It does not select a human
access profile. Each call exchanges the inbound credential for the Casework
resource. Casework independently checks the trusted gateway, represented staff
member, required read scopes, credential lifetime and current assignment. It admits
only assigned-task listing and context reads through separate read-only routes.
Human claim, assignment, decision and administrative routes keep their existing
authentication. Current-source context also requires an independently authorized
source exchange and source disclosure profile.

## Check and serve

This foundation increment is source-build-only. `registry-mcp` has no numbered-release
asset, installer, `rstack` component or container image, and stays held out of the
release roster until that packaging work is approved and implemented. Build it from
the exact Registry Stack source revision you intend to operate.

Check the [example and golden workspace](../../products/platform/examples/mcp-runtime/README.md)
before serving. An operator-built binary uses an absolute runtime configuration path:

```sh
registry-mcp --runtime-config /srv/mcp/runtime.yaml check
registry-mcp --runtime-config /srv/mcp/runtime.yaml check --format json
registry-mcp --runtime-config /srv/mcp/runtime.yaml serve
```

The operator document is `PlatformMcpRuntimeConfig`, version
`id.registrystack.org/formats/platform/mcp-runtime/v1alpha1`.
`check` uses the same bounded configuration reader and semantic validation as startup.
It reads pinned contract files but does not resolve secrets, fetch a catalog, contact an issuer or open a listener/audit destination.
Use `--environment` to evaluate configured environment expressions; otherwise diagnostics identify deferred values.
Secret references remain explicit `secret:file/` or `secret:env/` references under declared providers.

An offline pass does not prove that credentials resolve, the issuer accepts an exchange, the audit directory is writable, or the adapter journal is ready.
Startup and the actual call establish those conditions.

## Citizen gateway over the Base Registry Engine

A binding with `type: breg` lets a chat host act for the signed-in citizen. The
gateway's instructions name each such binding's service and say that the citizen
is always the signed-in user and that an application is submitted only on the
review page `prepare_review` returns. The tools prepare drafts and never submit
them. `service.reviewBaseUrl` names the origin of Registry Confirmation, where
the citizen reviews and submits in a browser.

Retain the institution's issuer and exact task-authority provisioning/status
requirements. Token exchange does not supply missing task grants. Use a
downstream audience distinct from the gateway resource and an exchange client
distinct from every admitted inbound client.

`registry-mcp` replaces the `breg-mcp` program. A file written for it is
refused with the members to change: write `apiVersion`
`id.registrystack.org/formats/platform/mcp-runtime/v1alpha1` and `kind`
`PlatformMcpRuntimeConfig`, give the deployment a `name`, move `registry`,
`exchange` and `service` under `provider` of one entry of `bindings` with the
binding's `name`, `type: breg` and its list of `tools`, and rename
`rateLimits.perCitizen` to `rateLimits.perPrincipal`. `logLevel` in the file
selects the log level; `BREG_MCP_LOG` is not read. A refused startup is written
to standard error as text.

## Refusals and audit

A request refused outside MCP gets an RFC 9457 problem document
(`application/problem+json`, type `about:blank`) with fixed text and a stable
`code`: `unauthorized`, `invalid-token`, or `platform.task-grant.development-assertion`
(when production refuses a development-marked token) with `401`, `insufficient-scope` or
`forbidden` with `403`, `not-found` with `404`, `rate-limited` with `429`, and
`temporarily-unavailable` with `503`. A `401` and an `insufficient-scope`
refusal keep their RFC 6750 `WWW-Authenticate` challenge. In development
posture, pre-tool refusal bodies also include a `failedCheck` member naming the
check that refused the request; production omits it. Requests whose `Host` is
not the resource's authority, and any request carrying an `Origin` header, are
refused with `403` before the token is verified or a rate limit is charged.

Each tool call is audited twice, before any token exchange or product call and
before its result is released. The `request` and `response` entries share one
`correlation` and carry the tool, keyed pseudonyms of the caller
(`principalPseudonym`) and the chat-host client (`clientPseudonym`), and the
outcome: `ok`, `refused` for a failure that had no effect, or `unfinished` when
a create or patch was sent and its effect is unknown. A failed call also
records its tool error code as `reason`. A call whose request entry cannot be
accepted performs no protected I/O, and a result whose response entry cannot be
accepted is withheld. Argument values, prompts and tokens are never logged or
audited.

The audit schema is `registry-mcp.tool-call/v1`, the event `mcp.tool_call`, and
the pseudonyms are derived under the classes `mcp.principal` and `mcp.client`.
Allow optional `record.traceId` on both entries, and pair them by `correlation`
even when a tool error carries a provider's own `traceId`.

## Experimental Adapter binding

This provider awaits a compatible Live Adapter producer. The producer is a
separate source dependency; the command below requires that matching source
and is not available from this gateway tree alone. Its committed golden contract
is tested without a running producer. See the example README for the explicit
native-drill prerequisites.

Export the effective contract from the matching adapter runtime and reviewed artifact:

```sh
adapter effective-contract \
  --runtime-config /srv/adapter/runtime.yaml \
  --project /srv/adapter/project \
  --profile /srv/adapter/project/profile.yaml \
  --pack /srv/adapter/packs/dhis2-tracker/pack.yaml \
  > /srv/mcp/adapter-contract.json
```

Select the exact profile and pack files used by the reviewed deployment; their
pins must match the project. The CLI sibling-file defaults apply only when the
project directory actually contains `profile.yaml` and `pack.yaml`.

Configure the reviewed contract file, its exact digest, expected adapter audience,
`dataClass: non-personal`, one machine credential reference and an explicit
public-tool-to-operation map with a reviewed `description` for every tool.
The classification is an unchecked operator attestation, not a data classifier
or disclosure grant. The supported synthetic journeys use facility data;
external person-level delegation remains outside this increment.

Use the export's `digest` member, for example `jq -r .digest adapter-contract.json`.
A file checksum is different and is not the contract pin.
Copy the audience exactly from the export, including an opaque name such as
`adapter-example`; matching preserves its case and characters.
The file must declare the JSON Schema 2020-12 dialect, trusted-machine authority,
and served reads with complete embedded closed schemas and declared success statuses.
The versioned digest covers the format identity and complete contract.
Re-export, review and update the pin when upgrading the effective-contract format.
The gateway refuses schema references, unsupported writes, unknown operations, duplicate names, wrong audiences and digest mismatches.

Every catalog read checks the authenticated adapter contract and journal readiness.
Every invocation sends `x-registry-adapter-contract`; the Adapter checks that pin
and journal admission atomically before source access. Invocation does not
re-fetch and recompile the catalog.
The tool arguments contain only the exported `path`, `query` and, for a read-only POST, `body` objects.
They cannot choose an origin, credential, profile or operation.
The response must use the declared success status, match the pinned output schema,
and carry the Adapter's 32-character lowercase hexadecimal request identifier.
Profile problems and the protocol's typed 412/503 problems retain their separate schemas.
The tool result's `traceId` comes from the Adapter's `x-registry-request-id`.
Use the gateway's local `correlation` to pair audit entries.
Redirects, automatic pagination and automatic retries are disabled.

The non-personal declaration is an operator constraint, not a data classifier or a personal-data grant.
Personal access and external writes require their own downstream authority and recovery contracts.

The source-built Adapter binding reads its machine token once at startup. On
expiry, replace the referenced token and restart; automatic acquisition and
renewal are not implemented. Do not extend token lifetime as a workaround.
A maintained short-lived client-credentials option remains readiness work.
Outbound TLS uses the system trust roots, including an institution's installed
private CA; there is no binding-specific CA bundle option.

## Verification

Run focused provider and configuration tests, then the edge and BReg regressions:

```sh
cargo test --locked -p registry-mcp
cargo test --locked -p registry-mcp-edge -p registry-breg-mcp
cargo clippy --locked -p registry-mcp -p registry-mcp-edge -p registry-breg-mcp --all-targets -- -D warnings
python3 products/platform/scripts/check-mcp-dependencies.py
python3 products/casework/scripts/check_dependency_direction.py
```

The ignored `native_adapter` proof requires a matching native adapter binary, fixture directory and an explicitly disposable PostgreSQL URL.
It uses the adapter's actual effective-contract export and a real MCP client/router.
The external source and issuer remain synthetic.
The maintained BReg `native_citizen` proof separately requires matching BReg, tooling and review binaries and disposable PostgreSQL.
Neither fixture proves a production issuer or an external institution's live access policy.
