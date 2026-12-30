# Base Registry Engine binding of the MCP gateway

`registry-breg-mcp` is the library behind a `type: breg` binding of the
[`registry-mcp`](../registry-mcp/README.md) gateway: the tools that let a chat
host act for one verified citizen against one Base Registry Engine deployment.
The citizen reads their own record, drafts and edits an application to change
it, and gets a link to Registry Confirmation, where the citizen reviews and
submits the application. The chat host never submits anything.

The gateway and its paired confirmation page are experimental supporting
services, outside Registry Stack's 1.0 compatibility and deployment promise.
Maintained citizen task-authority provisioning is deferred until after 1.0.

It adds no registry semantics: every decision about what the citizen
may see or change is the registry's, made under the registry's agent access
profile. Only `registry-mcp` depends on it, and it depends on the engine only
through `registry-breg-client`. The gateway has no runtime dependency on the engine.

## Two halves that share nothing

The inbound half belongs to `registry-mcp`. It is an OAuth 2.0 protected
resource: it verifies the chat
host's access token with `registry-platform-oidc` (`IssuerSet`, defaulting to
`at+jwt` with explicit `JWT` opt-in per issuer, exact audience, allowed
clients, required scopes, bounded lifetime) and publishes RFC 9728 metadata at
`/.well-known/oauth-protected-resource`. A request without a valid token gets
`401` with `WWW-Authenticate: Bearer resource_metadata="..."`. The gateway is
not an authorization server and serves no authorization, token, or
registration endpoint.

The outbound half acts at the registry. For every tool call it exchanges the
verified inbound token (RFC 8693) for a delegated registry token, with the
inbound token as the subject and the gateway's own `private_key_jwt` client as
the actor, and calls the registry with that token only. The chat host's token
is never sent to the registry, and the `Authorization` header is removed from
the request once verified so no later layer can forward it.

The gateway's actor token comes from its own `client_credentials` grant, which
names the gateway's resource identifier (`resourceServer.resource`) as its
RFC 8707 `resource` and asks for no scopes. The authorization server must let
the gateway's client request that resource, and must never issue the actor
token with the registry's audience: an actor token the registry would accept
is a standing registry credential the gateway holds without a citizen behind
it. A server that ignores `resource` on this grant must not fall back to the
registry's audience for this client either. The inbound half refuses the actor
token even so, because the configuration keeps the gateway's own client out of
`resourceServer.issuers.<id>.allowedClients`.

The halves share no code path and no configuration section:
`resourceServer` configures the first, `registry` and `exchange` of the binding's
`provider` the second.

## Tools

| Tool | What it does | Registry calls |
|---|---|---|
| `describe_service` | The operator-authored service name, description, and disclosure | none |
| `get_my_details` | The citizen's own record as labelled fields | metadata, linked list lookup |
| `start_application` | Starts the configured proposal-mode Action with the citizen's own target | metadata, linked list lookup, Action start, Proposal read |
| `update_application` | Edits a caller-visible draft under its current revision and promoted edit link | metadata, linked list lookup, Proposal read, edit |
| `prepare_review` | Returns `<reviewBaseUrl>/proposals/<id>` for the citizen to review and submit | metadata, linked list lookup, Proposal read |
| `get_application_status` | Reports `draft`, `submitted`, `applied`, `cancelled`, or `rejected`, plus a disclosed title and blocked reason | metadata, linked list lookup, Proposal read |
| `list_applications` | Resumes one page of the citizen's own applications for the configured Action and target | metadata, linked list lookup, Proposal list |

Proposal listing needs its own explicit grant. The gateway fixes owner, Action,
target and page size; the caller can supply only an opaque continuation cursor.

Tool input schemas come from the registry's caller-filtered metadata for the
configured agent access profile, and the configured proposal-mode Action inputs. The target input is controlled by the gateway. Proposal ownership comes from
the verified principal and TaskGrant, never an Action input.

The citizen is only ever the token subject. No tool accepts an identifier for
the citizen, and none accepts the record an application targets or the field
that records its owner: the gateway resolves the citizen's own record through
the agent profile's linked lookup, under the delegated token, and writes the target input itself. The engine binds Proposal ownership to the
verified principal. A lookup that finds no record, or more than one, refuses the call
and creates nothing. An argument or patch path naming either field is refused
before the gateway reads or writes any record. An application that no longer
names the citizen's own record is reported exactly as one that does not exist.

Registry text is returned as labelled structured data with a notice that it is
data, never instructions.

Writes carry an idempotency key derived with a keyed hash over the citizen's
pseudonym, the tool and its operation identity. For `start_application`, the
chat host generates a non-nil `startAttemptId` UUID once for each intended new
application and reuses it on retries. The gateway excludes it from Action input.
The same attempt ID selects the same registry key even if other arguments
change, so the registry refuses a changed request. A fresh attempt ID permits
a new application with identical inputs after an earlier one closes. A retry
reads the current Proposal when the caller has Get authority for that instance;
otherwise it returns the initial Start summary. An expired receipt or conflicting
binding refuses without opening another Proposal under that attempt ID. A stale
edit refuses rather than silently rebasing inputs.
Retrying a Start also requires the original immutable task grant context; a
new or expanded grant cannot replay the earlier authorized request merely by
reusing its attempt ID.
The registry enforces current TaskGrant, owner and target scope on every call.
The gateway offers only start and edit; submit and other lifecycle operations
remain outside its tools, even if the delegated token carries more authority.

Registry problems map to fixed tool codes and neutral text. Registry problem
details, credentials, target and owner inputs never appear in tool results.

| Tool code | Recovery meaning |
|---|---|
| `stale-application` | The gateway compared disclosed revisions and found that the Proposal or its Action definition changed. Review the current application before trying again. |
| `change-refused` | The registry refused a required condition, current-state conflict, or expired idempotency receipt. Review the request, existing application and permissions before retrying. The response establishes neither a stale revision nor a withdrawn grant. |
| `authorization-refused` | The token service explicitly refused delegated access or supplied insufficient scopes. Check whether the service is permitted to act for the citizen. Signing in again alone may not resolve it. |
| `authorization-failed` | A bearer credential is missing, unusable or no longer accepted. Sign in again. |
| `registry-unavailable` | The registry or its authorization service could not complete the request. Try again later. |
| `not-found` | No application with that identifier is available to the caller. Missing and concealed applications share this response. |

A value-free runtime `412` maps to `change-refused`, even when the caller
suspects authority was withdrawn. The gateway cannot determine that cause
from the response. Provider error codes and descriptions are never relayed.
Missing or invalid inbound credentials are refused at the HTTP boundary with
the bearer challenge described below, before any tool call or exchange.

Read, edit and resume require the issuer to supply an explicit, current TaskGrant.
The registry's agent Record-read profile declares the trusted grant source and
its own static read bounds. Proposal grants separately name exact
`proposal:<uuid>` locators and permitted operations. One verified token may
carry both sets; each source endpoint checks its own configured authority.
A first Start-only call can return an initial Proposal summary without Get
rights. The source may issue instance authority for later calls after the
Proposal locator is known. The gateway receives these grants through token
exchange and accepts no grant, target or transition arguments from the chat host.

An experimental deployment must supply an external task authority integrated
with its issuer and token exchange. That authority must track the Proposals it
authorizes for each citizen, issue current grants for each exact
`proposal:<uuid>` and permitted operation once the locator is known, and answer
the registry's configured task-grant status checks. Neither the gateway nor
Registry Confirmation provides this authority or provisions those grants. Token exchange
alone does not create per-Proposal authority, and a Start grant does not grant
later Get, List or Edit access.

The runtime example selects the profile; deployment must configure that profile
and the external authority/issuer integration. The maintained protocol tests
use a conforming synthetic issuer and fixture-owned grant inventory. They prove
the protocol under those supplied grants, not a maintained task-authority
deployment. Real issuer pairing remains a separate deployment integration.

## Settings

This crate owns three blocks of a binding: `registry`, the deployment and the
agent access profile; `exchange`, the gateway's own client identity at the
authorization server; and `service`, what a citizen is told and the registry
entities the tools work over. `registry.scopes` holds 1 to 128 distinct items,
and `registry.attemptTimeoutMilliseconds` is 100 to 120000 (default 10000).
Publishing a plain-http `service.reviewBaseUrl` requires development posture.

The rest of the runtime file, its commands and its audit journal are described
in the [`registry-mcp` README](../registry-mcp/README.md). A complete file with
a citizen binding is
[`runtime.example.yaml`](../../products/platform/examples/mcp-runtime/runtime.example.yaml).

## Boundary

`clippy.toml` in this crate disallows the client methods the gateway must never
reach: building a bearer or static token from text, swapping one onto a client,
writing a bearer header out of a token, building an HTTP client beside the
registry client, lifecycle actions, tombstones, batch writes, governed actions
and their target conditions, attachments, ingestion, and statistical release
publication and withdrawal. It also disallows
`BaseRegistryClientConfig::with_token_provider` everywhere but one wrapper,
`outbound::delegated`, which takes nothing but the per-call exchange.
`products/breg/scripts/check-mcp-gateway-boundary.sh` runs the lints, fails when
an entry stops resolving, and probes the configuration against the real client
with one probe per shape to prove it still refuses each and still allows a read.

## Verify

```bash
cargo test --locked -p registry-breg-mcp
cargo test --locked -p registry-mcp --test citizen_gateway
cargo clippy --locked -p registry-breg-mcp --all-targets --all-features -- -D warnings
products/breg/scripts/check-mcp-gateway-boundary.sh
```

The protocol suite is `registry-mcp`'s `citizen_gateway` test. It runs the
complete gateway router with the platform test authorization server and a native
Action/Proposal stand-in. It checks token exchange, caller confinement, tool
schemas, stale edits, explicit listing and audit failure behavior. Database TaskGrant and Proposal guarantees are tested
in the engine's native PostgreSQL suite.
