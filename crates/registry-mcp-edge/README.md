# Registry MCP edge

`registry-mcp-edge` is the product-neutral authenticated MCP edge shared by
Registry Stack supporting services. It owns streamable HTTP transport, RFC 9728
protected-resource authentication, strict JWT verification inputs, keyed caller
pseudonyms, caller and client rate limits, fail-closed tool-call audit, and
dispatch to statically configured provider bindings.

Each provider binding owns an independent authorization factory and configured
public-tool allowlist. Selecting a tool cannot select another connection,
audience, scope set, profile, or credential. An exchange-backed binding creates
one opaque downstream authorization from the verified inbound caller for each
catalog or invocation. A trusted-machine binding can use a separately configured
token provider. Its provider and operator own source disclosure; a data-class
label does not classify returned records. Providers never receive
the inbound bearer. They can read the verified issuer and subject through a
redacted identity handle where product semantics require owner or idempotency
binding. Those claims must not be logged or returned.

Providers own product contracts, target binding, schemas, revisions,
idempotency, effect interpretation, and recovery. The edge distinguishes no
effect, confirmed effects, and unknown outcomes for audit release. When an HTTP
tool call carries one valid W3C Trace Context v0 `traceparent` header, both its
`request` and `response` audit entries (including `refused` and `unfinished`)
record the trace identifier as `record.traceId`. Absent, duplicated, or
malformed headers omit it. The listener generates no
fallback trace, returns no `traceparent` or `tracestate` headers, persists no
span identifiers or raw trace headers, and stores no trace state on callers.
Catalog reads pass the context to providers without a tool-call audit event.
Tool listing is private with a zero TTL, and every provider catalog is
intersected with the binding's static allowlist.

Product wrappers own runtime configuration, secret resolution, key-source
network policy, provider construction, audit schema identity, and public
errors. The existing BReg wrapper can retain its configuration and audit names
while using this edge; the configurable cross-product runtime can register its
own format and bind several independently authorized providers.

## Upgrade a Rust provider

Depend directly on `registry-platform-httpsec` from the same source revision
as the edge. Import `registry_platform_httpsec::TraceContext` from that crate.

- Add `trace: Option<&TraceContext>` after `authorization` in each async
  `Provider::list_tools` implementation. Pass the context as the last argument
  in direct calls, or pass `None` without inbound context.
- `Invocation<'a>` adds `pub trace: Option<&'a TraceContext>`. Set `trace`
  in every literal, using `trace: None` without context. Bind `trace` or use `..` in exhaustive
  patterns. The signature of `Provider::invoke` stays the same.

Use the context only for synchronous calls during that request. It grants no
authority. Keep `Invocation::request_id` as the gateway's local audit correlation.
Public `GatewayCore::list_tools` and `GatewayCore::call` still supply `None`.
