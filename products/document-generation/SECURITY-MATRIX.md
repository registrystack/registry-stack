# Document Generation authentication invariants

The public [Document Generation security model](../../docs/site/src/content/docs/security/document-generation.mdx)
covers the rest of the serving boundary.

| Risk | Enforcement | Executable proof |
| --- | --- | --- |
| A production caller renders with a shared bearer | The posture gate refuses `authentication.apiKeyRef` under default or explicit production posture with `document-generation.posture.shared-api-key`. Serving can read the reference through `Gated::get` only with a development witness. | `serve::shared_key_requires_explicit_loopback_development` and `serve::production_shared_key_refusal_precedes_package_loading` |
| A shared key reaches a non-loopback API listener | Explicit development is required, and the runtime reader refuses otherwise permitted non-loopback API listeners. `serve` resolves bind expressions before this check. | `serve::shared_key_requires_explicit_loopback_development` |
| A shared key seals a document | The reader requires OIDC for signing. The seal route independently refuses shared credentials. | `serve_seal::the_shared_api_key_never_seals` and `server::tests::the_shared_api_key_is_refused_on_the_seal_route_at_request_time` |

The retained development credential is replayable by its holders. All its calls
share one audit fingerprint. Production uses resource-bound OIDC tokens and
an operator-configured client policy.

A same-host proxy, host networking, or a sidecar can expose a loopback listener remotely. The explicit development posture gates shared-key use.
