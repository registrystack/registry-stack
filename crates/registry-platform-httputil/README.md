# registry-platform-httputil

Outbound HTTP utilities for registry services.

## What It Provides

- `OutboundClientBuilder::try_build` with explicit rustls, retries and redirects
  disabled, ignored proxy environment variables, and optional exact CA pinning.
  Pinned bundles are limited by
  `MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES` and
  `MAXIMUM_TRUSTED_ROOT_CERTIFICATES` before client construction.
  Pair it with `ServiceBaseUrl` for configured credential-bearing services or
  `FetchUrlPolicy` for user-controlled destinations.
- `try_reqwest_client_builder` starts a `reqwest::ClientBuilder` after
  installing the process TLS provider from `registry_platform_crypto::tls`,
  which reqwest needs before it builds any client. `reqwest_client_builder`
  and `reqwest_client` are the panicking forms for tests and developer tools.
  `OutboundClientBuilder` installs the provider itself.
- `read_bounded` for response bodies with content-length and streaming byte
  limits.
- `validate_response_headers(headers, PeerPolicy)` checks the 64-field and 64 KiB
  limits before applying the peer policy. It scans repeated `Registry-Posture`
  fields and comma-separated values, trims ASCII whitespace, and matches the
  exact lowercase token `development`. `FixedDestinationPolicy` applies this
  rule before exposing the response status or body. Its `DevelopmentPeer` send
  error has `MaybeSent` certainty because the receiver may have acted on the
  request. Event destinations refuse the token by default. Data and credential
  destinations accept it by default. Live signed senders select the policy
  from the declared deployment posture. `is_loopback_host` is the one loopback host rule
  (a loopback address literal or the exact name `localhost`), valid in every
  posture.
- `ServiceBaseUrl`, bearer token providers, and `PrivateKeyJwt` for hardened
  credential-bearing clients without product semantics. The private-key-JWT
  provider uses a closed `client_credentials` request shape. Its `exchange`
  method accepts a bounded JWT subject assertion and uses RFC 8693 with the
  provider's configured resource and scopes. Every exchange is fresh and does
  not use or replace the service-token cache. Returned task bounds remain the
  consuming resource server's authorization responsibility.
  `redeem_authorization_code` redeems an authorization code with its PKCE
  verifier and redirect URI for a relying party that signs people in, with the
  same client assertion and configured resource and no scope parameter. It
  checks input shape before any request, refuses a response scope missing a
  configured scope, and never touches the service-token cache. It returns a
  `RedeemedAuthorizationCode`: the access token, a monotonic expiry when the
  issuer stated one, and the unverified ID token, which the caller verifies
  before reading any claim.
  `exchange_id_token` presents a verified ID token with the fixed resource and
  optional scopes. Its response exposes the bearer token, monotonic expiry,
  and raw stated lifetime for the caller's audience, subject and lifetime
  checks. Both code clients also expose `redeem_identity_code` for relying
  parties that need only the unverified ID token. That request uses PKCE and
  the configured client authentication, with no resource indicator.
  `with_client_credentials_scope_check` lets a caller require all configured
  scopes in the access token's scope claim before use or caching. A scope
  refusal reports only configured names missing from the response or claim.
  Token refusals preserve the six RFC 6749 section 5.2 codes and RFC 8707
  section 2's `invalid_target` code. Unrecognized spellings, `error_description`,
  and `error_uri` are discarded at the exchange boundary.
  `PrivateKeyJwtConfig::check_identity` exposes the constructor's nonsecret
  client, assertion-audience and token-endpoint checks for offline configuration
  validation. Key import, certificate and provider readiness remain construction
  checks.
- `ClientSecretClient` for a confidential web client that keeps its tokens on
  the server and authenticates with a client secret (`client_secret_post`,
  RFC 6749 section 2.3.1). `redeem_authorization_code` (with the PKCE verifier,
  redirect URI and optional RFC 8707 resource), `refresh` and
  `revoke_refresh_token` (RFC 7009) each make one request with the secret in
  the form body only. Endpoints must be https, or http on a loopback host.
  Refusals report the registered error code only, so `invalid_grant` is
  distinguishable. `IssuedTokens` moves each credential out to its keeper, and
  `RefreshToken`, `IssuedTokens` and `ClientSecretConfig` render without any
  secret or token. The client holds no tokens and caches nothing.
- `ExchangeAuthorization` for one immutable host-verified person or task-grant
  context. The first-party source signs a bounded grantless JWT; the remote
  source obtains a new assertion with a narrowly configured bootstrap on each
  refresh. Both use `PrivateKeyJwt.exchange` for the exact configured client,
  resource and scopes. Cache life never exceeds the context deadline. A
  first-party context can exchange once; renewed person authority requires
  fresh host source verification and a new provider. The shared closed JSON
  parser `exchange_authorization_from_json` is used by Node and Python bindings.
  `ExchangeAuthorization::upstream` instead presents, once, an access token
  another authorization server issued and the host has already verified,
  including its audience (`UpstreamSubjectToken`, with a closed
  `SubjectTokenType`). It may add the service's own client-credentials token
  as the RFC 8693 actor token, acquired from a shared `PrivateKeyJwt` for the
  same client and token endpoint and never returned to the caller. The context
  deadline may not pass the subject token's expiry, so the exchanged token is
  never handed out after the subject token ends, whatever lifetime the issuer
  states. A stated scope must hold every requested scope; an omitted one means
  the scope requested (RFC 6749 section 5.1), and the resource server's own
  scope check stays authoritative.
- Shared strict response-header bounds and exact-one delta-seconds
  `Retry-After` parsing.
- `client::retry_keyed_mutation`, the bounded same-key resend loop shared by
  the product clients. Each attempt reports a `KeyedMutationAttempt`:
  `Settled` ends the loop, `Retryable` is resent after 250 ms and then 500 ms,
  or after a `Retry-After` that is longer and at most
  `MAXIMUM_MUTATION_RETRY_AFTER_SECONDS` (5), and `Unknown` ends the loop
  because an identical resend could not settle it. A longer requested wait,
  or a `Retry-After` that `RetryAfter::from_headers` finds unusable (an
  HTTP date, a fraction, a duplicate field), ends the retries. The count is
  the caller's, `DEFAULT_MUTATION_RETRIES` (2) by default, clamped to
  `MAXIMUM_MUTATION_RETRIES` (2), and 0 sends once. A refusal that answers a
  resend returns the earlier unknown-outcome error, since it does not prove
  the earlier attempt left no effect. The loop never builds a request or a
  key; the closure resends the caller's exact bytes.
- `client::classify_keyed_attempt`, the one rule that turns an attempt into a
  `KeyedMutationAttempt` from the client's own judgement of its error and the
  answer's status line: a known outcome settles, an unknown one is resent on
  a 5xx answer or when a resend may settle it, and an answer with a 4xx
  status line is never resent, even when its body could not be read.
- `url::append_path_segments` for safe path construction.
- `FetchUrlPolicy` for SSRF-resistant outbound URL validation and DNS evidence.
- `ValidatedFetchUrl` for immediate GET requests pinned to DNS evidence observed
  during validation, with a default request timeout.
- Async validation with a wall-clock timeout around DNS resolution.
- Marker-typed fixed-destination requests and opaque bounded response bodies for
  registry-data and credential endpoints. The registry-data body stays opaque
  behind the reviewed strict data decoder; the event and credential bodies move
  their whole zeroizing buffer out (`to_event_answer`, `into_credential_bytes`)
  for the protocol decodes their slots name, with no borrowing accessor.
- `destination::json::decode_protocol_json`, the one other route to the strict
  data decoder: a trusted host protocol hands it exact zeroizing bytes it owns
  (a protocol's config or a verified response body). The strict JSON and
  structural limits are the script decoder's, and it refuses more than
  `MAX_CLOSED_JSON_ENCODED_BODY_BYTES` (8 MiB) itself; the protocol still
  enforces its authored per-response and aggregate limits first.
- A side-effecting send class for data destinations, compiled only by
  `DataDestinationRequestTemplate::new_script_send` and refused by every
  read-only constructor. It sends a POST with a JSON or form body, or a GET
  whose content travels in the query string only behind an explicit
  `QueryStringContentAcknowledgement` that the content reaches the
  destination's access logs.
- A typed AWS SigV4 path for bounded JSON 1.0 sends. It accepts only `POST /`
  with no query, freezes the signing service, constructs `Content-Type` and
  `X-Amz-Target`, and signs the final fixed-origin authority, body, and headers
  inside the send path. Credentials use zeroizing storage and redacted
  diagnostics. Ordinary script templates cannot set SigV4 authentication
  headers.
- `ProductionAddressPolicy`, the production fixed-destination private-CIDR
  validation and resolved-address classification for a product that opens its
  own non-HTTP connection: it resolves once, classifies every answer, and
  connects only to an admitted address.
- `DestinationSendError::delivery_certainty`, which reports a failed send as
  `NotSent` when it failed before the connection was established (policy
  refusal, resolution, connect, or TLS handshake) and conservatively as
  `MaybeSent` for every failure after it.

## Typical Use

```rust
use registry_platform_httputil::{read_bounded, FetchUrlPolicy};

async fn fetch_document() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let url = "https://issuer.example/.well-known/openid-configuration".parse()?;
    let validated = FetchUrlPolicy::strict()
        .validate_dns_pinned_for_immediate_fetch_with_timeout(&url, std::time::Duration::from_secs(5))
        .await?;
    let response = validated.immediate_get()?.send().await?;
    let body = read_bounded(response, 1024 * 1024).await?;
    Ok(body)
}
```

## Destination selection

`select::select_destination(url, transport, ranges)` decides the standard outbound
destination's transport in one place. https selects verified TLS, http to a
loopback host selects loopback plain text, and http to any other host is
refused until the configuration declares `private-network-plaintext` with its
`allowedPrivateCidrs`. Every transport refuses URL user information. Each
refusal has a `platform.destination.*` code and a fix that repeat no configured
value. Three outbound families consume a selection:

- `FixedDestinationPolicy::from_selected` freezes a fixed-destination policy
  from it. Private plain text refuses the credential slot and any template
  that declares an authorization value, AWS signing, a script API key, or
  header permissions outside the reviewed credential-free names. Each
  template still enforces its own header grammar. Use
  `SelectedDestination::validate_request_template` at selection or
  `FixedDestinationPolicy::validate_request_template` at preparation before
  acquiring credentials or per-message signing keys. The rendered request
  retains the template's transport requirement and the send checks it before
  resolution. Explicit CA roots and client identities require HTTPS, including
  for loopback destinations. For an event delivery
  destination only, an https selection whose host is a loopback literal or the
  exact name `localhost` freezes as `DestinationProfile::LoopbackHttps`, which
  admits loopback answers only, as `LoopbackHttp` does, so `localhost` is sent
  to only when every answer is loopback. A data or credential policy refuses
  that profile with `LoopbackHttpsRequiresEventDelivery`, and any other https
  selection keeps the production address rule: `localhost` is refused when
  the policy is built and a loopback answer is refused at send.
- `OutboundClientBuilder::destination` confines a client's name resolution.
  The client resolves only the selected host name. Every answer must be one
  the selection admits: never a cloud metadata or always-denied address over
  https, and loopback only for loopback plain text. Over https the rule
  judges the IPv4 address that an IPv4-mapped, IPv4-compatible (`::/96`),
  6to4 (`2002::/16`) or well-known NAT64 (`64:ff9b::/96`) address carries.
  Other translation prefixes, such as local-use NAT64 (`64:ff9b:1::/48`), are
  not decoded. Over https a private answer needs no range, so the selection's
  ranges have no effect on a client. An address literal is checked when the
  client is built, where an explicit loopback literal is admitted over https.
  A client built for an https selection or with an explicit CA bundle is
  https-only. A plain-http request fails before resolution or dial. The
  builder returns a `DestinationClientBuilder`, which builds a
  `DestinationClient` and never a raw client. `DestinationClient::execute`
  sends a request only when its URL has the selection's own scheme, host and
  port and carries no user information, checked with
  `SelectedDestination::admits_url` before anything is resolved or dialled.
  That covers an address literal or `localhost`, which
  no resolver sees, so a credential the caller adds reaches no other origin.
  A `Host` header the caller sets must name that same authority, and a
  request with more than one is refused. The value is read with a bounded
  grammar, never through a URL parser: a name is compared as written without
  case, root dot included, and a name whose last label (ignoring one root
  dot) is a number, decimal or `0x` hex, is read as an IPv4 address, which
  must be dotted decimal with no leading zeros and no root dot. An IPv6
  address must be bracketed with no zone and is compared as an address, and a
  written port is compared as a number, leading zeros included, an elided one
  being the scheme's default. An empty port, a port of zero or above 65535, a
  percent-encoded byte, an empty last label after one root dot
  (`objects.example..`), or an IPv4 address in any other spelling (`127.1`,
  `0x7f.0.0.1`, `2130706433`) is refused. So a credential cannot reach
  another virtual host behind the selected peer either. A refused `Host`
  fails with `DestinationClientError::HostNotSelected` before anything is
  dialled.
  A private plain-text selection never builds a client, since a client
  carries whatever credential its caller adds.
- `ServiceBaseUrl::selected` refuses a private plain-text selection for the
  same reason.

A standard destination that carries a credential selects with
`select::select_credential_destination`, which refuses private plain text
with `platform.destination.credential-requires-protected-transport`.
`SelectedDestination::admits_credentials` applies to these selections.
A credential-free fetch validates a selection with
`select::validate_selected_fetch`, which resolves once, admits each answer,
and returns a `SelectedFetch` pinned to the admitted addresses. Over https it
admits each answer as a fixed https destination does: a private address,
CGNAT (`100.64.0.0/10`) included, only inside the selection's
`allowedPrivateCidrs`, and never a cloud metadata, always-denied or other
non-global address. An explicit loopback literal and `localhost`, pinned to
the loopback addresses, are admitted, as a selected client admits them.
`SelectedFetch::get` sends one GET with the caller's `Accept` and timeout and
nothing else, so no credential can be added to it.

`client::PrivateServiceRelay` supports the private review door that Casework
trusts with the person's bearer. Build requests from its validated base URL.
It confines new connections to the configured Unix socket or to loopback and
private addresses. It checks every DNS answer before the client can connect.

Names resolve differently in the two families. A fixed destination queries
its host as an absolute name, without the hosts file or the search domains.
A selected client and a selected fetch resolve through the operating system,
which reads the hosts file and appends the search domains to a single-label
name. A single-label host such as `http://hooks:8080/` can therefore resolve
for a client and fail for a fixed destination, for example under Kubernetes
search domains. Write the fully qualified name, such as
`hooks.registry.svc.cluster.local`, in every destination URL.

## URL Policy

- Data destinations using `DestinationProfile::ProductionHttps` or
  `DestinationProfile::PrivateServiceHttp` refuse `localhost` and every
  `*.localhost` name when the binding is constructed, including trailing-dot
  absolute names and regardless of allowed private CIDRs. Local receivers
  require `DestinationProfile::LoopbackHttp`.
- `FetchUrlPolicy::strict` allows HTTPS only and denies localhost, private
  ranges, link-local ranges, and cloud metadata endpoints.
- Known metadata endpoints include link-local metadata services and public-IP
  metadata services such as `100.100.100.200`; IPv4-mapped IPv6 literals are
  normalized before classification.
- `FetchUrlPolicy::https_or_loopback` allows HTTP and HTTPS, but plain HTTP is allowed only
  for loopback hosts. Non-loopback private ranges stay denied.
- `FetchUrlPolicy::validate` is deprecated compatibility. It resolves the host
  but discards DNS evidence, so it is not sufficient protection for a later
  request. Use `validate_dns_pinned_for_immediate_fetch` plus
  `ValidatedFetchUrl::immediate_get` for outbound fetches.
- Use `validate_dns_pinned_for_immediate_fetch_with_timeout` in async request
  paths when hostnames are user-controlled or provider-controlled.
- Userinfo in URLs is rejected to avoid credential smuggling.
- DNS results are captured as evidence and can be used to build an immediate
  pinned request.
- `ValidatedFetchUrl::immediate_get` applies a 30 second request timeout and a
  10 second connect timeout by default. Use `immediate_get_with_timeout` or
  `RequestBuilder::timeout` for a tighter per-call bound.
- `ValidatedFetchUrl::immediate_get_with_additional_roots` trusts the given
  certificate authorities beside the system roots for that one request. It
  adds trust anchors and never removes one or disables hostname verification.
- Requests built from `ValidatedFetchUrl` disable redirects and ignore proxy
  environment variables, so a redirect response cannot move the fetch to a URL
  that bypassed validation.
- The generic request builders require verified HTTPS or exact loopback HTTP
  because callers can add credentials. The explicit private-network and
  non-loopback HTTP options still admit pinned reads through
  `ValidatedFetchUrl::read_only_get`, which fixes the method to GET and
  exposes no header or body customization. Configured CA roots require HTTPS.
- Enabling private-network HTTP does not by itself allow link-local or cloud
  metadata targets. Keeping `deny_cloud_metadata = true` denies those ranges;
  set it to `false` only for explicit, trusted fixtures or deployments that
  intentionally fetch such endpoints.

## Features

- Default: `rustls`.
- `test-support`: test-only profiles such as `DestinationProfile::PinnedLoopbackHttpsTest`
  and `DestinationProfile::LocalPrivateDevelopmentHttp`.

## Testing

```sh
cargo test -p registry-platform-httputil
```

## License

Apache-2.0.
