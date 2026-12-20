# Can an EDC consumer pull a signed residence answer?

**Stop at the connector for this combination.** The Eclipse Dataspace
Components (EDC) sample negotiated an agreement and started a transfer.
Its public endpoint rejected the Evidence POST with HTTP 405. No POST
reached the backend. Keep calling Evidence directly until a connector
can carry the request and preserve authenticated caller context.

## Reproduce the transport limit

From the repository root, use Docker with BuildKit. Building downloads the
pinned sample, images and Gradle dependencies. Run only on an isolated
network. These are demonstration credentials and unauthenticated management
ports. Do not publish ports, supply real data or mount a project.

```sh
docker build -t local/evidence-edc-pull:0.18.0 products/evidence/examples/edc-pull
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev --cap-drop ALL local/evidence-edc-pull:0.18.0
```

A passing [test](test_pull.py) reproduces the limitation. It starts the
upstream consumer and provider as two JVMs with separate settings, ports
and in-memory stores on the same loopback network. The consumer settings
split a stray continuation between the control path and signaling port.
The provider uses the unmodified [sample proxy](https://github.com/eclipse-edc/Samples/blob/eb81f5d7c65865ee00719757e4d43a6da6edb014/transfer/transfer-03-consumer-pull/provider-proxy-data-plane/src/main/java/org/eclipse/edc/sample/extension/proxy/ProxyController.java#L41-L79).
The [Dockerfile](Dockerfile) pins the last revision of the transfer example
before [upstream removed it](https://github.com/eclipse-edc/Samples/pull/580).
Both connectors use [EDC 0.18.0](https://github.com/eclipse-edc/Samples/blob/eb81f5d7c65865ee00719757e4d43a6da6edb014/gradle/libs.versions.toml),
Java 21, Management API v3, `dataspace-protocol-http:2025-1` and
`HttpData-PULL`.

1. The provider offers one synthetic asset at a fixed local
   `/v1/evidence` URL. It requests POST and body forwarding with path,
   method and query overrides disabled. The backend is a request counter
   with no registry access or Evidence credentials.
2. The consumer reads the offer from the catalogue, negotiates to
   `FINALIZED`, starts the transfer for that agreement and retrieves the
   endpoint and token after `STARTED`. The test checks the exact endpoint.
3. A GET without the token returns 401. With the token it returns the
   test string with status 200. The counter sees GET on `/v1/evidence/` and
   only transport headers. The sample proxy implements GET and appends
   the request path even with those asset settings.
4. The consumer presents the same token for POST with a fresh nonce,
   the standalone residence requirement, `residence-check` purpose and
   `Accept: application/jose+json`. The proxy returns 405. The counter
   still has just the one GET. The test checks connector output for the
   token, nonce, selector field and a private key marker without printing it.

The sample uses mock identity, a seeded test key and a permissive sample
agreement. Possession of the transfer token gives the backend no verified
participant or agreement binding. A real provider would have to map that
binding to a locally authorized caller, fixed operation, requirement,
purpose and audience. The provider would retain endpoint and credential
control. A caller header or catalogue entry cannot supply that authority.

There is no mediated signature or byte comparison here. Participant,
wrong-purpose, expiry, withdrawal and local grant enforcement through
this connector remain unproven. A GET returning a test string establishes
only that the transfer works. This result applies to the pinned example.

## Check direct Evidence separately

Use the repository Rust toolchain, Python 3.11 or newer and uv. From the
repository root, build matching debug binaries. On macOS the isolated source
mock starts with a clean environment, so link its test binary with the
Cargo runtime library directory.

```sh
. scripts/cargo-runtime-library-path.sh
registry_cargo_build "$PWD" --locked -p registry-rstack -p registry-evidencectl -p registry-evidence
if [ "$(uname -s)" = Darwin ]; then
  cargo rustc --locked -p registry-evidencectl --bin evidencectl -- -C link-arg=-Wl,-rpath,"$REGISTRY_CARGO_RUNTIME_LIBRARY_PATH"
fi
uv run products/evidence/examples/edc-pull/test_direct.py
```

The [direct control](test_direct.py) starts a temporary copy of
[standalone Evidence](../standalone/) with its own test issuer, keys and
register. Both people in the starter live in the north, so the test moves
one to the south in the copy. The consumer prepares each request before
calling `POST /v1/evidence`. The offline verifier checks the signed answer
against the retained context. The test checks issuer, audience, requirement,
purpose, validity, fresh nonce and exactly one region. It looks for private
source fields, changes an answer and tries an earlier answer for a new
request about the same person. Both invalid answers must be refused.
Before stopping the run and discarding its private copy, the test checks
the supervisor, runtime and mock logs and the Evidence audit for source
canaries, request nonces, signed payloads and test credentials.

## Should Registry Stack become a selectable data plane?

**Defer.** An operator needs to bind each request to an active agreement.
This experiment found a limitation of one sample proxy. It identified
neither a requirement exclusive to a directly selectable plane nor an
operator committed to running one. Keep offers, participant trust,
negotiation and transfer with the connector. Evaluate an existing plane
that can carry a fixed HTTP POST and supply authenticated context before
adding a service.

[Dataspace Protocol 2025-1](https://eclipse-dataspace-protocol-base.github.io/DataspaceProtocol/2025-1-err2/)
coordinates participants. [Data Plane Signaling 1.0 RC4](https://github.com/eclipse-dataplane-signaling/dataplane-signaling/blob/v1.0-RC4/specifications/signaling.md#pull-protocol-messaging)
coordinates a participant's control and data planes. In a consumer pull,
the control plane can send a start message identifying the flow, dataset,
agreement, participant, counterparty and verified claims.
[EDC Java 1.0.0](https://github.com/eclipse-edc/Connector/blob/v1.0.0/data-protocols/data-plane-signaling/data-plane-signaling-core/src/main/java/org/eclipse/edc/signaling/logic/DataPlaneSignalingFlowController.java#L125-L140)
builds that message. That context alone cannot authenticate the next HTTP
request or replace a local grant.

| Responsibility    | Existing plane and HTTP backend                                                              | Directly selectable Registry Stack plane                                     |
| ----------------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Running parts     | Connector, its plane, provider HTTP boundary and Evidence                                    | Replace or supplement the plane with a service owning transfer state         |
| Credentials       | Plane validates transfer access. Provider holds local credentials.                           | Also authenticate signaling and callbacks, issue and retire flow credentials |
| Operation         | Configure one route and caller mapping. Keep local grants and audits.                        | Also handle duplicate messages, interruption, restart and reconciliation     |
| Audit and cleanup | Correlate value-free transfer and Evidence outcomes. Plane revokes access and retires state. | Also audit state changes and deny unknown or stopped flows before access     |

The [data plane API](https://github.com/eclipse-dataplane-signaling/dataplane-signaling/blob/v1.0-RC4/signaling-data-plane-openapi.yaml)
includes start, suspend, resume, terminate and status. The
[control plane API](https://github.com/eclipse-dataplane-signaling/dataplane-signaling/blob/v1.0-RC4/signaling-control-plane-openapi.yaml)
receives prepared, started, completed and error notifications. For example,
a provider can report the pull address on start. Which notifications apply
depends on the flow. This is a source comparison with a separate control
plane version. No lifecycle test or signaling compatibility claim follows.

Reopen the decision when a named operator needs flow control its existing
plane cannot provide and can take on those responsibilities. The separate
[withdrawal experiment](../external-authorization/) covers provider checks
during a request. Neither approach recalls a delivered answer.
