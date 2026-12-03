"""Error mapping from the deployment's answer onto the client's own stable
exception kinds.

None of these responses are signed, and none need to be: `send()` only
validates status, content type, and reads bounded bytes (see
`expect_success` in `crates/registry-evidence-client/src/client.rs`); only
`verify()`/`verify_as_of()` ever parse or verify the JWS, and nothing in this
file calls either. Every status/code combination below mirrors
`crates/registry-evidence-client/src/problem.rs`'s own mapping table exactly.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS_DIR))
sys.path.insert(0, str(_TESTS_DIR / "helpers"))

import bootstrap  # noqa: E402

bootstrap.ensure_built()

import fixtures  # noqa: E402
import registry_evidence_client as revc  # noqa: E402
from stub_server import StubRoute, StubServer  # noqa: E402

PROBLEM_MEDIA_TYPE = "application/problem+json"
EVIDENCE_JWS_MEDIA_TYPE = "application/jose+json"
TRACE_ID = fixtures.TRACE_ID
RESPONSE_FIXTURES = json.loads(
    (_TESTS_DIR.parents[3] / "products/platform/fixtures/client-response-tolerance/evidence.json")
    .read_text(encoding="utf-8")
)


class ErrorMappingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = StubServer({})
        self.addCleanup(self.server.close)

    def _client(self, **kwargs):
        return revc.EvidenceClient(
            self.server.base_url, fixtures.VALID_JWKS, [], "test-token", **kwargs
        )

    def _send(self, client):
        prepared = client.prepare(fixtures.request_spec())
        return client.send(prepared)

    def test_401_maps_to_denied(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=401,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE},
            body=fixtures.problem_body(401, "auth.invalid-credential"),
        )
        with self.assertRaises(revc.DeniedError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.kind, "denied")
        self.assertEqual(error.status, 401)
        self.assertEqual(error.code, "auth.invalid-credential")
        self.assertIsNone(error.retry_after_seconds)
        self.assertEqual(error.trace_id, TRACE_ID)

    def test_403_maps_to_denied(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=403,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE},
            body=fixtures.problem_body(403, "evidence.denied"),
        )
        with self.assertRaises(revc.DeniedError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.status, 403)
        self.assertEqual(error.code, "evidence.denied")

    def test_429_maps_to_denied_with_retry_after(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=429,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE, "Retry-After": "30"},
            body=fixtures.problem_body(429, "evidence.rate-limited"),
        )
        with self.assertRaises(revc.DeniedError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.status, 429)
        self.assertEqual(error.retry_after_seconds, 30)

    def test_422_with_the_not_available_code_maps_to_not_available(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=422,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE},
            body=fixtures.problem_body(422, "evidence.unavailable"),
        )
        with self.assertRaises(revc.NotAvailableError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.kind, "not-available")
        self.assertEqual(error.trace_id, TRACE_ID)

    def test_400_with_an_invalid_request_code_maps_to_invalid_request(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=400,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE},
            body=fixtures.problem_body(400, "evidence.invalid-request"),
        )
        with self.assertRaises(revc.InvalidRequestError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.kind, "invalid-request")
        self.assertEqual(error.status, 400)
        self.assertEqual(error.code, "evidence.invalid-request")

    def test_503_with_an_unavailable_code_maps_to_unavailable(self):
        problem = json.loads(
            fixtures.problem_body(503, "source.unavailable").decode("utf-8")
        )
        problem.update(
            title="Source temporarily offline",
            detail="Try the request again later.",
            futureMember=True,
        )
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=503,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE, "Retry-After": "30"},
            body=json.dumps(problem).encode("utf-8"),
        )
        with self.assertRaises(revc.UnavailableError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.kind, "unavailable")
        self.assertEqual(error.status, 503)
        self.assertEqual(error.code, "source.unavailable")
        self.assertEqual(error.trace_id, TRACE_ID)
        self.assertIsNone(error.retry_after_seconds)

    def test_shared_problems_retain_validated_identifiers_through_status_fallback(self):
        for fixture in RESPONSE_FIXTURES["problems"]:
            with self.subTest(fixture=fixture["name"]):
                self.server.routes["POST /v1/evidence"] = StubRoute(
                    status=fixture["status"],
                    headers={"Content-Type": PROBLEM_MEDIA_TYPE, "Retry-After": "2"},
                    body=fixture["body"].encode("utf-8"),
                )
                calls = len(self.server.requests)
                with self.assertRaises(revc.EvidenceClientError) as raised:
                    self._send(self._client())
                error = raised.exception
                self.assertEqual(error.kind, fixture["kind"])
                self.assertEqual(error.status, fixture["status"])
                self.assertEqual(error.code, fixture.get("code"))
                self.assertEqual(error.problem_type, fixture.get("problemType"))
                self.assertEqual(error.trace_id, TRACE_ID)
                self.assertEqual(error.retry_after_seconds, 2 if fixture["status"] == 429 else None)
                diagnostics = str(error) + repr(error)
                self.assertNotIn("Example problem", diagnostics)
                if error.problem_type:
                    self.assertNotIn(error.problem_type, diagnostics)
                if "future-" in (error.code or ""):
                    self.assertNotIn(error.code, diagnostics)
                self.assertEqual(len(self.server.requests), calls + 1)

    def test_shared_ordinary_responses_accept_additions_and_require_unique_complete_json(self):
        client = self._client()
        for name in ("additive", "duplicate", "missingRequired"):
            with self.subTest(fixture=name):
                self.server.routes["GET /v1/evidence-definitions"] = StubRoute(
                    status=200,
                    headers={"Content-Type": "application/json"},
                    body=RESPONSE_FIXTURES["definitions"][name].encode("utf-8"),
                )
                self.server.routes["POST /v1/evidence/batch"] = StubRoute(
                    status=200,
                    headers={"Content-Type": "application/vnd.registrystack.evidence.request-batch+json"},
                    body=RESPONSE_FIXTURES["requestBatch"][name].encode("utf-8"),
                )
                prepared = client.prepare_batch(fixtures.request_batch_spec())
                holder_batch = RESPONSE_FIXTURES["holderBatch"][name].encode("utf-8")
                if name == "additive":
                    document = client.discover()
                    self.assertEqual(document["schema"], "registry.evidence-definitions/v1")
                    self.assertEqual(document["definitions"], [])
                    self.assertNotIn("futureMember", document)
                    batch = client.request_and_verify_batch(prepared)
                    self.assertEqual(batch.items, [{"status": "not_available"}] * 2)
                    parsed = revc.SdJwtVcBatchResponse.parse(holder_batch)
                    self.assertEqual(list(parsed.credentials), ["credential-for-key-0", "credential-for-key-1"])
                else:
                    for invoke in (
                        client.discover,
                        lambda: client.request_and_verify_batch(prepared),
                        lambda: revc.SdJwtVcBatchResponse.parse(holder_batch),
                    ):
                        with self.assertRaises(revc.ProtocolError) as raised:
                            invoke()
                        self.assertEqual(raised.exception.status, 200)

    def test_shared_discovery_defaults_omitted_binding_mode_and_channel(self):
        self.server.routes["GET /v1/evidence-definitions"] = StubRoute(
            status=200,
            headers={"Content-Type": "application/json"},
            body=RESPONSE_FIXTURES["definitionsWithoutModes"].encode("utf-8"),
        )
        definition, = self._client().discover()["definitions"]
        self.assertNotIn("subjectBindingMode", definition)
        self.assertNotIn("channel", definition)

    def test_shared_ordinary_responses_refuse_wrong_json_types(self):
        client = self._client()
        routes = {
            "definitions": ("GET /v1/evidence-definitions", "application/json"),
            "requestBatch": (
                "POST /v1/evidence/batch",
                "application/vnd.registrystack.evidence.request-batch+json",
            ),
            "jwks": ("GET /.well-known/evidence/jwks.json", "application/jwk-set+json"),
        }
        for fixture in RESPONSE_FIXTURES["wrongShapes"]:
            with self.subTest(fixture=fixture["name"]):
                target = fixture["target"]
                body = fixture["body"].encode("utf-8")
                if target != "holderBatch":
                    route, media_type = routes[target]
                    self.server.routes[route] = StubRoute(
                        status=200, headers={"Content-Type": media_type}, body=body,
                    )
                invoke = {
                    "definitions": client.discover,
                    "requestBatch": lambda: client.request_and_verify_batch(
                        client.prepare_batch(fixtures.request_batch_spec())
                    ),
                    "jwks": client.fetch_jwks,
                    "holderBatch": lambda: revc.SdJwtVcBatchResponse.parse(body),
                }
                with self.assertRaises(revc.ProtocolError) as raised:
                    invoke[target]()
                self.assertEqual(raised.exception.status, 200)

    def test_a_success_with_the_wrong_media_type_maps_to_protocol(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=200,
            headers={"Content-Type": "text/plain"},
            body=b"not a JWS",
        )
        with self.assertRaises(revc.ProtocolError) as raised:
            self._send(self._client())
        error = raised.exception
        self.assertEqual(error.status, 200)
        self.assertIsNone(error.code)

    def test_an_oversized_response_maps_to_transport(self):
        self.server.routes["POST /v1/evidence"] = StubRoute(
            status=200,
            headers={"Content-Type": EVIDENCE_JWS_MEDIA_TYPE},
            body=b"x" * 64,
        )
        with self.assertRaises(revc.TransportError) as raised:
            self._send(self._client(maximum_response_bytes=16))
        error = raised.exception
        self.assertEqual(error.kind, "transport")
        self.assertEqual(error.transport_kind, "response-too-large")


if __name__ == "__main__":
    unittest.main()
