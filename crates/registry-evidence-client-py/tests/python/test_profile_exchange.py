"""Native profile plus exchange binding and definition-pin proof."""

from __future__ import annotations

import contextlib
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS_DIR))
import bootstrap  # noqa: E402

bootstrap.ensure_built()
import registry_evidence_client as revc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[4]
CONTRACTS = json.loads((ROOT / "products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json").read_text())
# The contracts file carries an envelope the published definitions document does not.
for _member in ("apiVersion", "kind"):
    del CONTRACTS[_member]
JWKS = json.loads((ROOT / "crates/registry-evidence-client-py/tests/fixtures/jwks.json").read_text())
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
KEY = {
    "kty": "EC", "crv": "P-256", "alg": "ES256",
    "kid": "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo",
    "d": "MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4",
    "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
    "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU",
}


@contextlib.contextmanager
def profile_stub_server(*, grant_types, routes, jwks=JWKS):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            self.handle_request()

        def handle_request(self):
            body = self.rfile.read(int(self.headers.get("content-length", "0")))
            authorization = self.headers.get("authorization")
            requests.append((self.command, self.path, body, authorization))
            origin = f"http://127.0.0.1:{self.server.server_port}"
            if self.path == "/.well-known/oauth-protected-resource":
                self.reply(200, {
                    "resource": origin, "authorization_servers": [origin],
                    "jwks_uri": f"{origin}/.well-known/evidence/jwks.json",
                    "bearer_methods_supported": ["header"],
                }, "application/json")
            elif self.path == "/.well-known/oauth-authorization-server":
                self.reply(200, {
                    "issuer": origin, "token_endpoint": f"{origin}/token",
                    "grant_types_supported": grant_types,
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                }, "application/json")
            elif self.path == "/.well-known/evidence/jwks.json":
                self.reply(200, jwks, "application/jwk-set+json")
            elif self.path in routes:
                status, payload, media = routes[self.path](body, authorization)
                self.reply(status, payload, media)
            else:
                self.reply(404, {}, "application/json")

        def reply(self, status, payload, media):
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            if self.path == "/.well-known/oauth-protected-resource":
                self.send_header("registry-posture", "development")
            self.send_header("content-type", media)
            self.send_header("content-length", str(len(encoded)))
            self.send_header("traceparent", f"00-{TRACE_ID}-00f067aa0ba902b7-01")
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        yield origin, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def write_client_profile(
    directory, *, origin, client_id, private_key_variable, contracts,
    handle, definition, assurance_profile, revision,
):
    profile_path = pathlib.Path(directory) / "client.json"
    profile_path.write_text(json.dumps({
        "apiVersion": "id.registrystack.org/formats/evidence/client-profile/v1",
        "kind": "EvidenceClientProfile", "baseUrl": origin, "clientId": client_id,
        "privateKey": {"type": "environment", "variable": private_key_variable},
        "trust": {"type": "local-loopback-discovery"}, "contracts": contracts,
        "oauth": {
            "clientAssertionAudience": origin, "resource": "urn:registry:evidence",
            "scopes": ["evidence:invoke"],
        },
        "expected": {"definitions": {handle: {
            "configurationRevision": revision, "evidenceType": definition["evidenceType"],
            "purpose": definition["purpose"], "assuranceProfile": assurance_profile,
            "responseFormat": "signed-jws",
        }}},
    }), encoding="utf-8")
    profile_path.chmod(0o600)
    return profile_path


class ProfileExchangeTest(unittest.TestCase):
    def test_profile_exchange_preserves_authority_and_selected_definition_pins(self):
        revision = [CONTRACTS["definitions"][0]["configurationRevision"]]

        def token_route(body, _authorization):
            if parse_qs(body.decode("utf-8")).get("grant_type") != [
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ]:
                return (400, {}, "application/json")
            return (200, {
                "access_token": "staff-token", "token_type": "Bearer", "expires_in": 300,
                "scope": "evidence:invoke",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            }, "application/json")

        def definitions_route(_body, _authorization):
            return (200, {
                **CONTRACTS, "schema": "registry.evidence-definitions/v1",
                "maximumHolderBoundBatchSize": 1, "futureMember": {"safeToIgnore": True},
                "definitions": [
                    dict(CONTRACTS["definitions"][0], configurationRevision=revision[0]),
                    *CONTRACTS["definitions"][1:],
                ],
            }, "application/json")

        def evidence_route(_body, _authorization):
            return (503, {"type": "about:blank", "title": "synthetic refusal", "status": 503},
                    "application/problem+json")

        with profile_stub_server(
            grant_types=["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
            jwks={**JWKS, "futureMember": {"safeToIgnore": True}},
            routes={
                "/token": token_route,
                "/v1/evidence-definitions": definitions_route,
                "/v1/evidence": evidence_route,
            },
        ) as (origin, requests):
            with tempfile.TemporaryDirectory(prefix="evidence-profile-exchange-") as directory:
                profile_path = write_client_profile(
                    directory, origin=origin, client_id="profile-staff",
                    private_key_variable="UNUSED_PROFILE_EXCHANGE_KEY",
                    contracts={"type": "published"}, handle="farmer-status",
                    definition=CONTRACTS["definitions"][0],
                    assurance_profile=CONTRACTS["assuranceProfile"], revision=revision[0],
                )

                profile_client = revc.EvidenceClient.from_profile(str(profile_path), KEY)
                profile_client.refresh_metadata()
                self.assertTrue(any(path == "/.well-known/evidence/jwks.json" for _, path, _, _ in requests))
                self.assertFalse(any(path == "/token" for _, path, _, _ in requests))

                def authorization(resource):
                    return {"exchange": {
                        "client": {"token_endpoint": f"{origin}/token", "client_id": "profile-staff",
                                   "client_key": KEY, "audience": origin, "resource": resource,
                                   "scopes": ["evidence:invoke"]},
                        "context": {"issuer": "https://portal.example", "subject": "person-1",
                                    "audience": origin, "generation": "verified-1",
                                    "deadline_seconds": int(time.time()) + 120},
                        "first_party": {"key": KEY, "attributes": {"registry_actor_kind": "human"}},
                    }}

                request = lambda client: client.request(
                    handle="farmer-status", **{"farmer-number": "F-123"}
                )
                mismatched = revc.EvidenceClient.from_profile_with_authorization(
                    str(profile_path), authorization("urn:wrong"))
                with self.assertRaises(TypeError):
                    mismatched.request(
                        requirement="farmer-status", **{"farmer-number": "F-123"}
                    )
                with self.assertRaises(revc.ConfigurationError):
                    request(mismatched)
                self.assertFalse(any(path == "/token" for _, path, _, _ in requests))

                client = revc.EvidenceClient.from_profile_with_authorization(
                    str(profile_path), authorization("urn:registry:evidence"))
                with self.assertRaises(revc.EvidenceClientError):
                    request(client)
                self.assertEqual(sum(path == "/token" for _, path, _, _ in requests), 1)
                self.assertEqual(sum(path == "/v1/evidence" for _, path, _, _ in requests), 1)

                revision[0] = "sha256:" + "2" * 64
                drifted = revc.EvidenceClient.from_profile_with_authorization(
                    str(profile_path), authorization("urn:registry:evidence"))
                with self.assertRaises(revc.ConfigurationError):
                    request(drifted)
                self.assertEqual(sum(path == "/v1/evidence" for _, path, _, _ in requests), 1)

    def test_progressive_request_refuses_over_ceiling_multi_field_utf8_selector_before_any_request(
        self,
    ):
        revision = "sha256:" + "1" * 64
        reviewed_contracts = {
            "apiVersion": "id.registrystack.org/formats/evidence/client-contracts/v1",
            "kind": "EvidenceClientContracts",
            "assuranceProfile": "local",
            "audience": "urn:example:py-test:audience",
            "issuedBy": "urn:example:py-test:issuer",
            "providedBy": "urn:example:py-test:provider",
            "definitions": [
                {
                    "handle": "multi-field-status",
                    "requirement": "urn:example:py-test:requirement:multi-field-status:v1",
                    "configurationRevision": revision,
                    "kind": "criterion",
                    "evidenceType": "urn:example:py-test:evidence-type:multi-field-status:v1",
                    "purpose": "example-decision",
                    "responseFormats": ["signed-jws"],
                    "referenceFrameworks": [
                        "urn:example:py-test:framework:multi-field-status:v1"
                    ],
                    "subjects": [
                        {
                            "role": "subject",
                            "cardinality": "one",
                            "selector": {
                                "profile": "multi-field-v1",
                                "valueOrigin": "request",
                                "maximumAggregateBytes": 16,
                                "fields": [
                                    {
                                        "type": "string",
                                        "name": "first_part",
                                        "minimumBytes": 1,
                                        "maximumBytes": 16,
                                    },
                                    {
                                        "type": "string",
                                        "name": "second_part",
                                        "minimumBytes": 1,
                                        "maximumBytes": 16,
                                    },
                                ],
                            },
                        }
                    ],
                    "concepts": [
                        {
                            "handle": "status-holds",
                            "concept": "urn:example:py-test:concept:status-holds",
                            "required": True,
                            "form": {"type": "boolean"},
                        }
                    ],
                }
            ],
        }

        def token_route(body, _authorization):
            if parse_qs(body.decode("utf-8")).get("grant_type") != ["client_credentials"]:
                return (400, {}, "application/json")
            return (200, {
                "access_token": "profile-token", "token_type": "Bearer",
                "expires_in": 300, "scope": "evidence:invoke",
            }, "application/json")

        def evidence_route(_body, authorization):
            if authorization != "Bearer profile-token":
                return (401, {}, "application/json")
            return (503, {
                "type": "https://id.registrystack.org/problems/registry-evidence/service/unavailable",
                "title": "Service is unavailable", "status": 503,
                "detail": "the request could not be served",
                "code": "service.unavailable", "traceId": TRACE_ID,
            }, "application/problem+json")

        with profile_stub_server(
            grant_types=["client_credentials"],
            routes={"/token": token_route, "/v1/evidence": evidence_route},
        ) as (origin, requests):
            with tempfile.TemporaryDirectory(prefix="evidence-aggregate-ceiling-") as directory:
                contracts_path = pathlib.Path(directory) / "reviewed-contracts.json"
                contracts_path.write_text(json.dumps(reviewed_contracts), encoding="utf-8")
                contracts_path.chmod(0o600)
                profile_path = write_client_profile(
                    directory, origin=origin, client_id="profile-client",
                    private_key_variable="UNUSED_PROFILE_AGGREGATE_KEY",
                    contracts={"type": "reviewed", "file": "reviewed-contracts.json"},
                    handle="multi-field-status", definition=reviewed_contracts["definitions"][0],
                    assurance_profile=reviewed_contracts["assuranceProfile"], revision=revision,
                )

                client = revc.EvidenceClient.from_profile(str(profile_path), KEY)
                client.refresh_metadata()
                requests_after_refresh = len(requests)
                self.assertEqual(
                    sum(path == "/v1/evidence-definitions" for _, path, _, _ in requests),
                    0,
                )
                self.assertEqual(
                    sum(path == "/token" for _, path, _, _ in requests), 0
                )
                self.assertEqual(
                    sum(path == "/v1/evidence" for _, path, _, _ in requests), 0
                )

                # Individual fields are each within their 16-byte bound and total
                # 15 characters, but their UTF-8 byte sum is 10 + 7 = 17 > 16.
                first_part = "caf\u00e9-1234"
                over_second_part = "r\u00e9sum1"
                at_ceiling_second_part = "r\u00e9sum"
                self.assertEqual(len(first_part.encode("utf-8")), 10)
                self.assertEqual(len(over_second_part.encode("utf-8")), 7)
                self.assertEqual(len(at_ceiling_second_part.encode("utf-8")), 6)
                self.assertEqual(len(first_part) + len(over_second_part), 15)

                with self.assertRaises(revc.ConfigurationError) as raised:
                    client.request(
                        handle="multi-field-status",
                        first_part=first_part,
                        second_part=over_second_part,
                    )
                error = raised.exception
                self.assertEqual(error.kind, "configuration")
                self.assertEqual(
                    str(error),
                    "the client cannot be used as configured: the request did not select exactly one complete published definition",
                )
                self.assertIsNone(error.status)
                self.assertIsNone(error.code)
                diagnostics = str(error) + repr(error)
                for forbidden in (
                    first_part,
                    over_second_part,
                    "caf\u00e9",
                    "r\u00e9sum",
                    "first_part",
                    "second_part",
                ):
                    self.assertNotIn(forbidden, diagnostics)
                self.assertEqual(len(requests), requests_after_refresh)
                self.assertEqual(
                    sum(path == "/v1/evidence-definitions" for _, path, _, _ in requests),
                    0,
                )
                self.assertEqual(
                    sum(path == "/token" for _, path, _, _ in requests), 0
                )
                self.assertEqual(
                    sum(path == "/v1/evidence" for _, path, _, _ in requests), 0
                )

                # Positive control: 10 + 6 = 16 UTF-8 bytes reaches POST /v1/evidence.
                with self.assertRaises(revc.UnavailableError) as raised:
                    client.request(
                        handle="multi-field-status",
                        first_part=first_part,
                        second_part=at_ceiling_second_part,
                    )
                self.assertEqual(raised.exception.kind, "unavailable")
                self.assertEqual(raised.exception.status, 503)
                self.assertEqual(raised.exception.code, "service.unavailable")
                self.assertEqual(
                    sum(path == "/v1/evidence-definitions" for _, path, _, _ in requests),
                    0,
                )
                self.assertEqual(
                    sum(path == "/token" for _, path, _, _ in requests), 1
                )
                evidence_requests = [
                    body for _, path, body, _ in requests if path == "/v1/evidence"
                ]
                self.assertEqual(len(evidence_requests), 1)
                evidence_body = json.loads(evidence_requests[0].decode("utf-8"))
                self.assertEqual(
                    evidence_body["subjects"][0]["selector"]["values"],
                    {
                        "first_part": first_part,
                        "second_part": at_ceiling_second_part,
                    },
                )


if __name__ == "__main__":
    unittest.main()
