"""`discover()` and `fetch_jwks()` against a stub server.

`discover()` requires a credential (`Authorization: Bearer <token>`);
`fetch_jwks()` never sends one, since a key set fetched from the same origin
as the response it would verify establishes nothing (see `client.rs`'s own
`Credential::None` for that endpoint). Both endpoints return a plain Python
dict built from the deployment's JSON, not a dataclass: this file checks the
camelCase shape survives untouched.
"""

from __future__ import annotations

import copy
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

JSON_MEDIA_TYPE = "application/json"
JWKS_MEDIA_TYPE = "application/jwk-set+json"

DEFINITIONS_DOCUMENT = {
    "schema": "registry.evidence-definitions/v1",
    "assuranceProfile": "local",
    "audience": "urn:example:py-test:audience",
    "issuedBy": "https://issuer.example.test",
    "providedBy": "https://provider.example.test",
    "maximumHolderBoundBatchSize": 4,
    "definitions": [
        {
            "handle": "status",
            "requirement": "urn:example:py-test:requirement:status:v1",
            # Published per definition, so a relying party pins one requirement
            # without depending on the rest of the deployment.
            "configurationRevision": "test-revision-1",
            "kind": "criterion",
            "evidenceType": "urn:example:py-test:evidence-type:status:v1",
            "purpose": "example-decision",
            "responseFormats": ["signed-jws", "sd-jwt-vc"],
            "referenceFrameworks": ["urn:example:py-test:framework:status:v1"],
            "subjects": [
                {
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "record-lookup-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 200,
                        "fields": [
                            {
                                "type": "string",
                                "name": "record_reference",
                                "minimumBytes": 1,
                                "maximumBytes": 200,
                            }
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


def _two_channel_document() -> dict:
    """A definition granted on both channels: one entry, the source channel's
    shape as its own, the holder-presented shape as its alternative."""
    document = copy.deepcopy(DEFINITIONS_DOCUMENT)
    definition = document["definitions"][0]
    definition["channel"] = "source"
    definition["alternatives"] = [
        {
            "channel": "holder-presented",
            "responseFormats": ["signed-jws"],
            "subjects": [
                {
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "session-reference-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 128,
                        "fields": [
                            {
                                "type": "string",
                                "name": "session_reference",
                                "minimumBytes": 1,
                                "maximumBytes": 128,
                            }
                        ],
                    },
                }
            ],
        }
    ]
    return document


class DiscoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = StubServer({})
        self.addCleanup(self.server.close)

    def _client(self, **bounds):
        return revc.EvidenceClient(
            self.server.base_url, fixtures.VALID_JWKS, [], "test-token", **bounds
        )

    def _serve_definitions(self, document: dict = DEFINITIONS_DOCUMENT) -> bytes:
        body = json.dumps(document).encode("utf-8")
        self.server.routes["GET /v1/evidence-definitions"] = StubRoute(
            status=200,
            headers={"Content-Type": JSON_MEDIA_TYPE},
            body=body,
        )
        return body

    def test_discover_returns_the_definitions_document_as_a_dict(self):
        self._serve_definitions()
        document = self._client().discover()
        self.assertEqual(document, DEFINITIONS_DOCUMENT)
        # The revision a relying party pins reaches the caller from the
        # definition it belongs to, not from the document.
        self.assertNotIn("configurationRevision", document)
        self.assertEqual(
            document["definitions"][0]["configurationRevision"], "test-revision-1"
        )
        self.assertEqual(
            document["definitions"][0]["subjects"][0]["selector"][
                "maximumAggregateBytes"
            ],
            200,
        )

    def test_discover_carries_the_channel_and_the_alternatives_of_a_two_channel_definition(
        self,
    ):
        self._serve_definitions(_two_channel_document())
        document = self._client().discover()
        self.assertEqual(len(document["definitions"]), 1)
        definition = document["definitions"][0]
        self.assertEqual(definition["channel"], "source")
        self.assertEqual(
            definition["subjects"][0]["selector"]["profile"], "record-lookup-v1"
        )
        self.assertEqual(
            definition["subjects"][0]["selector"]["maximumAggregateBytes"], 200
        )
        self.assertEqual(len(definition["alternatives"]), 1)
        alternative = definition["alternatives"][0]
        self.assertEqual(alternative["channel"], "holder-presented")
        self.assertEqual(alternative["responseFormats"], ["signed-jws"])
        self.assertEqual(
            alternative["subjects"][0]["selector"]["profile"], "session-reference-v1"
        )
        self.assertEqual(
            alternative["subjects"][0]["selector"]["maximumAggregateBytes"], 128
        )

    def test_discover_omits_the_channel_members_of_a_source_only_definition(self):
        self._serve_definitions()
        definition = self._client().discover()["definitions"][0]
        self.assertNotIn("channel", definition)
        self.assertNotIn("alternatives", definition)

    def test_discover_refuses_a_definitions_document_missing_maximum_aggregate_bytes(
        self,
    ):
        missing_primary = copy.deepcopy(DEFINITIONS_DOCUMENT)
        del missing_primary["definitions"][0]["subjects"][0]["selector"][
            "maximumAggregateBytes"
        ]

        missing_alternative = _two_channel_document()
        del missing_alternative["definitions"][0]["alternatives"][0]["subjects"][0][
            "selector"
        ]["maximumAggregateBytes"]

        for label, document in (
            ("primary selector", missing_primary),
            ("alternative selector", missing_alternative),
        ):
            with self.subTest(selector=label):
                self._serve_definitions(document)
                calls = len(self.server.requests)
                with self.assertRaises(revc.ProtocolError) as raised:
                    self._client().discover()
                self.assertEqual(raised.exception.kind, "protocol")
                self.assertEqual(raised.exception.status, 200)
                self.assertIsNone(raised.exception.code)
                self.assertEqual(len(self.server.requests), calls + 1)

    def test_the_metadata_bound_governs_discovery_and_the_response_bound_does_not(self):
        """The two bounds answer different questions.

        `maximum_response_bytes` is derived from what the verifier accepts as a
        signed response, and the discovery document is neither signed nor
        verified, so tightening one must not silently disable the other
        endpoint.
        """
        body = self._serve_definitions()
        document = self._client(maximum_response_bytes=1).discover()
        self.assertEqual(document, DEFINITIONS_DOCUMENT)

        with self.assertRaises(revc.TransportError) as raised:
            self._client(max_metadata_bytes=len(body) - 1).discover()
        self.assertEqual(raised.exception.transport_kind, "response-too-large")

    def test_discover_sends_a_bearer_credential(self):
        self._serve_definitions()
        self._client().discover()
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(
            self.server.requests[0].headers.get("authorization"),
            "Bearer test-token",
        )

    def test_fetch_jwks_returns_the_committed_fixture_as_a_dict(self):
        fixture_path = (
            pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "jwks.json"
        )
        jwks_bytes = fixture_path.read_bytes()
        self.server.routes["GET /.well-known/evidence/jwks.json"] = StubRoute(
            status=200,
            headers={"Content-Type": JWKS_MEDIA_TYPE},
            body=jwks_bytes,
        )
        document = self._client().fetch_jwks()
        self.assertEqual(document, json.loads(jwks_bytes))

    def test_fetch_jwks_sends_no_credential(self):
        self.server.routes["GET /.well-known/evidence/jwks.json"] = StubRoute(
            status=200,
            headers={"Content-Type": JWKS_MEDIA_TYPE},
            body=b'{"keys": []}',
        )
        self._client().fetch_jwks()
        self.assertEqual(len(self.server.requests), 1)
        self.assertNotIn("authorization", self.server.requests[0].headers)


if __name__ == "__main__":
    unittest.main()
