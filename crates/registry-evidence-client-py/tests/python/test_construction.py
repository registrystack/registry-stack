"""Construction-time refusals.

Every case here is caught inside `EvidenceClientConfig::validate` (see
`crates/registry-evidence-client/src/config.rs`), before any HTTP client is
even built, let alone any request sent.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import time
import unittest

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS_DIR))
sys.path.insert(0, str(_TESTS_DIR / "helpers"))

import bootstrap  # noqa: E402

bootstrap.ensure_built()

import fixtures  # noqa: E402
import registry_evidence_client as revc  # noqa: E402


class ConstructionTest(unittest.TestCase):
    def test_development_peer_refusal_is_an_explicit_option(self):
        for refuse in (False, True):
            with self.subTest(refuse=refuse):
                self.assertIsInstance(
                    revc.EvidenceClient(
                        "https://evidence.example.invalid/",
                        fixtures.VALID_JWKS,
                        [],
                        "construction-test-token",
                        refuse_development_peer=refuse,
                    ),
                    revc.EvidenceClient,
                )

    def test_exchange_authorization_constructs_offline_and_rejects_ambiguous_token(self):
        # Synthetic P-256 key matching the committed public test fixture.
        key = {
            "kty": "EC", "crv": "P-256", "alg": "ES256",
            "kid": "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo",
            "d": "MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4",
            "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
            "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU",
        }
        authorization = {"exchange": {
            "client": {"token_endpoint": "https://issuer.example/token", "client_id": "staff-client",
                       "client_key": key, "audience": "https://issuer.example",
                       "resource": "urn:registry:evidence", "scopes": ["evidence:invoke"]},
            "context": {"issuer": "https://portal.example", "subject": "staff-1",
                        "audience": "https://issuer.example", "generation": "verified-1",
                        "deadline_seconds": int(time.time()) + 300},
            "first_party": {"key": key, "attributes": {"registry_actor_kind": "human"}},
        }}
        client = revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                     authorization=authorization)
        self.assertIsInstance(client, revc.EvidenceClient)
        with self.assertRaises(revc.ConfigurationError):
            revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                "ambiguous", authorization=authorization)

        # The assertion audience is the authorization server's issuer
        # identifier and has no default; both credential shapes name it, and
        # an exchange names each client that omits it by its member path.
        unstated_client = dict(authorization["exchange"]["client"])
        del unstated_client["audience"]
        unstated = {"exchange": {**authorization["exchange"], "client": unstated_client}}
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                authorization=unstated)
        self.assertIn('authorization["exchange"]["client"]["audience"]', str(raised.exception))
        remote = {"exchange": {
            "client": authorization["exchange"]["client"],
            "context": {**authorization["exchange"]["context"], "issuer": "https://casework.example",
                        "grant_id": "grant-1"},
            "remote": {"endpoint": "https://casework.example/v1/task-grants/grant-1/assertion",
                       "bootstrap": {**authorization["exchange"]["client"], "resource": "urn:casework",
                                     "scopes": ["casework:grants:assert"]},
                       "bootstrap_resource": "urn:casework", "bootstrap_scope": "casework:grants:assert"},
        }}
        self.assertIsInstance(revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                                  authorization=remote), revc.EvidenceClient)
        unstated_bootstrap = dict(remote["exchange"]["remote"]["bootstrap"])
        del unstated_bootstrap["audience"]
        unstated = {"exchange": {**remote["exchange"],
                                 "remote": {**remote["exchange"]["remote"], "bootstrap": unstated_bootstrap}}}
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                authorization=unstated)
        self.assertIn('authorization["exchange"]["remote"]["bootstrap"]["audience"]',
                      str(raised.exception))
        with self.assertRaisesRegex(revc.ConfigurationError, "`audience`"):
            revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                {"private_key_jwt": {"token_endpoint": "https://issuer.example/token",
                                                     "client_id": "staff-client", "client_key": key}})
        direct = revc.EvidenceClient("https://evidence.example", fixtures.VALID_JWKS, [],
                                     {"private_key_jwt": {"token_endpoint": "https://issuer.example/token",
                                                          "client_id": "staff-client", "client_key": key,
                                                          "audience": "https://issuer.example"}})
        self.assertIsInstance(direct, revc.EvidenceClient)

    def test_a_non_https_non_loopback_base_url_is_refused(self):
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient("http://example.org", fixtures.VALID_JWKS, [], "test-token")
        error = raised.exception
        self.assertEqual(error.kind, "configuration")
        # A caller branches on `kind`, never by parsing `str(error)`: the
        # message is never JSON-shaped.
        self.assertFalse(str(error).strip().startswith("{"))

    def test_an_empty_key_set_is_refused(self):
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient("https://example.org", {"keys": []}, [], "test-token")
        self.assertEqual(raised.exception.kind, "configuration")

    def test_a_malformed_revoked_key_identifier_is_refused(self):
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient(
                "https://example.org",
                fixtures.VALID_JWKS,
                ["not-a-thumbprint"],
                "test-token",
            )
        self.assertEqual(raised.exception.kind, "configuration")

    def test_a_base_url_with_an_empty_path_segment_is_refused(self):
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient(
                "https://example.org/a//b", fixtures.VALID_JWKS, [], "test-token"
            )
        self.assertEqual(raised.exception.kind, "configuration")

    def test_a_cyclic_mapping_is_refused_as_a_configuration_error(self):
        # Refused earlier than the cases above, in the Python-to-JSON bridge
        # (`src/convert.rs`) rather than in `validate`: a mapping that holds
        # itself has no depth to convert, so the bridge's depth bound ends the
        # descent and the interpreter stays alive to raise.
        cyclic = {}
        cyclic["self"] = cyclic
        with self.assertRaises(revc.ConfigurationError) as raised:
            revc.EvidenceClient("https://example.org", cyclic, [], "test-token")
        self.assertEqual(raised.exception.kind, "configuration")

    def test_a_loopback_http_base_url_is_accepted(self):
        # Not a refusal case: confirms the three refusals above are testing
        # the specific rules, not "any base URL fails". Port 1 is never
        # connected to here; construction never performs I/O.
        client = revc.EvidenceClient(
            "http://127.0.0.1:1",
            fixtures.VALID_JWKS,
            [],
            "test-token",
            attempt_timeout_seconds=5,
            connect_timeout_seconds=2,
        )
        self.assertIsInstance(client, revc.EvidenceClient)

    def test_none_means_omission_for_optional_configuration(self):
        client = revc.EvidenceClient(
            "https://example.org",
            fixtures.VALID_JWKS,
            [],
            "test-token",
            attempt_timeout_seconds=None,
            connect_timeout_seconds=None,
            user_agent=None,
            trusted_root_certificates=None,
            maximum_response_bytes=None,
            max_metadata_bytes=None,
            authorization=None,
            status_when_unavailable=None,
            maximum_status_list_bytes=None,
        )
        self.assertIsInstance(client, revc.EvidenceClient)

    def _client(self, **options):
        return revc.EvidenceClient(
            "https://example.org", fixtures.VALID_JWKS, [], "test-token", **options
        )

    def test_the_status_list_bound_takes_one_byte_through_four_mebibytes(self):
        for maximum in (1, 1_048_576, 4_194_304):
            with self.subTest(maximum=maximum):
                self.assertIsInstance(
                    self._client(maximum_status_list_bytes=maximum), revc.EvidenceClient
                )
        for maximum in (0, 4_194_305, -1, True, 2**64, 1.5, "1024"):
            with self.subTest(maximum=maximum), self.assertRaises(revc.ConfigurationError):
                self._client(maximum_status_list_bytes=maximum)

    def test_status_when_unavailable_is_refuse_or_accept(self):
        for word in ("refuse", "accept"):
            with self.subTest(word=word):
                self.assertIsInstance(
                    self._client(status_when_unavailable=word), revc.EvidenceClient
                )
        for word in ("Refuse", "ignore", ""):
            with self.subTest(word=word), self.assertRaises(revc.ConfigurationError):
                self._client(status_when_unavailable=word)
        with self.assertRaises(TypeError):
            self._client(status_when_unavailable=True)

    def test_numeric_configuration_rejects_booleans_and_overflow(self):
        for options in (
            {"attempt_timeout_seconds": True},
            {"connect_timeout_seconds": False},
            {"maximum_response_bytes": True},
            {"maximum_response_bytes": 2**64},
            {"max_metadata_bytes": True},
            {"max_metadata_bytes": 2**64},
        ):
            with self.subTest(options=options), self.assertRaises(revc.ConfigurationError):
                revc.EvidenceClient(
                    "https://example.org",
                    fixtures.VALID_JWKS,
                    [],
                    "test-token",
                    **options,
                )

    def test_retired_top_level_timeout_name_is_rejected(self):
        with self.assertRaises(TypeError):
            revc.EvidenceClient(
                "https://example.org",
                fixtures.VALID_JWKS,
                [],
                "test-token",
                request_timeout_seconds=30,
            )

    def test_every_exception_carries_every_stable_attribute(self):
        with self.assertRaises(revc.EvidenceClientError) as raised:
            revc.EvidenceClient("http://example.org", fixtures.VALID_JWKS, [], "test-token")
        for attribute in (
            "kind",
            "status",
            "code",
            "trace_id",
            "retry_after_seconds",
            "transport_kind",
            "token_kind",
        ):
            self.assertTrue(hasattr(raised.exception, attribute), attribute)

    def test_profile_load_errors_do_not_disclose_the_profile_path(self):
        # A profile path often names a deployment directory. It is not useful
        # to an application error handler and must not escape in diagnostics.
        with tempfile.TemporaryDirectory(prefix="evidence-profile-canary-") as directory:
            profile = pathlib.Path(directory) / "client-secret-location.json"
            with self.assertRaises(revc.ConfigurationError) as raised:
                revc.EvidenceClient.from_profile(str(profile))
        self.assertEqual(raised.exception.kind, "configuration")
        self.assertNotIn("client-secret-location", str(raised.exception))

    def test_progressive_surface_is_available_on_the_compiled_client(self):
        self.assertTrue(callable(revc.EvidenceClient.from_profile))
        self.assertTrue(callable(revc.EvidenceClient.refresh_metadata))
        self.assertTrue(callable(revc.EvidenceClient.request))
        self.assertTrue(callable(revc.SubjectBindingReceipt.from_json))


if __name__ == "__main__":
    unittest.main()
