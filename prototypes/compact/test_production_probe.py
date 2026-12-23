# SPDX-License-Identifier: Apache-2.0

import base64
import json
import ssl
import tempfile
import unittest
from contextlib import closing
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

import production_probe as probe


class ProductionProbeTests(unittest.TestCase):
    def test_source_explicitly_sets_the_tls_floor_independent_of_python_defaults(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch("production_probe.ssl.SSLContext"),
        ):
            context = probe.test_tls(Path(temp), "127.0.0.1")
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_provider_requires_authenticated_https_and_the_fixture_ca(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            with probe.synthetic_source(work, "127.0.0.1", "synthetic-token") as server:
                address = server.server_address
                with closing(HTTPSConnection(*address, timeout=2)) as connection:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        connection.request("GET", "/people/adult")
                context = ssl.create_default_context(cafile=str(work / "ca.pem"))
                for token, expected in [("other", 401), ("synthetic-token", 200)]:
                    with closing(
                        HTTPSConnection(*address, context=context, timeout=2)
                    ) as connection:
                        connection.request(
                            "GET",
                            "/people/adult",
                            headers={"Authorization": "Bearer " + token},
                        )
                        response = connection.getresponse()
                        self.assertEqual(response.status, expected)
                        if expected == 200:
                            self.assertEqual(json.loads(response.read())["total"], 1)

    def test_the_binding_uses_every_byte_of_a_random_key(self):
        # Evidence uses the stored bytes, and a random key can end in a newline.
        body = probe._request_body()
        bindings = set()
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "secrets").mkdir()
            for key in (b"k" * 31, b"k" * 31 + b"\n", b" " + b"k" * 31):
                (work / "secrets/subject-binding-hmac-key").write_bytes(key)
                bindings.add(probe.expected_binding(work, body))
        self.assertEqual(len(bindings), 3)

    def test_signed_journey_needs_correlated_access_and_release_audit(self):
        refusal = {
            "schema": "registry.evidence.audit.authorization-refusal/v2",
            "record": {
                "phase": "denial",
                "decision": "not-authorized",
                "assuranceProfile": "production",
            },
        }
        access = {
            "schema": "registry.evidence.audit/v3",
            "correlation": "operation",
            "record": {
                "phase": "access-attempt",
                "operation": "operation",
                "requirement": probe.REQUIREMENT,
                "decision": "authorized",
                "assuranceProfile": "production",
            },
        }
        release = access | {
            "record": access["record"]
            | {
                "phase": "disclosure-release",
                "decision": "released",
                "signingKeyId": "test-key",
                "evidenceId": "evidence",
                "disclosedConcepts": [probe.CONCEPT],
            }
        }

        def records(*events):
            return "\n".join(map(json.dumps, (refusal, *events)))

        answers = [(probe.REQUIREMENT, probe.CONCEPT, "evidence", "test-key")]
        probe.check_audit(records(access, release), [], answers)
        for bad in [
            records(access),
            records(release, access),
            records(access, release | {"correlation": "different"}),
            records(access, release).replace("test-key", "wrong"),
        ]:
            with self.assertRaises(RuntimeError):
                probe.check_audit(bad, [], answers)

    def test_audit_requires_one_denial_and_no_caller_or_request_values(self):
        denial = {
            "schema": "registry.evidence.audit.authorization-refusal/v2",
            "record": {
                "phase": "denial",
                "decision": "not-authorized",
                "assuranceProfile": "production",
            },
        }
        valid = json.dumps(denial)
        probe.check_audit(valid, ["private-canary"])
        for bad in [
            "",
            valid + "\n" + valid,
            valid + "\n" + json.dumps({"schema": "registry.evidence.audit/v3"}),
            valid.replace("not-authorized", "released"),
            valid.replace("denial", "private-canary"),
            json.dumps(denial | {"subject": "private-canary"}),
        ]:
            with self.assertRaises(RuntimeError) as error:
                probe.check_audit(bad, ["private-canary"])
            self.assertNotIn("private-canary", str(error.exception))

    def test_only_production_with_no_development_settings_is_ready(self):
        ready = {"status": "ready", "posture": "production", "developmentSettings": []}
        probe.check_ready(ready)
        for change in [
            {"posture": "development"},
            {"developmentSettings": ["private-canary"]},
            {"status": "starting"},
        ]:
            with self.assertRaises(RuntimeError) as error:
                probe.check_ready(ready | change)
            self.assertNotIn("private-canary", str(error.exception))

    def test_definitions_require_the_selected_production_revision(self):
        definition = {
            "requirement": probe.REQUIREMENT,
            "configurationRevision": "sha256:" + "a" * 64,
        }
        reply = {
            "assuranceProfile": "production",
            "audience": probe.AUDIENCE,
            "definitions": [definition],
        }
        probe.check_definitions(reply)
        for change in [
            {"assuranceProfile": "local"},
            {"audience": "private-canary"},
            {"definitions": []},
            {"definitions": [definition | {"configurationRevision": "sha256:"}]},
        ]:
            with self.assertRaises(RuntimeError) as error:
                probe.check_definitions(reply | change)
            self.assertNotIn("private-canary", str(error.exception))

    def test_transit_fixture_accepts_only_the_pinned_version_and_prehashed_jws(self):
        key = ec.generate_private_key(ec.SECP256R1())
        digest = bytes(range(32))
        request = {
            "key_version": "1",
            "marshaling_algorithm": "jws",
            "prehashed": True,
            "input": base64.b64encode(digest).decode(),
        }
        signature = probe.sign(key, request)
        self.assertTrue(signature.startswith("vault:v1:"))
        raw = base64.urlsafe_b64decode(signature.removeprefix("vault:v1:") + "==")
        self.assertEqual(len(raw), 64)
        encoded = utils.encode_dss_signature(
            int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        )
        key.public_key().verify(
            encoded, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
        for change in [
            {"key_version": "2"},
            {"marshaling_algorithm": "asn1"},
            {"prehashed": False},
            {"input": "AA=="},
        ]:
            with self.assertRaises(ValueError):
                probe.sign(key, request | change)
