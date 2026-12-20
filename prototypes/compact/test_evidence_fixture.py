# SPDX-License-Identifier: Apache-2.0
"""Unit tests plus an opt-in native round trip with --binaries DIR."""

import base64
import json
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import Mock, patch

from evidence_fixture import _check_reply, _request_body, evidence_fixture


def _encode(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


class EvidenceTests(unittest.TestCase):
    def test_only_nonce_changes_between_calls(self):
        first, second = _request_body(), _request_body()
        a, b = first.pop("requestNonce"), second.pop("requestNonce")
        self.assertTrue(a != b and first == second)
        for nonce in (a, b):
            self.assertEqual(len(base64.urlsafe_b64decode(nonce + "=")), 32)

    def test_rejects_incorrect_binding_or_excess_disclosure_without_echo(self):
        body = _request_body()
        payload = {
            "schema": "registry.assertion-evidence/v1",
            "type": "Evidence",
            "assuranceProfile": "local",
            "subjectBinding": "audience-scoped",
            "channel": "source",
            "purpose": body["purpose"],
            "supportsRequirement": body["requirement"],
            "requestNonce": body["requestNonce"],
            "audience": "urn:example:audience:standalone-app",
            "subjects": [
                {"role": "subject", "binding": "urn:evidence:subject:v1_" + "A" * 43}
            ],
            "supportedValues": [
                {
                    "providesValueFor": "urn:example:concept:adult-status:v1",
                    "value": True,
                }
            ],
            "id": "urn:ulid:" + "A" * 26,
            "isConformantTo": "urn:example:evidence-type:adult-status:v1",
            "issuedBy": "urn:example:issuer:standalone-evidence",
            "providedBy": "urn:example:provider:standalone-evidence",
            "issuedAt": "2026-01-01T00:00:00Z",
            "observedAt": "2026-01-01T00:00:00Z",
            "validUntil": "2026-01-01T00:05:00Z",
            "configurationRevision": "sha256:" + "0" * 64,
        }
        header = {
            "alg": "ES256",
            "kid": "B" * 43,
            "typ": "evidence+jws",
            "cty": "application/evidence+json",
        }
        envelope = {
            "protected": _encode(header),
            "payload": _encode(payload),
            "signature": base64.urlsafe_b64encode(bytes(64)).rstrip(b"=").decode(),
        }
        nonce = body["requestNonce"]
        _check_reply(json.dumps(envelope).encode(), nonce)
        wrong_value = payload["supportedValues"][0] | {"value": 1}
        for bad in [
            {"signature": ""},
            {"protected": _encode(header | {"alg": "none"})},
            {"protected": _encode(header | {"kid": "private-canary"})},
            {"payload": _encode(payload | {"id": "private-canary"})},
            {"payload": _encode(payload | {"requestNonce": "stale"})},
            {"payload": _encode(payload | {"issuedBy": "private-canary"})},
            {"payload": _encode(payload | {"supportedValues": [wrong_value]})},
            {"payload": _encode(payload | {"record": "private-canary"})},
            {
                "payload": _encode(
                    payload
                    | {"subjects": [{"role": "subject", "binding": "private-canary"}]}
                )
            },
            {
                "payload": _encode(
                    payload | {"supportedValues": payload["supportedValues"] * 2}
                )
            },
        ]:
            with self.assertRaises(RuntimeError) as error:
                _check_reply(json.dumps(envelope | bad).encode(), nonce)
            self.assertNotIn("private-canary", str(error.exception))

    def test_failed_init_cleans_private_scratch_and_suppresses_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            failed = Mock(returncode=1, stderr=b"private-canary")
            with patch("evidence_fixture.subprocess.run", return_value=failed) as run:
                with self.assertRaisesRegex(RuntimeError, "init") as error:
                    with evidence_fixture(root, root):
                        self.fail("failed init must stop the fixture")
            self.assertNotIn("private-canary", str(error.exception))
            self.assertEqual(run.call_count, 1)
            self.assertFalse(list(root.iterdir()))


def native_round_trip(binaries):
    with tempfile.TemporaryDirectory() as scratch:
        with evidence_fixture(Path(scratch), binaries) as fixture:
            if not fixture.config.is_absolute() or not fixture.ready.startswith(
                "http://127.0.0.1:"
            ):
                raise RuntimeError("unexpected Evidence configuration")
            for _ in range(2):
                with subprocess.Popen(
                    [
                        binaries / "evidence",
                        "serve",
                        "--posture",
                        "development",
                        "--runtime-config",
                        fixture.config,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ) as server:
                    try:
                        deadline = time.monotonic() + 20
                        while server.poll() is None and time.monotonic() < deadline:
                            client = HTTPConnection(
                                fixture.url.split("//")[1], timeout=2
                            )
                            try:
                                with closing(client):
                                    client.request("GET", "/ready")
                                    ready = client.getresponse().status == 200
                            except ConnectionRefusedError:
                                ready = False
                            if ready:
                                break
                            time.sleep(0.05)
                        else:
                            raise RuntimeError("Evidence failed to start")
                        fixture.verify()
                        for _ in range(20):
                            fixture.request()
                    finally:
                        server.terminate()
                        try:
                            server.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            server.kill()
                            raise


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--binaries":
        native_round_trip(Path(sys.argv[2]).resolve())
    else:
        unittest.main()
