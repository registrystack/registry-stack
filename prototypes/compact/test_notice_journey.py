# SPDX-License-Identifier: Apache-2.0
from contextlib import ExitStack, nullcontext
from email.message import EmailMessage
import json
import smtplib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

import notice_journey as journey


class Notice(unittest.TestCase):
    def test_lost_reply_keeps_exactly_one_mail_before_the_connection_closes(self):
        mail = EmailMessage()
        mail["From"] = "notices@example.invalid"
        mail["To"] = "amina@example.invalid"
        mail["Message-ID"] = "<sent@example.invalid>"
        mail.set_content("synthetic")
        with journey.mailbox(lose_reply=True) as (port, messages):
            with smtplib.SMTP("127.0.0.1", port, timeout=3) as client:
                with self.assertRaises(smtplib.SMTPServerDisconnected):
                    client.send_message(mail)
            self.assertEqual(
                [str(m["Message-ID"]) for m in messages], ["<sent@example.invalid>"]
            )

    def test_preparation_binds_one_exact_workflow_and_separate_grants(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        stack = self.enterContext(ExitStack())
        binding = {
            "id": "application-review",
            "version": "1",
            "digest": "sha256:" + "a" * 64,
        }

        def report(program, *args):
            return {
                "policyBindings": [binding],
                "packageDigest": "sha256:" + "b" * 64,
                "schemaFingerprint": "test",
            }

        databases = {
            name: f"postgresql://test@127.0.0.1/{name}"
            for name in ("breg", "casework", "messaging", "coordinator")
        }
        with (
            patch("services.sql"),
            patch("services.tool", side_effect=report),
            patch("notice_journey.tool", side_effect=report),
            patch(
                "notice_journey.token_service",
                side_effect=lambda *a, **kw: nullcontext("http://127.0.0.1:8765"),
            ) as exchange,
        ):
            service = journey.prepare(root, root, databases, stack, 1234)
        self.assertEqual(set(service), set(databases))
        self.assertEqual(
            set(yaml.safe_load(service.service.read_text())["products"]), set(service)
        )
        runtime = {p: yaml.safe_load(f.config.read_text()) for p, f in service.items()}
        self.assertIn(
            binding["digest"],
            (service.service.parent / "coordinator/functions.rhai").read_text(),
        )
        project = service.service.parent / "coordinator"
        workflow = yaml.safe_load((project / "workflow.yaml").read_text())["workflow"]
        self.assertTrue((project / workflow["procedure"]).is_file())
        self.assertEqual(runtime["messaging"]["providers"]["mail-relay"]["port"], 1234)
        self.assertEqual(
            runtime["casework"]["destinations"]["hooks"]["coordinator"]["url"],
            service["coordinator"].url + "/v1/review-completions",
        )
        self.assertEqual(
            {
                (call.kwargs["client"], call.kwargs["scope"])
                for call in exchange.call_args_list
            },
            {
                ("coordinator-application-reader", "registry:applications:read"),
                ("coordinator-review-producer", "casework:review"),
                ("coordinator-notices", "messaging:send"),
            },
        )
        keys = set()
        for settings in runtime.values():
            files = Path(settings["secretProviders"]["file"]["root"])
            self.assertFalse((files / "migration-database-url").exists())
            self.assertTrue((files / "runtime-database-url").is_file())
            self.assertEqual(settings["database"]["transport"], "loopback-plaintext")
            keys.update(
                json.loads(file.read_text())["x"] for file in files.glob("*-jwk")
            )
        self.assertEqual(len(keys), 3)

    def test_delivery_requires_one_mail_matching_the_decision(self):
        mail = EmailMessage()
        mail["To"] = "amina@example.invalid"
        mail["Subject"] = "Application approved"
        mail["Message-ID"] = "<notice@example.invalid>"
        mail.set_content("Application one was approved in review two")
        journey.check_mail([mail], "one", {"resultId": "two", "messageId": "notice"})
        for messages, application, result in (
            ([], "one", "two"),
            ([mail, mail], "one", "two"),
            ([mail], "wrong", "two"),
            ([mail], "one", "wrong"),
        ):
            with self.assertRaises(AssertionError):
                journey.check_mail(
                    messages, application, {"resultId": result, "messageId": "notice"}
                )
        with self.assertRaises(AssertionError):
            journey.check_mail([mail], "one", {"resultId": "two", "messageId": "other"})
        mail.replace_header("To", "other@example.invalid")
        with self.assertRaises(AssertionError):
            journey.check_mail(
                [mail], "one", {"resultId": "two", "messageId": "notice"}
            )

    def test_issuer_refuses_an_assertion_for_another_client_or_scope(self):
        import time
        from urllib.parse import urlencode
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from common import _encode
        from peer import KEY_ID, _authenticate

        now = int(time.time())
        key = ec.generate_private_key(ec.SECP256R1())
        header = {"alg": "ES256", "kid": KEY_ID, "typ": "client-authentication+jwt"}
        claims = {
            "iss": "producer",
            "sub": "producer",
            "aud": "fixture",
            "exp": now + 60,
            "iat": now,
            "jti": "test",
        }
        data = ".".join(_encode(json.dumps(s).encode()) for s in (header, claims))
        r, s = utils.decode_dss_signature(
            key.sign(data.encode(), ec.ECDSA(hashes.SHA256()))
        )
        assertion = data + "." + _encode(r.to_bytes(32) + s.to_bytes(32))
        form = {
            "client_id": "producer",
            "scope": "review",
            "resource": "casework",
            "client_assertion": assertion,
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }
        for override, expected in (
            ({"client_id": "other"}, False),
            ({"scope": "send"}, False),
            ({}, True),
        ):
            self.assertEqual(
                _authenticate(
                    urlencode(form | override).encode(),
                    key.public_key(),
                    "fixture",
                    "casework",
                    set(),
                    client="producer",
                    scope="review",
                ),
                expected,
            )

    def test_approval_demands_the_right_application_and_only_review_fields(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        casework = SimpleNamespace(
            url="http://127.0.0.1", token=Mock(return_value="fixture")
        )
        tasks = {"items": [{"taskId": "task", "revision": 1, "state": "open"}]}
        for target, fields in (
            ("different", journey.SNAPSHOT),
            ("current", journey.SNAPSHOT | {"email": "private"}),
        ):
            context = {"requesterReference": target, "context": {"snapshot": fields}}
            with (
                patch.object(
                    journey.native, "http", side_effect=[tasks, context]
                ) as http,
                self.assertRaises(AssertionError),
            ):
                journey.approve(casework, "current")
            self.assertTrue(all(call.args[0] == "GET" for call in http.call_args_list))

    def test_restart_requires_the_same_run_and_accepted_notice(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        sender = SimpleNamespace(
            url="http://127.0.0.1", token=Mock(return_value="fixture")
        )
        status = {
            "runId": "first",
            "state": "finished",
            "outcome": "notice-accepted",
            "output": {"messageId": "notice", "resultId": "result"},
        }
        for changed in (
            {"runId": "second"},
            {"outcome": "review-rejected"},
            {"state": "failed"},
        ):
            with (
                patch.object(journey.native, "http", return_value=status | changed),
                self.assertRaises(AssertionError),
            ):
                journey.progress(sender, "first", waiting=False)

    def test_sink_refuses_wrong_recipient_and_incomplete_envelopes(self):
        from io import BytesIO
        from types import SimpleNamespace

        envelope = b"EHLO localhost\r\nMAIL FROM:<notices@example.invalid>\r\nRCPT TO:<amina@example.invalid>\r\nDATA\r\n"
        for request, accepted in (
            (envelope, 0),
            (envelope.replace(b"amina", b"other") + b".\r\n", 0),
            (envelope + b"Subject: Local\r\n\r\nHello\r\n.\r\nQUIT\r\n", 1),
        ):
            stub = SimpleNamespace(
                rfile=BytesIO(request),
                wfile=BytesIO(),
                server=SimpleNamespace(mail=[], lose_reply=False),
            )
            journey.Sink.handle(stub)
            self.assertEqual(len(stub.server.mail), accepted)
            self.assertEqual(stub.wfile.getvalue().count(b"250 accepted"), accepted)
