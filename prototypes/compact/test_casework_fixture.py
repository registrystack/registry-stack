# SPDX-License-Identifier: Apache-2.0
from hmac import compare_digest
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from casework_fixture import casework_fixture


def response(status, body):
    return Mock(status=status, read=lambda: json.dumps(body).encode())


class CaseworkFixtureTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = self.enterContext(patch("casework_fixture.subprocess.run"))
        self.run.return_value.returncode = 0
        self.connection = self.enterContext(
            patch("casework_fixture.HTTPConnection")
        ).return_value
        self.fixture = self.enterContext(
            casework_fixture(
                self.root, self.root, "postgresql://127.0.0.1/disposable", "runtime"
            )
        )

    def test_verified_database_uses_production_posture_and_its_authority(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = root / "ca.pem"
        ca.write_text("synthetic authority")
        self.run.reset_mock()
        url = "postgresql://127.0.0.1/disposable"
        with casework_fixture(root, root, url, "runtime", ca=ca) as fixture:
            config = yaml.safe_load(fixture.config.read_text())
            self.assertEqual(config["database"]["transport"], "verified-tls")
            self.assertEqual(
                config["listener"]["tlsTermination"], "operator-controlled-upstream"
            )
            keys = Path(config["secretProviders"]["file"]["root"])
            self.assertEqual((keys / "database-ca").read_text(), "synthetic authority")
        for call in self.run.call_args_list:
            self.assertIn("production", call.args[0])

    def test_local_config_activates_package_without_exposing_dsn(self):
        config = yaml.safe_load(self.fixture.config.read_text())
        self.assertEqual(self.fixture.url, "http://" + config["listener"]["bind"])
        self.assertEqual(self.fixture.ready, self.fixture.url + "/ready")
        self.assertEqual(
            [call.args[0][1] for call in self.run.call_args_list], ["package", "apply"]
        )
        self.assertNotIn("postgresql://", self.fixture.config.read_text())
        self.assertNotIn("postgresql://", str(self.run.call_args_list))
        secrets = Path(config["secretProviders"]["file"]["root"])
        self.assertTrue((secrets / "database").is_file())
        self.assertFalse((secrets / "migration").exists())
        self.assertNotEqual(
            config["database"]["runtimeUrlRef"], config["database"]["migrationUrlRef"]
        )
        self.assertTrue(
            all(path.stat().st_mode & 0o077 == 0 for path in secrets.iterdir())
        )

    def test_failed_package_stops_before_apply_and_cleans_secrets(self):
        self.run.reset_mock()
        self.run.return_value.returncode = 1
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with self.assertRaisesRegex(RuntimeError, "package"):
                with casework_fixture(
                    root, root, "postgresql://127.0.0.1/disposable", "runtime"
                ):
                    self.fail("unavailable package")
            self.assertFalse(list(root.rglob("database")))
        self.run.assert_called_once()

    def test_restart_rechecks_the_seed_and_never_replays_writes(self):
        task = {"taskId": "task", "requestId": "request", "state": "open"}
        self.connection.getresponse.side_effect = [
            response(200, {}),
            response(201, {"requestId": "request"}),
            response(200, {"items": [task]}),
            response(200, {"items": [task]}),
            response(200, {"items": [{**task, "taskId": "replacement"}]}),
            response(200, {"items": [{**task, "requestId": "different"}]}),
            response(403, {"detail": "withheld"}),
        ]
        self.fixture.verify()
        self.fixture.verify()
        for mismatch in ("replaced task", "different request"):
            with self.subTest(mismatch), self.assertRaisesRegex(RuntimeError, "task"):
                self.fixture.request()
        with self.assertRaisesRegex(RuntimeError, "403") as failure:
            self.fixture.request()
        self.assertNotIn("withheld", str(failure.exception))
        calls = self.connection.request.call_args_list
        self.assertEqual(
            [call.args[0] for call in calls], ["POST", "POST"] + ["GET"] * 5
        )
        self.assertTrue(
            all(call.args[1].startswith("/v1/review-tasks?") for call in calls[2:])
        )
        self.assertEqual(
            len({call.kwargs["headers"]["Authorization"] for call in calls}), 3
        )

    def test_staff_finishes_original_task_and_requester_recovers_exact_answer(self):
        accepted = {
            "requestId": "request",
            "subject": self.fixture._submit["body"]["subject"],
            "policy": {"id": "decision", "version": "1", "digest": "policy"},
            "submissionDigest": "submission",
        }
        task = {
            "taskId": "task",
            "requestId": "request",
            "state": "open",
            "revision": 4,
        }
        result = {
            **accepted,
            "resultId": "original",
            "status": "answered",
            "outcome": "confirmed",
        }
        self.connection.getresponse.side_effect = [
            response(200, {}),
            response(201, accepted),
            response(200, {"items": [task]}),
            response(200, {**task, "revision": 5, "state": {"held": {}}}),
            Mock(status=204, read=lambda: b""),
            response(200, result),
            response(200, result),
            response(200, {**result, "resultId": "replacement"}),
            response(200, {**result, "outcome": "rejected"}),
        ]
        self.fixture.verify()
        self.fixture.finish()
        self.fixture.verify_finished()
        for mismatch in ("result ID", "outcome"):
            with self.subTest(mismatch), self.assertRaisesRegex(RuntimeError, "result"):
                self.fixture.verify_finished()
        _, submit, inbox, claim, decide, *reads = self.connection.request.call_args_list
        self.assertEqual(claim.args[:2], ("POST", "/v1/review-tasks/task/claim"))
        self.assertEqual(decide.args[:2], ("POST", "/v1/review-tasks/task/decisions"))
        for call, revision in [(claim, 4), (decide, 5)]:
            headers = call.kwargs["headers"]
            self.assertEqual(headers["If-Match"], f'"{revision}"')
            self.assertTrue(headers["Idempotency-Key"])
            self.assertTrue(
                compare_digest(
                    headers["Authorization"], inbox.kwargs["headers"]["Authorization"]
                ),
                "The claim and decision must use the inbox caller.",
            )
        self.assertEqual(
            json.loads(decide.kwargs["body"])["decision"]["outcome"], "confirmed"
        )
        for read in reads:
            self.assertEqual(
                read.args[:2], ("GET", "/v1/review-requests/request/result")
            )
            self.assertTrue(
                compare_digest(
                    read.kwargs["headers"]["Authorization"],
                    submit.kwargs["headers"]["Authorization"],
                ),
                "The result read must use the submitting caller.",
            )
