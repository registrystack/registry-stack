# SPDX-License-Identifier: Apache-2.0
"""Offline checks of the Notifications fixture's local provider and receipt workload."""

import json
import subprocess
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
from uuid import uuid4

import yaml

from notifications_fixture import notifications_fixture


class NotificationsFixtureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.ctl = self.enterContext(patch("notifications_fixture.subprocess.run"))
        self.database = "postgresql://fixture@127.0.0.1:5432/notifications"
        self.fixture = self.enterContext(
            notifications_fixture(self.root, self.root / "bin", self.database, "runtime")
        )
        self.config = yaml.safe_load(self.fixture.config.read_text())

    def test_loopback_only_and_no_database_url_in_config_or_commands(self):
        self.assertEqual(
            [call.args[0][1] for call in self.ctl.call_args_list], ["package", "apply"]
        )
        self.assertEqual(self.fixture.url, "http://" + self.config["listener"]["bind"])
        self.assertEqual(urlsplit(self.fixture.url).hostname, "127.0.0.1")
        self.assertEqual(self.fixture.ready, self.fixture.url + "/ready")
        self.assertEqual(list(self.config["providers"]), ["sms-gateway"])
        self.assertNotIn(self.database, str(self.config))
        self.assertNotIn(self.database, str(self.ctl.mock_calls))
        files = Path(self.config["secretProviders"]["file"]["root"])
        self.assertFalse((files / "migration-database-url").exists())
        for file in files.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_verified_database_uses_production_posture_and_its_authority(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        ca = root / "ca.pem"
        ca.write_text("synthetic authority")
        self.ctl.reset_mock()
        with notifications_fixture(root, root, self.database, "runtime", ca=ca) as fixture:
            config = yaml.safe_load(fixture.config.read_text())
            self.assertEqual(config["database"]["transport"], "verified-tls")
            keys = Path(config["secretProviders"]["file"]["root"])
            self.assertEqual((keys / "database-ca").read_text(), "synthetic authority")
        self.assertIn("production", self.ctl.call_args.args[0])

    def test_failed_activation_cleans_up_private_files(self):
        self.ctl.side_effect = [None, subprocess.CalledProcessError(1, "notificationsctl")]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            with self.assertRaises(subprocess.CalledProcessError):
                with notifications_fixture(root, self.root, self.database, "runtime"):
                    self.fail("an inactive package cannot run")
            self.assertFalse(list(root.rglob("*database-url")))

    def test_http_failure_does_not_disclose_body(self):
        with patch("notifications_fixture.HTTPConnection") as conn:
            client = conn.return_value
            client.getresponse.return_value = Mock(status=403, read=lambda: b"withheld")
            with self.assertRaisesRegex(RuntimeError, "403") as failure:
                self.fixture.verify()
            self.assertNotIn("withheld", str(failure.exception))
            client.close.assert_called_once()

    def test_one_dispatch_across_restarts_and_exact_receipt_on_each_read(self):
        message = str(uuid4())
        path = "/v1/messages/" + message
        receipt = {
            "id": message,
            "status": "queued",
            "links": {"self": path, "cancel": path + "/cancel"},
        }
        gateway = urlsplit(self.config["providers"]["sms-gateway"]["baseUrl"])
        self.assertEqual(gateway.hostname, "127.0.0.1")
        connection = HTTPConnection(gateway.netloc, timeout=2)
        self.addCleanup(connection.close)
        connection.request(
            "POST",
            gateway.path + "messages",
            json.dumps(
                {"channel": "sms", "to": "+15555550100", "text": "Reminder: Ada"}
            ),
            {"x-request-id": message},
        )
        self.assertEqual(connection.getresponse().status, 200)

        def respond(method, route, status):
            if route == path:
                self.assertEqual((method, status), ("GET", 200))
                return {"id": message, "status": "submitted"}
            self.assertEqual(method, "POST")
            self.assertEqual(status, 202 if route == "/v1/messages" else 200)
            return receipt

        with patch.object(self.fixture, "_http", side_effect=respond) as http:
            self.fixture.verify()
            self.fixture.request()
            self.fixture.verify()
            routes = [call.args[1] for call in http.call_args_list]
            self.assertEqual(routes.count("/v1/messages"), 1)
            self.assertEqual(routes.count("/v1/messages/receipt"), 3)
        changed = {**receipt, "id": str(uuid4())}
        with patch.object(self.fixture, "_http", return_value=changed):
            with self.assertRaisesRegex(RuntimeError, "receipt"):
                self.fixture.request()


if __name__ == "__main__":
    unittest.main()
