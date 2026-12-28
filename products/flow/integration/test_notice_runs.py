# SPDX-License-Identifier: Apache-2.0
"""Run the hosted notification controls with python3 -m unittest -v test_notice_runs."""

import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import unittest
import uuid

from receiver import PATH, receiver, wait_for
from services import STACK, exchange


BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
PROJECT = STACK / "products/flow/examples/notify-pair"


class NotificationPair(unittest.TestCase):
    def test_missing_field_does_not_spend_an_event_or_operation_key(self):
        token = secrets.token_hex(32)
        headers = {"Authorization": "Bearer " + token}
        with tempfile.TemporaryDirectory() as work, receiver(Path(work), token) as port:
            origin = f"http://127.0.0.1:{port}"
            for field in ("eventRef", "record"):
                key = "notice-" + field
                payload = dict(eventRef="fixture:" + field, record="fixture:resident")
                post = dict(headers, **{"Idempotency-Key": key})
                partial = dict(payload)
                del partial[field]
                with self.subTest(field=field):
                    self.assertEqual(exchange(origin, PATH, post, method="POST",
                                              body=partial, expected=(422,))[1], {})
                    self.assertEqual(exchange(origin, PATH + "/" + key, headers, expected=(404,))[1], {})
                    accepted = exchange(origin, PATH, post, method="POST", body=payload)[1]
                    self.assertTrue(uuid.UUID(accepted["acknowledgement"]).int)
                    self.assertEqual(accepted, dict(payload, acknowledgement=accepted["acknowledgement"]))
                    self.assertEqual(exchange(origin, PATH + "/" + key, headers)[1], accepted)

    def test_expired_lookup_does_not_free_the_event_after_receiver_restart(self):
        token = secrets.token_hex(32)
        headers = {"Authorization": "Bearer " + token}
        payload = dict(eventRef="fixture:spent-event", record="fixture:resident")
        original = dict(headers, **{"Idempotency-Key": "first"})
        other = dict(headers, **{"Idempotency-Key": "second"})
        with tempfile.TemporaryDirectory() as work:
            with receiver(Path(work), token, receipt_ttl=1) as port:
                origin = f"http://127.0.0.1:{port}"
                first = exchange(origin, PATH, original, method="POST", body=payload)[1]
                self.assertEqual(exchange(origin, PATH + "/first", headers)[1], first)
                wait_for(lambda: exchange(origin, PATH + "/first", headers, expected=(200, 404))[0] == 404)
            with receiver(Path(work), token) as port:
                origin = f"http://127.0.0.1:{port}"
                self.assertEqual(exchange(origin, PATH + "/first", headers, expected=(404,))[1], {})
                self.assertEqual(exchange(origin, PATH, other, method="POST",
                                          body=payload, expected=(409,))[1], {})
                self.assertEqual(exchange(origin, PATH + "/second", headers, expected=(404,))[1], {})
                self.assertEqual(exchange(origin, PATH, original, method="POST", body=payload)[1], first)

    def test_both_calls_need_the_declared_references(self):
        with tempfile.TemporaryDirectory() as work:
            project = shutil.copytree(PROJECT, Path(work) / "flow")
            path = project / "processes/notify.bpmn"
            original = path.read_text()
            command = [BIN / "flow", "check", project, "--format", "json"]
            self.assertTrue(json.loads(subprocess.check_output(command, timeout=30))["ok"])
            for operation in ("library.advise", "transit.forward"):
                before, after = original.split(f'<flow:call ref="{operation}">')
                for name, source in (("eventRef", "eventId"), ("record", "recordRef")):
                    with self.subTest(operation=operation, field=name):
                        field = f'<flow:input name="{name}" from="start.{source}"/>'
                        self.assertIn(field, after)
                        path.write_text(before + f'<flow:call ref="{operation}">' + after.replace(field, "", 1))
                        result = subprocess.run(command, capture_output=True, timeout=30, check=False)
                        self.assertEqual(result.returncode, 1)
                        diagnostics = json.loads(result.stdout)["diagnostics"]
                        self.assertIn("flow.mapping.invalid", [d["code"] for d in diagnostics])


if __name__ == "__main__":
    unittest.main()
