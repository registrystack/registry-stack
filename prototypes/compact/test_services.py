# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

from services import Register, Workflow, breg_fixture, coordinator_fixture, write


class Services(unittest.TestCase):
    def test_fixture_inputs_are_private_from_creation_and_never_replaced(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "fixture"
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

        # Check the initial mode even when a writer tightens it after opening.
        def check_mode(path, mode):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        with patch.object(Path, "chmod", check_mode):
            self.assertEqual(write(target, b"first"), target)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            write(target, "replacement")
        self.assertEqual(target.read_bytes(), b"first")

    def test_verified_breg_uses_production_posture_across_rehearsal_and_apply(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = root / "ca.pem"
        ca.write_text("test root")
        administrators = []

        def ctl(*args):
            if "provision" in args:
                file = args[args.index("--admin-url-file") + 1]
                administrators.append(file.read_text())
            return {"schemaFingerprint": "test"}

        with (
            patch("services.sql"),
            patch(
                "services.role", return_value="postgresql://synthetic@127.0.0.1/breg"
            ),
            patch("services.tool", side_effect=ctl) as tool,
        ):
            app = breg_fixture(root, root, "postgresql://127.0.0.1/breg", ca=ca)
        for path in [app.config, root / "rehearsal.yaml"]:
            database = yaml.safe_load(path.read_text())["database"]
            self.assertEqual(database["transport"], "verified-tls")
            self.assertEqual(database["caBundleRef"], "secret:file/database-ca")
        self.assertEqual((root / "secrets/database-ca").read_text(), "test root")
        self.assertTrue(
            (root / "secrets/runtime-database-url")
            .read_text()
            .endswith("?sslmode=verify-full")
        )
        # bregctl refuses an administrator URL that names the database it prepares.
        self.assertEqual(
            administrators, ["postgresql://127.0.0.1/postgres?sslmode=verify-full"] * 2
        )
        self.assertFalse((root / "secrets/admin-database-url").exists())
        self.assertFalse((root / "secrets/migration-database-url").exists())
        for invocation in (tool.call_args_list[0], tool.call_args_list[-1]):
            args = invocation.args
            self.assertEqual(args[args.index("--posture") + 1], "production")

    def test_function_key_cannot_be_bound_to_a_remote_origin(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            with (
                patch("services.role", return_value="synthetic"),
                patch("services.tool", return_value={"packageDigest": "synthetic"}),
                self.assertRaises(ValueError),
            ):
                coordinator_fixture(
                    root,
                    root,
                    "synthetic",
                    function=(
                        "https://functions.example.test/",
                        secrets.token_urlsafe(32),
                    ),
                )
            self.assertFalse(list(root.iterdir()))

    def test_digest_uses_the_permit_transform_and_a_private_host_key(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key = secrets.token_urlsafe(32)
        host = "http://127.0.0.1:9912/"
        with (
            patch("services.role", return_value="synthetic"),
            patch("services.tool", return_value={"packageDigest": "synthetic"}) as tool,
        ):
            flow = coordinator_fixture(root, root, "synthetic", function=(host, key))
        self.assertTrue(
            key not in str(tool.call_args_list) and key not in flow.config.read_text()
        )
        secret = root / "secrets/function-host-key"
        self.assertTrue(
            secret.read_text() == key and secret.stat().st_mode & 0o777 == 0o600
        )
        config = yaml.safe_load(flow.config.read_text())
        connection = config["connections"]["digester"]
        self.assertEqual(connection["baseUrl"], host)
        self.assertEqual(connection["hostKeyRef"], "secret:file/function-host-key")
        self.assertEqual(connection["function"], "digest-application")
        workflow = yaml.safe_load(
            (root / "digest-application/workflow.yaml").read_text()
        )
        self.assertEqual(
            workflow["operations"]["digest-application"]["uses"],
            "service.invoke-function/v1",
        )
        self.assertEqual(
            set(workflow["transforms"]), {"digest-request", "digest-outcome"}
        )
        with self.assertRaises(RuntimeError):
            flow.digest()
        flow.run_id = "timer"
        fields = [
            "00000000-0000-4000-8000-000000000001",
            "1",
            "Night resurfacing",
            "North road",
        ]
        encoded = json.dumps(fields, separators=(",", ":")).encode()
        result = {
            "runId": "digest",
            "workflow": "digest-application",
            "workflowRevision": "revision",
            "state": "finished",
            "outcome": "digested",
            "uncertain": False,
            "output": {"digest": "sha256:" + hashlib.sha256(encoded).hexdigest()},
        }
        start = [{"workflowRevision": "revision"}, {"runId": "digest"}]
        waiting = {"runId": "timer", "state": "waiting"}
        for bad in [
            [result | {"output": {"digest": "sha256:" + "a" * 64}}, result],
            [result, result | {"runId": "other"}],
        ]:
            with patch.object(flow, "call", side_effect=start + bad + [waiting]):
                with self.assertRaises(RuntimeError):
                    flow.digest()
        with patch.object(
            flow, "call", side_effect=start + [result, result, waiting]
        ) as call:
            flow.digest()
        self.assertEqual(call.call_args_list[1], call.call_args_list[3])
        record = call.call_args_list[1].args[1]["input"]["data"]
        self.assertEqual(set(record["domainData"]), {"activity", "site"})
        self.assertEqual(flow.run_id, "timer")

    def test_record_read_rejects_other_rows(self):
        register = Register(None, "127.0.0.1:12345", "access", "foreign")
        with patch.object(
            register, "call", return_value={"data": {"domainData": {"name": "wrong"}}}
        ):
            with self.assertRaises(RuntimeError):
                register.request()

    def test_workflow_checks_original_run(self):
        flow = Workflow(None, "127.0.0.1:12345", "access")
        flow.run_id = "original"
        with patch.object(
            flow, "call", return_value={"runId": "other", "state": "waiting"}
        ):
            with self.assertRaises(RuntimeError):
                flow.request()

    def test_handoff_requires_the_real_row_and_same_run_on_replay(self):
        flow = Workflow(None, "127.0.0.1:12345", "access")
        flow.run_id = "timer"
        flow.register = Mock(record_id="contact", revision_id="1")
        result = {
            "runId": "read",
            "workflow": "read-contact",
            "workflowRevision": "revision",
            "state": "finished",
            "outcome": "found",
            "output": {"recordId": "contact", "revisionId": "1"},
            "failureCode": None,
            "uncertain": False,
        }
        contract = {"workflowRevision": "revision"}
        start = {"runId": "read"}
        waiting = {"runId": "timer", "state": "waiting"}
        responses = [contract, start, result, result, waiting]
        other = result | {"runId": "next"}
        with patch.object(
            flow,
            "call",
            side_effect=responses + [contract, other, other, other, waiting],
        ) as call:
            flow.handoff()
            flow.handoff()
        starts = [entry for entry in call.call_args_list if entry.args[0] == "/v1/runs"]
        self.assertEqual(starts[0], starts[1])
        self.assertNotEqual(starts[0].kwargs["key"], starts[2].kwargs["key"])
        self.assertEqual(flow.run_id, "timer")
        for changed, replay in [
            ({"output": {"recordId": "other", "revisionId": "1"}}, result),
            ({"output": {"recordId": "contact", "revisionId": "2"}}, result),
            ({"failureCode": "refused"}, result),
            ({"uncertain": True}, result),
            ({"state": "failed"}, result),
            ({}, result | {"runId": "different"}),
            ({}, result | {"failureCode": "refused"}),
        ]:
            with patch.object(
                flow,
                "call",
                side_effect=[contract, start, result | changed, replay, waiting],
            ):
                with self.assertRaises(RuntimeError):
                    flow.handoff()
        with patch.object(
            flow, "call", side_effect=[contract, other, other, other, waiting]
        ):
            with self.assertRaises(RuntimeError):
                flow.handoff()
