# SPDX-License-Identifier: Apache-2.0
"""Check a create-only native export, installed authority, original receipts and recovery."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import creation_runs as creation
from projects import read, write
from services import exchange, STACK

BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))


class CreationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="flow-create-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = creation.owner_project(self.root)

    def test_only_the_inspector_can_read_and_only_the_writer_can_create(self):
        registry = read(self.source / "breg/registry.yaml")
        profiles = registry["accessProfiles"]
        self.assertEqual(set(profiles), {"inventory_inspect", "inventory_write"})
        self.assertEqual(set(read(self.source / "service.yaml")["roles"]), set(profiles))
        self.assertEqual(set(read(self.source / "dev.yaml")["people"]), {"inspector", "write-worker"})
        self.assertEqual(set(registry["actions"]), {"create_slot"})
        self.assertEqual(set(profiles["inventory_inspect"]["permissions"]), {"records"})
        inspector, = profiles["inventory_inspect"]["permissions"]["records"]
        self.assertEqual(inspector["operations"], ["get", "list"])
        self.assertNotIn("revisionAccess", inspector)
        self.assertEqual(inspector["readableFields"], ["serial", "label", "quantity"])
        self.assertEqual([f["id"] for f in registry["recordTypes"]["slot"]["fields"]],
                         inspector["readableFields"])
        writer = profiles["inventory_write"]["permissions"]
        self.assertEqual(set(writer), {"actions"})
        grant, = writer["actions"]
        self.assertEqual((grant["action"], grant["operations"]), ("create_slot", ["invoke"]))
        action = registry["actions"]["create_slot"]
        self.assertNotIn("commitGuards", action)
        self.assertEqual([field["id"] for field in action["inputs"]], ["serial", "label"])
        effect, = action["plan"]["effects"]
        self.assertEqual((effect["operation"], effect["target"]), ("create", {"recordType": "slot"}))

    def test_wrong_profile_fails_the_exercise_before_calling_the_owner(self):
        service = SimpleNamespace(origins={"breg": "http://127.0.0.1:1234"})
        with patch.object(creation, "HTTPConnection") as peer, creation.channel(service) as channel:
            origin, calls, failures = channel
            exchange(origin, "/v1/registry?accessProfile=inventory_inspect", expected=(403,))
            peer.assert_not_called()
            self.assertFalse(any(calls.values()))
            self.assertEqual(failures, ["unexpected register target"])

    def test_native_export_rejects_missing_required_mapping_or_effect(self):
        native = creation.explain(self.root, self.source, BIN)
        mapping = self.root / "mapping.json"
        write(mapping, creation.mapping())
        first = self.root / "first.json"
        command = [BIN / "flow", "export", mapping, "--owner-report", native, "--format", "json", "--output"]
        subprocess.run([*command, first], capture_output=True, timeout=60, check=True)
        op, = read(first)["operations"]["open"]
        self.assertEqual(op["native"]["inputs"], {"businessId": "serial", "label": "label"})
        self.assertEqual(op["native"]["effects"], ["slot"])
        self.assertEqual(op["exclusiveKey"], "businessId")
        for field in ("inputs", "effects"):
            with self.subTest(field=field):
                changed = creation.mapping()
                step, = changed["operations"]["open"]
                if field == "inputs":
                    del step["inputs"]["label"]
                else:
                    step["effects"] = []
                write(mapping, changed)
                wrong = self.root / "invalid.json"
                result = subprocess.run([*command, wrong], capture_output=True, timeout=60, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("flow.export.incompatible",
                              [item["code"] for item in json.loads(result.stdout)["diagnostics"]])
                self.assertFalse(wrong.exists())


if __name__ == "__main__":
    unittest.main()
