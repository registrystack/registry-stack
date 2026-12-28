# SPDX-License-Identifier: Apache-2.0
"""Offline checks for what the harness installs in the disposable service."""

import tempfile
import unittest
from pathlib import Path

import yaml

from projects import project


class Projects(unittest.TestCase):
    def make(self, variant):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        return project(Path(root.name), variant, hook_origin="http://127.0.0.1:34772")

    def read(self, root, filename):
        return yaml.safe_load((root / filename).read_text())

    def test_service_files_do_not_use_yaml_anchors(self):
        root = self.make("offices")
        for path in root.rglob("*.yaml"):
            self.assertFalse(any(isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
                                 for token in yaml.scan(path.read_text())), path.name)

    def test_move_has_no_address_in_hook(self):
        root = self.make("move")
        registry = self.read(root, "breg/registry.yaml")
        record = registry["recordTypes"]["contact"]
        self.assertEqual(record["hooks"][0]["projection"], ["reference"])
        self.assertIn("street", {f["id"] for f in record["fields"] if f["classification"] == "restricted"})
        self.assertEqual(self.read(root, "dev.yaml")["externalBreg"]["hooks"]["moves"]["path"],
                         "/v1/triggers/address-changed/events")
        self.assertEqual((root / "fixture/moves-key").stat().st_mode & 0o077, 0)

    def test_approval_and_fact_requests_are_distinct(self):
        root = self.make("offices")
        policies = self.read(root, "casework/casework.yaml")["reviewPolicies"]
        self.assertTrue(policies["street-event"]["stages"][0]["excludeInitiator"])
        fire = policies["fire-safety"]
        self.assertEqual(fire["purpose"], "answer")
        self.assertFalse(fire["displaySchema"]["additionalProperties"])
        self.assertEqual(set(fire["displaySchema"]["properties"]), {"day", "venue"})
        self.assertEqual(set(fire["resultSchema"]["required"]), {"access", "conditions", "capacity"})
        self.assertTrue(all(outcome["settlement"] == "answered" for outcome in fire["outcomes"].values()))
        self.assertEqual(len({p["stages"][0]["queue"] for p in policies.values()}), len(policies))

    def test_grant_and_notice_do_not_enable_other_channels(self):
        root = self.make("documents")
        self.assertNotIn("breg", self.read(root, "service.yaml")["products"])
        docs = self.read(root, "documents/documents.yaml")
        self.assertIn("issued_certificates", docs["documentPolicies"])
        self.assertEqual(docs["accessProfiles"]["custodian-app"]["institution"], "office")
        msg = self.read(root, "messaging/messaging.yaml")
        self.assertEqual(set(msg["providers"]), {"sms-gateway"})
        self.assertEqual(set(msg["senderProfiles"]), {"counter"})
        for template, version, name in [("ready", "2", "document"), ("refused", "1", "publicReason")]:
            schema = self.read(root, f"messaging/templates/{template}/{version}/schema.json")
            self.assertEqual(schema["required"], [name])
            self.assertEqual(list(schema["properties"]), [name])
            self.assertFalse(schema["additionalProperties"])
