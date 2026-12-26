# SPDX-License-Identifier: Apache-2.0
"""Verify the local hook listener fails closed before exercising a real proposal."""

import json
import secrets
import tempfile
import time
import unittest
from email.message import Message
from pathlib import Path

from projects import project, read
from services import SIGNATURE, verify_hook


class SubmissionTests(unittest.TestCase):
    def test_origin_and_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = project(Path(directory), "submission", "http://127.0.0.1:8123")
            dev = read(root / "dev.yaml")
            self.assertEqual(set(dev["people"]), {"clerk"})
            self.assertEqual(dev["people"]["clerk"]["purposes"]["breg"], "registry-administration")
            self.assertEqual(dev["externalBreg"]["hooks"]["submissions"]["origin"],
                             "http://127.0.0.1:8123")
            registry = read(root / "breg/registry.yaml")
            proposal = registry["actions"]["apply-licence"]["execution"]["proposal"]
            self.assertEqual(proposal["hooks"], [
                {"id": "notify-submitted", "transitions": ["submitted"],
                 "handler": {"type": "url", "destinationId": "submissions"}}])
            self.assertTrue(all(slot["classification"] == "restricted"
                                for slot in proposal["attachments"]))

    def test_hook_does_not_accept_unauthenticated_or_ambiguous_events(self):
        key = secrets.token_bytes(32)
        body = json.dumps({"id": "synthetic-1"}).encode()
        now = int(time.time())
        headers = Message()
        headers["webhook-id"] = "synthetic-1"
        headers["webhook-timestamp"] = str(now)
        headers["webhook-signature"] = SIGNATURE([key], "synthetic-1", now, body)
        self.assertTrue(verify_hook(key, headers, body))
        self.assertFalse(verify_hook(key, headers, body + b" "))
        self.assertFalse(verify_hook(secrets.token_bytes(32), headers, body))
        self.assertFalse(verify_hook(key, Message(), body))
        headers["webhook-id"] = "synthetic-1"
        self.assertFalse(verify_hook(key, headers, body))
