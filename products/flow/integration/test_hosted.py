# SPDX-License-Identifier: Apache-2.0
"""Guard direct source selection, recipient disclosure and permit package pins."""

import unittest

from hosted import check_recipient, hook_binding, permit_digest, PERMIT


class HostedTests(unittest.TestCase):
    def test_sources_are_bound_before_receiving_any_bytes(self):
        for variant, project, trigger, kind in (
                ("move", "residents", "notify", "resident"),
                ("submission", "conditional-documents", "conditional_submit", "proposal"),
                ("permits", "events", "permit_issue", "application")):
            name, hook = hook_binding(variant, "test")
            self.assertEqual(name, trigger)
            self.assertEqual(hook["source"], f"urn:registrystack:registry:{project}:instance:dev-test-breg")
            self.assertEqual(hook["objectType"], kind)
            self.assertNotIn("street", hook["projection"])
            self.assertNotIn("socialLevel", hook["projection"])
            self.assertNotIn("attachments", hook["projection"])
        with self.assertRaises(KeyError):
            hook_binding("unknown", "test")

    def test_exact_recipient(self):
        row = ("event", "record", "key", "receipt")
        check_recipient([row], "event", "record")
        for rows in ([], [row, row], [("other", *row[1:])], [("event", "other", *row[2:])]):
            with self.assertRaises(AssertionError):
                check_recipient(rows, "event", "record")

    def test_untimed_package_only(self):
        permit_digest(PERMIT)
        with self.assertRaises(ValueError):
            permit_digest("sha256:" + "b" * 64)
