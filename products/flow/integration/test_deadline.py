# SPDX-License-Identifier: Apache-2.0
"""Require the original owner interval and reject a crossed export or receipt."""

import unittest

from hosted import PERMIT, TIMED, permit_digest, permit_export
from permit_runs import deadline


class DeadlineTests(unittest.TestCase):
    def test_distinct_permit_versions(self):
        for timed, package in [(True, TIMED), (False, PERMIT)]:
            permit_digest(package, timed=timed)
            with self.assertRaises(ValueError):
                permit_digest(package, timed=not timed)
        self.assertEqual(permit_export("breg.events", False), permit_export("breg.events", True))
        self.assertNotEqual(permit_export("casework.municipal", False),
                            permit_export("casework.municipal", True))

    def test_exact_owner_binding_and_duration(self):
        accepted = dict(requestId="request", submissionDigest="digest", policy={"id": "review"},
                        subject={"id": "application"})
        receipt = dict(accepted=accepted, createdAt="2026-06-01T12:30:00Z", dueAt="2026-07-01T12:30:00Z",
                       recoveryDeadline="2026-06-02T12:30:00Z")
        binding = deadline(receipt, "request", accepted["policy"], accepted["subject"])
        self.assertEqual(set(binding), {"accepted", "createdAt", "dueAt"})
        for changed in (dict(receipt, dueAt="2026-07-01T12:29:59Z"),
                        dict(receipt, dueAt="2026-07-01T12:30:01Z"),
                        dict(receipt, accepted=dict(accepted, requestId="other")),
                        dict(receipt, accepted=dict(accepted, subject={"id": "unknown"})),
                        dict(receipt, accepted=dict(accepted, policy={"id": "other"}))):
            with self.assertRaises(AssertionError):
                deadline(changed, "request", accepted["policy"], accepted["subject"])
