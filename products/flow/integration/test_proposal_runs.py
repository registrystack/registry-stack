# SPDX-License-Identifier: Apache-2.0
"""Closed grants for the read-only enquiry deployment."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import proposal_runs


class ProposalAuthority(unittest.TestCase):
    def test_only_direct_humans_submit_and_the_observer_never_edits(self):
        model = proposal_runs.model()
        grants = model["accessProfiles"]
        submitter, = [role for role in grants.values() for permission in
                      role["permissions"].get("proposals", []) if "submit" in permission["operations"]]
        self.assertEqual(submitter["actorKind"], "human")
        self.assertEqual(submitter["permissions"]["proposals"][0]["party"], "owner")
        for role in grants.values():
            if role["actorKind"] == "service":
                self.assertNotIn("actions", role["permissions"])
                for table in role["permissions"].get("records", []):
                    self.assertLessEqual(set(table["operations"]), {"get", "list"})
                for permission in role["permissions"].get("proposals", []):
                    self.assertEqual(permission["operations"], ["get"])
                    self.assertEqual(permission["verifyOwner"]["principalClaim"], "sub")
                    self.assertEqual(permission["readableInputs"], ["licence", "new-expiry"])
        policy = model["actions"]["renew"]["execution"]["proposal"]
        self.assertEqual(policy["review"]["type"], "none")
        self.assertEqual(policy["application"]["mode"], "manual")

    def test_single_office_receives_one_policy(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            proposal_runs.project(root, "http://127.0.0.1:61000")
            policies = proposal_runs.read(root / "casework/casework.yaml")["reviewPolicies"]
            self.assertEqual(list(policies), ["premises_inspection"])
            self.assertEqual(policies["premises_inspection"]["purpose"], "answer")


if __name__ == "__main__":
    unittest.main()
