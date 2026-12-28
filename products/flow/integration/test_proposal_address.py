# SPDX-License-Identifier: Apache-2.0
"""Structural controls for the address journey. Live evidence comes from the driver."""

from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from projects import read


class AddressChange(unittest.TestCase):
    def test_breg_owns_the_review_and_the_record(self):
        registry = read(Path(__file__).with_name("proposal_address") / "registry.yaml")
        self.assertEqual(registry["recordTypes"]["resident"]["mutationPolicy"]["patch"], "proposal-required")
        action = registry["actions"]["change-address"]
        proposal = action["execution"]["proposal"]
        self.assertEqual(proposal["review"]["type"], "required")
        self.assertEqual(proposal["review"]["authority"], "casework")
        self.assertEqual(action["commitGuards"]["targets"], [dict(input="resident", revision="unchanged")])
        self.assertEqual(action["plan"]["effects"][0]["set"], {"address": dict(fromInput="address")})
        grants = registry["accessProfiles"]
        self.assertEqual(grants["observer"]["permissions"]["proposals"][0]["operations"], ["get"])
        self.assertEqual(grants["operator"]["permissions"]["proposals"][0]["party"], "owner")
        self.assertNotIn("apply", grants["operator"]["permissions"]["proposals"][0]["operations"])

    def test_only_manual_execution_has_an_apply_step_and_only_after_ready(self):
        import proposal_address as driver

        for case in driver.CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                driver.project(root, case)
                manifest = read(root / "flow.yaml")
                self.assertEqual(set(manifest["connections"].values()), {"breg.registry", "messaging.address"})
                operations = read(root / "contracts/providers/breg.registry.json")["operations"]
                self.assertEqual(set(operations), {"current", "settle"} |
                                 ({"eligible", "apply"} if case == "manual" else set()))
                settle, = operations["settle"]
                self.assertEqual(settle["wait"]["until"], "settlement")
                self.assertNotIn("ready-to-apply", settle["outputs"]["status"]["codes"])
                self.assertEqual(settle["wait"]["applicationMode"], "automatic" if case == "automatic" else "manual")
                self.assertGreaterEqual(settle["wait"]["maximumProposalWaitSeconds"], 86400)
                self.assertEqual(set(settle["inputs"]), {"proposalId", "revision", "submissionVersion"})
                self.assertEqual(settle["correlates"], {"proposalId": "proposalId", "submissionVersion": "submissionVersion"})
                process = manifest["processes"][driver.PROCESS]
                tree = ET.parse(root / process["file"])
                guards = {edge.get("targetRef"): edge[0].text for edge in tree.findall(".//{*}sequenceFlow") if len(edge)}
                self.assertEqual(guards["notify"], 'settle.status = "applied"')
                if case == "manual":
                    self.assertEqual(guards["apply"], 'eligible.status = "ready-to-apply"')
                    self.assertEqual(guards["settle"], 'apply.status = "committed"')
                    apply, = operations["apply"]
                    self.assertEqual(apply["proposal"], dict(command="apply"))
                    self.assertEqual(apply["recovery"]["settlement"], "by-key")
                    self.assertEqual({o["operation"] for o in apply["origins"].values()}, {"eligible"})
                    self.assertEqual(set(apply["inputs"]), set(settle["inputs"]))

    def test_modified_handle_or_effect_is_not_the_requested_submission(self):
        import proposal_address as driver

        submitted = dict(id="p", submissionVersion=1, revision=2, effectDigest="first",
                         actionId="change-address", actionRevision="action")
        applied = dict(submitted, revision=5)
        driver.check_submission(submitted, applied)
        for field, bad in dict(id="other", submissionVersion=2, revision=1, effectDigest="second",
                               actionId="other", actionRevision="replacement").items():
            with self.subTest(field=field), self.assertRaises(AssertionError):
                driver.check_submission(submitted, dict(applied, **{field: bad}))

    def test_owner_control_can_only_report_an_observation(self):
        import proposal_address as driver

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            driver.project(root, "manual", control=True)
            manifest = read(root / "flow.yaml")
            self.assertEqual(manifest["connections"], {"register": "breg.registry"})
            operations = read(root / "contracts/providers/breg.registry.json")["operations"]
            self.assertEqual(list(operations), ["current"])
            process = manifest["processes"][driver.PROCESS]
            tree = ET.parse(root / process["file"])
            ends = {node.get("id") for node in tree.findall(".//{*}endEvent")}
            self.assertIn("observed", ends)
            self.assertNotIn("completed", ends)
