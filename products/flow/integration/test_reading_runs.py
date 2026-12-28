# SPDX-License-Identifier: Apache-2.0
"""Verify the additional stocktaking read selectors and disclosure boundaries."""

from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest

import reading_rejected
import reading_runs as suite
from projects import read


class ReadingRun(unittest.TestCase):
    def test_details_preserve_both_projection_digests_for_rechecking(self):
        current = dict(id="one", actionId="suggest", actionRevision="v1", revision=2,
                       submissionVersion=1, state="submitted", effectDigest="saved")
        item = dict(current, current=True)
        output = dict(status="loaded", proposal="one", version=2, submission=1, state="submitted")
        proof = dict(source="inventory", action="suggest", actionRevision="v1", proposalId="one",
                     submissionVersion=1, effectDigest="saved")
        retained = dict(proof, current=True, projectionDigest="sha256:item")
        effects = dict(request=(output, dict(proof, revision=2, projectionDigest="sha256:current")),
                       retained=(suite.retained_output(item), retained))
        with redirect_stdout(None):
            for _ in range(2):
                suite.check_details(effects, current, item, fields={}, source="inventory", action="suggest")
        retained["projectionDigest"] = "invalid"
        with self.assertRaises(AssertionError):
            suite.check_details(effects, current, item, fields={}, source="inventory", action="suggest")

    def test_native_decline_matches_the_retained_producer_result_without_application(self):
        with tempfile.TemporaryDirectory() as work:
            owner = reading_rejected.owner_project(Path(work), None, None)
            path = read(owner / "dev-journeys.yaml")["journeys"][0]["steps"]
            steps = {s["id"]: s for s in path}
            self.assertEqual(steps["reject-correction"]["body"]["decision"]["type"], "reject")
            self.assertEqual(steps["read-review-result"]["capture"]["decisionId"]["pointer"], "/resultId")
            self.assertEqual(steps["retained"]["expect"]["json"]["/review/resultId"], "{{decisionId}}")
            self.assertNotIn("apply-correction", steps)
            grants = read(owner / "registry/registry.yaml")["accessProfiles"]
            profile = grants[reading_rejected.PROFILE]
            self.assertEqual(list(profile["permissions"]), ["proposals"])
            self.assertEqual(profile["permissions"]["proposals"][0]["operations"], ["get"])
            self.assertEqual(profile["principalClaim"], grants["review-status"]["principalClaim"])
            role = read(owner / "service.yaml")["roles"][reading_rejected.PROFILE]
            self.assertIn(profile["principalClaim"], role["claims"])

    def test_typed_read_does_not_add_write_authority_to_the_worker(self):
        with tempfile.TemporaryDirectory() as work:
            owner = suite.owner_project(Path(work), None, None)
            profiles = read(owner / "breg/registry.yaml")["accessProfiles"]
            permissions = profiles["inventory_read"]["permissions"]
            self.assertNotIn("actions", permissions)
            self.assertNotIn("inventory_write", profiles)
            [checks] = [entry for entry in permissions["records"] if entry["recordType"] == "check"]
            self.assertEqual(checks["operations"], ["list"])
            self.assertEqual(set(checks["filterableFields"]), {"slot", "units", "checked", "day", "grade"})

    def test_unpinned_current_and_explicit_optional_states(self):
        with tempfile.TemporaryDirectory() as work:
            path = suite.project(Path(work))
            contract = read(path / "contracts/providers/breg.inventory.json")
            current, retained = contract["operations"]["detail"]
            self.assertEqual(list(current["inputs"]), ["proposalId"])
            self.assertEqual(list(current["origins"]), ["proposalId"])
            self.assertFalse({"initiator", "subject"} & current["outputs"].keys())
            for name in ("review", "application"):
                self.assertTrue(retained["outputs"][name]["optional"])
            text = (path / "processes/count.bpmn").read_text()
            self.assertNotIn("observed", text)
            self.assertNotIn("register.action", text)

    def test_native_missing_state_is_absent_and_rejection_has_no_receipt(self):
        original = dict(id="one", current=False, submissionVersion=1, effectDigest="saved",
                        review=None, application=None)
        expected = dict(status="loaded", proposal="one", latest=False, submission=1, frozen="saved")
        self.assertEqual(suite.retained_output(original), expected)
        rejected = dict(original, review=dict(state="rejected"), application=dict(state="rejected"))
        self.assertEqual(suite.retained_output(rejected), dict(expected, review="rejected", application="rejected"))
        with self.assertRaises(AssertionError):
            suite.retained_output(dict(rejected, application=dict(state="applied", applicationId="mutation")))

    def test_read_variants_have_different_selectors(self):
        meta = dict(id="inventory", revision="test", actions=[dict(id="suggest", revision="definition")])
        bindings = suite.selections(meta)
        selectors = [entry["register"]["collection"]["request"] for entry in bindings["read"]]
        self.assertEqual(selectors[0], dict(type="query", snapshot=False, equals={}))
        self.assertEqual(selectors[1], dict(type="query", snapshot=True, equals={"label": "label"}))
        self.assertEqual(selectors[2]["type"], "query")
        self.assertEqual(set(selectors[2]["equals"]), {"slotId", "units", "checked", "day", "grade"})
        self.assertEqual(bindings["detail"][0]["register"]["proposal"]["request"]["type"], "current")
        self.assertFalse({"revision", "filing"} & bindings["detail"][0]["register"]["proposal"]["request"].keys())
