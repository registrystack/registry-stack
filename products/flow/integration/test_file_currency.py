# SPDX-License-Identifier: Apache-2.0
"""Check the authored file-currency fixture separately from its live owner races."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import file_currency as journey
import licensing
from projects import PRODUCTS, read, response
from test_currency_runs import check_example

BIN = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))


class FileCurrency(unittest.TestCase):
    @unittest.skipUnless(all((BIN / name).is_file() for name in ("bregctl", "caseworkctl", "flow")),
                         "requires native owner and Flow commands")
    def test_native_filing_guard_and_later_distinct_answer(self):
        with tempfile.TemporaryDirectory(prefix="file-currency-") as directory:
            root = Path(directory)
            source = journey.owners(root, BIN, "http://127.0.0.1:49162")
            licensing.report(BIN / "bregctl", "check", source / "breg")
            model = read(source / "breg/registry.yaml")
            hook, = model["recordTypes"]["licence"]["hooks"]
            self.assertEqual(hook["when"]["changed"], ["status"])
            guards = model["actions"]["renew_licence"]["commitGuards"]
            self.assertEqual(guards["approval"]["contextFiles"], ["report"])
            self.assertEqual(guards["approval"]["target"], "licence")
            self.assertIn("proposed-expiry", guards["approval"]["subjectFields"])
            change, = model["actions"]["amend_renewal"]["plan"]["effects"]
            self.assertEqual(change["set"], {"proposed-expiry": {"fromInput": "proposed-expiry"}})
            authored, checked = journey.package(root, SimpleNamespace(source=source, bin_dir=BIN), BIN / "flow")
            file = "examples/success.json"
            calls = checked["examples"][file]["calls"]
            self.assertEqual([call["step"] for call in calls], ["read", "inspect", "decide", "followup", "renew"])
            scenario = read(authored / file)
            expected = scenario["expect"]["calls"]
            self.assertEqual(expected[2]["values"]["report"], "fixture:report-version")
            self.assertEqual(expected[4]["values"]["finding"], "clear")
            later = response(scenario, "followup")
            check_example(self, authored, checked, file, 3, "done", {
                "decide.report": later["reportVersion"], "renew.finding": later["finding"]})
            provider = read(authored / "contracts/providers/breg.licensing.json")
            action, = provider["operations"]["action"]
            self.assertNotIn("report", action["native"]["inputs"])
            self.assertEqual(action["native"]["effects"], ["licence"])

    def test_observer_distinguishes_approved_and_later_report(self):
        subject = {"id": "record", "version": "2"}
        first = dict(documentId="doc", versionId="one", digest="first", byteSize=8, mediaType="application/pdf")
        display = dict(report=first, finding="clear")
        proof = dict(requestId="inspect", resultId="inspected", submissionDigest="submitted")
        answer = dict(proof, subject=subject, result=display)
        decision = dict(subject=subject, requestId="review", resultId="approved")
        snapshot = dict(display=display, answers=dict(inspection=proof))
        envelope = dict(workId="work", request=dict(subject=subject,
                                                  context=dict(mode="submitted", snapshot=snapshot)))
        command = dict(licenceId="record", approvalRequestId="review", approvalResultId="approved",
                       approvalSubmission=json.dumps(envelope), report=json.dumps(first))
        journey.check_evidence(command, display, answer, decision)
        with self.assertRaises(AssertionError):
            journey.check_evidence(dict(command, report=json.dumps(dict(first, versionId="two"))),
                                   display, answer, decision)
        for bad in (envelope["request"], dict(envelope, workId=""), dict(envelope, note="other")):
            with self.assertRaises(AssertionError):
                journey.check_evidence(dict(command, approvalSubmission=json.dumps(bad)), display, answer, decision)
        snapshot["answers"]["inspection"] = dict(proof, requestId="followup")
        with self.assertRaises(AssertionError):
            journey.check_evidence(dict(command, approvalSubmission=json.dumps(envelope)), display, answer, decision)


if __name__ == "__main__":
    unittest.main()
