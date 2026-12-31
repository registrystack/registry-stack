# SPDX-License-Identifier: Apache-2.0
"""Both approvals use the same drawing. Only a current approval can reach BReg."""
import json
import unittest
from xml.etree import ElementTree

import changed_filing_runs as filing


class ArrowBack(unittest.TestCase):
    def test_examples_follow_one_question_and_one_action_twice(self):
        drawing = ElementTree.fromstring(filing.drawing(arrow_back=True))
        [question] = drawing.findall(".//{*}userTask")
        self.assertEqual(question.get("id"), "review")
        self.assertEqual({edge.get("sourceRef") for edge in drawing.findall(".//{*}sequenceFlow")
                          if edge.get("targetRef") == "again"}, {"start", "saved"})
        for scenario, first in (("refused", "refused"), ("changed", "conflict")):
            with self.subTest(scenario=scenario):
                example = filing.example(scenario)
                events = example["events"]
                calls = example["expect"]["calls"]
                expected = [f"again[{n}]/{step}" for n in (1, 2)
                            for step in ("latest", "filing", "review", "renew")]
                self.assertEqual([e["step"] for e in events], expected)
                self.assertEqual([c["step"] for c in calls], expected)
                self.assertEqual([e["response"]["status"] for e in events[3::4]], [first, "committed"])
                self.assertEqual([c["values"]["revision"] for c in calls[1::4]], [2, 3])
                approvals = [e["response"]["receipt"] for e in events[2::4]]
                self.assertNotEqual(*approvals)
                self.assertEqual([c["values"]["approval"] for c in calls[3::4]], approvals)

    def test_relay_compares_both_receipt_fields_and_excludes_settlement(self):
        witness = filing.Witness()
        corrections = []
        witness.after_prevented = lambda: corrections.append(list(witness.renewals))
        command = dict(input=dict(approvalRequestId="first", approvalResultId="one"))
        for body, status, reply in ((command, 422, dict(code="field.rule-failed")),
                                    (dict(settleReceipt=command), 200, dict(settlement="prevented"))):
            self.assertFalse(witness.drop_reply("renew", status, "", json.dumps(body), json.dumps(reply)))
        self.assertEqual(witness.renewals, filing.REFUSED)
        self.assertEqual(corrections, [filing.REFUSED])
        first = dict(requestId="first", resultId="one")
        witness.check_approvals([first])
        for other in (dict(first, requestId="next"), dict(first, resultId="two")):
            with self.assertRaises(AssertionError):
                witness.check_approvals([other])
