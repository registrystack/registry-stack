# SPDX-License-Identifier: Apache-2.0
"""Check the fee notice disclosure at the evaluator boundary using the installed CLI."""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from control_runs import flow
from projects import read, write
from services import STACK

BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
RULES = STACK / "crates/registry-flow-core/tests/fixtures/rules"
ADDRESS = "applicant@example.test"
CASES = (
    (None, "ask", "missing", "information_required"),
    (1, "before", "unlisted", "outside_schedule"),
    (2, "discount", "lower", "concession"),
    (3, "ordinary", "higher", "standard_rate"),
    (6, "after", "unlisted", "outside_schedule"),
)


class FeeNotice(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name) / "quote"
        shutil.copytree(RULES / "calls", self.source, ignore=shutil.ignore_patterns("examples"))
        (self.source / "decisions").mkdir()
        shutil.copyfile(RULES / "levels.dmn", self.source / "decisions/levels.dmn")
        providers = self.source / "contracts/providers"
        request = read(providers / "desk.incoming.json")
        reference = dict(type="reference", basis="confirmed")
        address = dict(type="string", maximumLength=254, basis="confirmed")
        request["requests"]["submit"]["fields"].update(application=reference, to=address)
        write(providers / "desk.incoming.json", request)
        settings = dict(sender="counter", template="fee_notice", version="1", locale="en",
                        evidence="accepted")
        reason = dict(type="code", codes=sorted({r for _, _, _, r in CASES}), basis="derived")
        operation = dict(activity="send-message", purpose="fees", recipient="applicant", decision="none",
                         settings=settings, inputs=dict(application=reference, reason=reason, to=address),
                         recovery=dict(method="lookup", protection="business-key", settlement="by-key",
                                       maximumAttempts=1, retryDelaySeconds=1, windowSeconds=600,
                                       evidenceSeconds=86400),
                         origins=dict(application=dict(start=True, group="admission", field="application"),
                                      to=dict(start=True, group="admission", field="to"),
                                      reason=dict(decision="classify", group="fee", field="reason")))
        outbox = dict(apiVersion=request["apiVersion"], kind="FlowProvider", provider="messaging.fees",
                      version="1", operations=dict(deliver=[operation]))
        write(providers / "messaging.fees.json", outbox)
        manifest = read(self.source / "flow.yaml")
        manifest["connections"]["outbox"] = outbox["provider"]
        manifest["processes"]["quote"]["asService"] = dict(role="fees", products=["outbox"])
        write(self.source / "flow.yaml", manifest)
        self.bpmn = self.source / "processes/quote.bpmn"
        selection = " ".join(f'{key}="{value}"' for key, value in settings.items())
        process = self.bpmn.read_text().replace(
            "<definitions ", '<definitions xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'expressionLanguage="urn:registry:flow:condition:1" ')
        self.bpmn.write_text(process.replace('targetRef="done"/>', f'''targetRef="notice"/>
    <serviceTask id="notice">
      <extensionElements><flow:call ref="outbox.deliver" {selection}>
        <flow:input name="to" from="start.to"/>
        <flow:input name="application" from="start.application"/>
        <flow:input name="reason" from="fee.reason"/>
      </flow:call></extensionElements>
    </serviceTask>
    <exclusiveGateway id="outcome" gatewayDirection="Diverging"/>
    <endEvent id="unreachable"/>
    <sequenceFlow id="s5" sourceRef="notice" targetRef="outcome"/>
    <sequenceFlow id="sent" sourceRef="outcome" targetRef="done">
      <conditionExpression xsi:type="tFormalExpression">notice.status = "accepted"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="unsent" sourceRef="outcome" targetRef="unreachable">
      <conditionExpression xsi:type="tFormalExpression">notice.status = "no-recipient"</conditionExpression>
    </sequenceFlow>'''))

    def test_notice_gets_the_selected_reason_and_no_other_fee_column(self):
        for level, rule, band, reason in CASES:
            example = read(RULES / "calls/examples/fees.json")
            example["input"] = dict(application="fixture:quote", entries=[], to=ADDRESS)
            example["events"].append(dict(step="notice", response=dict(status="accepted", message="fixture:message")))
            if level is not None:
                example["input"]["level"] = level
            # The assertions run inside Flow before CLI report redaction.
            call = dict(step="notice", operation="outbox.deliver",
                        values=dict(application="fixture:quote", reason=reason, to=ADDRESS))
            example["expect"].update(calls=[call], values={"fee.band": band, "fee.reason": reason})
            write(self.source / f"examples/{rule}.json", example)

        report = flow(BIN, "test", self.source, "--trace")
        self.assertEqual(report["simulation"]["liveCalls"], 0)
        self.assertEqual(report["simulation"]["passed"], len(CASES))
        for _, rule, _, reason in CASES:
            name = f"examples/{rule}.json"
            example = report["examples"][name]
            self.assertEqual(example["matchedRules"]["fee"], [rule])
            self.assertEqual(example["calls"], [dict(step="notice", operation="outbox.deliver", values={})])
            disclosure = example["disclosures"]["notice"]
            self.assertEqual(disclosure["fields"], ["application", "reason", "to"])
            self.assertEqual(disclosure["recipient"], "applicant")
            self.assertEqual(example["output"], {})
            self.assertNotIn(reason, " ".join(report["trace"][name]))
            self.assertNotIn(ADDRESS, " ".join(report["trace"][name]))

        path = self.source / "examples/ordinary.json"
        changed = read(path)
        changed["expect"]["calls"][0]["values"]["reason"] = "outside_schedule"
        write(path, changed)
        flow(BIN, "test", self.source, error="flow.example.mismatch")

    def test_notice_rejects_another_column_before_build(self):
        flow(BIN, "check", self.source)
        self.bpmn.write_text(self.bpmn.read_text().replace('from="fee.reason"', 'from="fee.band"'))
        report = flow(BIN, "check", self.source, error="flow.mapping.origin")
        [problem] = report["diagnostics"]
        self.assertEqual(problem["field"], "notice.reason")
        self.assertEqual(problem["mapping"]["eligibleInputs"], ["fee.reason"])


if __name__ == "__main__":
    unittest.main()
