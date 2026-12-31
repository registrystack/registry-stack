# SPDX-License-Identifier: Apache-2.0
"""Verify renewal provenance through the installed authoring tools, before activation."""

import os
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import licensing
from control_runs import flow, table
from projects import PRODUCTS, read, response, write

BIN = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))
PRODUCT = PRODUCTS / "flow"
MAPPINGS = PRODUCT / "mappings/renewal"


class RenewalOrigins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = tempfile.TemporaryDirectory(prefix="flow-renewal-origins-")
        cls.addClassCleanup(private.cleanup)
        cls.root = Path(private.name)
        owners = SimpleNamespace(bin_dir=BIN, source=PRODUCT / "owners/licensing")
        cls.original = licensing.authored(cls.root, PRODUCT / "examples/renewal", owners, BIN / "flow")

    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.project = shutil.copytree(self.original, self.work / "project")
        self.model = self.project / "processes/service.bpmn"

    def export(self, product, mapping, error=None):
        # Always use the actual explanation kept by licensing.authored.
        path = self.work / (product + ".json")
        write(path, mapping)
        output = self.work / "provider.json"
        report = flow(BIN, "export", path, "--owner-report", self.root / (product + "-report.json"),
                      "--output", output, error=error)
        if error:
            self.assertFalse(output.exists())
            return report
        else:
            output.replace(self.project / "contracts/providers" / (product + ".licensing.json"))
            return None

    def refused(self, field, code="flow.mapping.origin"):
        report = flow(BIN, "check", self.project, error=code)
        self.assertIn((code, field), [(d["code"], d["field"]) for d in report["diagnostics"]])

    def replace_in_step(self, xml, step, old, new):
        prefix, tag, body = xml.partition(f'Task id="{step}">')
        self.assertTrue(tag)
        task, close, rest = body.partition("</flow:call>")
        self.assertTrue(close)
        self.assertIn(old, task)
        return prefix + tag + task.replace(old, new) + close + rest

    def test_native_exports_reproduce_both_renewal_contracts(self):
        for owner in ("breg", "casework"):
            path = f"contracts/providers/{owner}.licensing.json"
            self.assertEqual((self.project / path).read_bytes(),
                             (PRODUCT / "examples/renewal" / path).read_bytes())
        flow(BIN, "test", self.project)

    def test_current_and_proposed_expiries_are_not_interchangeable(self):
        xml = self.model.read_text()
        for step, field, source in (
            ("review", "currentExpiry", "proposedExpiry"),
            ("review", "newExpiry", "currentExpiry"),
            ("renew", "newExpiry", "currentExpiry"),
        ):
            with self.subTest(step=step, field=field):
                prior = "currentExpiry" if field == "currentExpiry" else "proposedExpiry"
                self.model.write_text(self.replace_in_step(xml, step, "read." + prior, "read." + source))
                self.refused(f"{step}.{field}")

    def test_confirmed_label_on_the_producer_conflicts_with_the_review(self):
        mapping = read(MAPPINGS / "breg.json")
        lookup, = mapping["operations"]["read"]
        lookup["requiredOutputs"] = lookup.pop("proposed")
        self.export("breg", mapping)
        path = "contracts/providers/breg.licensing.json"
        baseline = read(self.original / path)
        expiry = baseline["operations"]["read"][0]["outputs"]["proposedExpiry"]
        self.assertEqual(expiry["basis"], "proposed")
        expiry["basis"] = "confirmed"
        self.assertEqual(read(self.project / path), baseline)
        self.refused("review.newExpiry")

    def test_missing_display_origin_is_refused_at_export(self):
        for file in ("casework.json", "casework.v1alpha2.json"):
            for field in ("newExpiry", "currentExpiry"):
                with self.subTest(mapping=file, field=field):
                    mapping = read(MAPPINGS / file)
                    del mapping["operations"]["review"][0]["contract"]["origins"][field]
                    report = self.export("casework", mapping, error="flow.export.incompatible")
                    diagnostic, = report["diagnostics"]
                    self.assertEqual(diagnostic["path"], f"/operations/review/0/inputs/{field}")
                    self.assertEqual(diagnostic["message"], "The contract does not say where this input comes from.")
                    self.assertEqual(diagnostic["suggestedAction"],
                                     "Add an entry with the same name under contract.origins.")

    def test_missing_action_origin_is_refused_at_export(self):
        mapping = read(MAPPINGS / "breg.json")
        del mapping["operations"]["action"][0]["contract"]["origins"]["newExpiry"]
        self.export("breg", mapping, error="flow.export.incompatible")

    def test_action_cannot_claim_a_confirmed_origin_at_export(self):
        mapping = read(MAPPINGS / "breg.json")
        mapping["operations"]["action"][0]["contract"]["origins"]["newExpiry"]["basis"] = "confirmed"
        self.export("breg", mapping, error="flow.operation.unavailable")

    def test_action_needs_both_proposed_basis_and_filing_proof(self):
        for part in ("basis", "requires"):
            with self.subTest(omitted=part):
                mapping = read(MAPPINGS / "breg.json")
                action = mapping["operations"]["action"][0]["contract"]
                if part == "basis":
                    del action["origins"]["newExpiry"]["basis"]
                else:
                    del action["requires"]
                self.export("breg", mapping)
                self.refused("renew.newExpiry")

    def other_filing(self):
        # Both readings are allowed by the mapping. Only mixing their facts is wrong.
        registry = read(MAPPINGS / "breg.json")
        office = read(MAPPINGS / "casework.json")
        fields = registry["events"]["renewal_filed"]["fields"]
        fields["otherId"] = fields["recordId"]
        reads = registry["operations"]["read"]
        second = deepcopy(reads[0])
        second["contract"]["settings"]["projection"] = "linked"
        second["contract"]["origins"]["recordId"]["field"] = "otherId"
        reads.append(second)
        review = office["operations"]["review"][0]["contract"]
        action = registry["operations"]["action"][0]["contract"]
        for origin in [*review["origins"].values(), review["initiator"], *review["requires"],
                       *action["origins"].values(), *action["requires"],
                       *action["origins"]["approval"]["inputs"].values()]:
            if origin["operation"] == "read":
                origin["alternativeSettings"] = [{"projection": "linked"}]
        self.export("breg", registry)
        self.export("casework", office)

        model = self.model.read_text()
        start = model.index('<serviceTask id="read">')
        end = model.index('<userTask id="review">')
        extra = model[start:end].replace('id="read"', 'id="other"').replace(
            'projection="renewal"', 'projection="linked"').replace("start.recordId", "start.otherId")
        self.insert_after_read(extra, "other")
        other = "00000000-0000-4000-8000-000000000033"
        for path in (self.project / "examples").glob("*.json"):
            scenario = read(path)
            self.assertNotEqual(scenario["input"]["recordId"], other)
            scenario["input"]["otherId"] = other
            answer = dict(response(scenario, "read"), licence=other, subject="fixture:second")
            scenario["events"].insert(1, dict(step="other", response=answer))
            calls = scenario["expect"]["calls"]
            calls.insert(1, dict(calls[0], step="other", values=dict(calls[0]["values"], recordId=other)))
            write(path, scenario)

    def insert_after_read(self, tasks, first, last=None):
        xml = self.model.read_text()
        path = 'sourceRef="read" targetRef="review"/>'
        self.assertIn(path, xml)
        self.model.write_text(xml.replace(path, f'sourceRef="read" targetRef="{first}"/>\n' + tasks +
                              f'<sequenceFlow id="resume" sourceRef="{last or first}" targetRef="review"/>'))

    def test_equal_terms_from_another_filing_cannot_supply_a_review_or_change(self):
        self.other_filing()
        flow(BIN, "test", self.project)
        xml = self.model.read_text()
        for step in ("review", "renew"):
            with self.subTest(step=step):
                self.model.write_text(self.replace_in_step(xml, step, "read.proposedExpiry",
                                                           "other.proposedExpiry"))
                self.refused(f"{step}.newExpiry")
        other_review = self.replace_in_step(xml, "review", 'from="read.', 'from="other.')
        self.model.write_text(self.replace_in_step(other_review, "renew", 'from="read.', 'from="other.'))
        for path in (self.project / "examples").glob("*.json"):
            scenario = read(path)
            other = response(scenario, "other")
            for call in scenario["expect"]["calls"]:
                if call["step"] in ("review", "renew"):
                    call["values"]["subject"] = other["subject"]
                if call["step"] == "renew":
                    call["values"]["licence"] = response(scenario, "renew")["licence"] = other["licence"]
            write(path, scenario)
        flow(BIN, "test", self.project)
        self.model.write_text(other_review)
        self.refused("renew.licence")

    def calendar(self):
        # DMN accepts booleans but has no native date type. Comparing a date first
        # isolates its proposed basis from an unrelated DMN type mismatch.
        mapping = read(MAPPINGS / "breg.json")
        mapping["events"]["renewal_filed"]["fields"]["calendar"] = dict(
            type="collection", basis="confirmed", maximumItems=1, maximumBytes=128, identity="id",
            items=dict(id=dict(type="reference", basis="confirmed"), day=dict(type="date", basis="confirmed")))
        self.export("breg", mapping)
        self.insert_after_read("""
          <task id="comparison"><extensionElements><flow:prepare>
            <flow:input name="days" from="start.calendar"/>
            <flow:input name="expiry" from="read.currentExpiry"/>
            <flow:any name="matches" items="days" field="day" equalsInput="expiry"/>
          </flow:prepare></extensionElements></task>
          <sequenceFlow id="evaluate" sourceRef="comparison" targetRef="route"/>
          <businessRuleTask id="route"><extensionElements><flow:decision ref="calendar_rule">
            <flow:input name="matches" from="comparison.matches"/>
          </flow:decision></extensionElements></businessRuleTask>
        """, "comparison", "route")
        path = "decisions/calendar.dmn"
        manifest = self.project / "flow.yaml"
        write(manifest, dict(read(manifest), decisions=[path]))
        (self.project / "decisions").mkdir()
        (self.project / path).write_text(table("calendar_rule", dict(matches="boolean"), "status",
                                               dict(listed=("true",), absent=("false",))))
        for path in (self.project / "examples").glob("*.json"):
            scenario = read(path)
            current = response(scenario, "read")["currentExpiry"]
            listed = path.stem == "success"
            status = "listed" if listed else "absent"
            scenario["input"]["calendar"] = [dict(id="fixture:day", day=current)] if listed else []
            scenario["expect"]["values"] = {"comparison.matches": listed, "route.status": status}
            scenario["expect"]["rule"] = {"route": status}
            write(path, scenario)

    def test_proposed_expiry_cannot_publish_a_rule_result_via_a_typed_comparison(self):
        self.calendar()
        self.model.write_text(self.model.read_text().replace(
            '<endEvent id="done"/>',
            '<endEvent id="done"><extensionElements><flow:output name="availability" '
            'from="route.status"/></extensionElements></endEvent>'))
        example = self.project / "examples/success.json"
        case = read(example)
        case["expect"]["output"] = dict(availability="listed")
        write(example, case)
        flow(BIN, "test", self.project)
        xml = self.model.read_text()
        for port, source in (("matches", "comparison.matches"), ("expiry", "read.currentExpiry")):
            with self.subTest(source=source):
                original = f'name="{port}" from="{source}"'
                self.assertEqual(xml.count(original), 1)
                self.model.write_text(xml.replace(original, f'name="{port}" from="read.proposedExpiry"'))
                self.refused("route.matches" if port == "matches" else "done.availability",
                             code="flow.mapping.invalid")


if __name__ == "__main__":
    unittest.main()
