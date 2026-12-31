# SPDX-License-Identifier: Apache-2.0
"""Run the installed authoring tools, then exercise the same package on a local host."""

import json
import os
import tempfile
import unittest
from pathlib import Path

import control_runs as controls
from projects import read, write
from services import STACK

BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))


class ControlSources(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="flow-controls-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "source"
        controls.author(self.source)
        self.model = self.source / "processes/triage.bpmn"
        self.original = self.model.read_text()

    def check(self, error=None):
        return controls.flow(BIN, "check", self.source, error=error)

    def simulate(self):
        report = controls.flow(BIN, "test", self.source)
        controls.check_examples(self.source, report)
        return report["examples"]

    def expected_values(self, name):
        return read(self.source / f"examples/{name}.json")["expect"]["values"]

    def reject_expectation(self, name, field, changed, *, section="values"):
        # Challenge the native comparison before its report redacts private values.
        file = f"examples/{name}.json"
        path = self.source / file
        original = path.read_bytes()
        case = read(path)
        case["expect"][section][field] = changed
        try:
            path.write_text(json.dumps(case, ensure_ascii=False) + "\n", encoding="utf-8")
            report = controls.flow(BIN, "test", self.source, error="flow.example.mismatch")
        finally:
            path.write_bytes(original)
        diagnostic, = report["diagnostics"]
        self.assertEqual(diagnostic["file"], file)
        self.assertEqual(diagnostic["field"], field if section == "values" else field + ".rule")
        self.assertEqual(report["simulation"]["failed"], 1)
        self.assertEqual(report["examples"][file]["values"], {})
        self.assertEqual(report["examples"][file]["output"], {})
        for note in (controls.NOTE, controls.OTHER_NOTE):
            self.assertNotIn(note, str(report))

    def test_generated_sources_use_the_current_format(self):
        for path in [self.source / "flow.yaml", *self.source.rglob("*.json")]:
            with self.subTest(path=path.name):
                self.assertTrue(read(path)["apiVersion"].endswith("/v1alpha2"))

    def test_branch_only_and_private_values_cannot_be_published(self):
        self.check()
        output = '<flow:output name="verdict" from="result.verdict"/>'
        self.assertIn(output, self.original)
        for source in ("urgent.label", "regular.label", "start.note", "details.rows", "summary.alerts",
                       "selection.identities", "policy.items"):
            with self.subTest(source=source):
                changed = output.replace("result.verdict", source)
                self.model.write_text(self.original.replace(output, changed))
                package = self.root / "rejected"
                controls.flow(BIN, "build", self.source, "--output", package, error="flow.mapping.invalid")
                self.assertFalse(package.exists())

    def test_reject_ambiguous_or_uncovered_split_and_local_overruns(self):
        self.check()
        for old, new, code in (
            ('default="other"', "", "flow.route.invalid"),
            ('result.verdict = "flagged"', 'result.verdict = "empty"', "flow.route.invalid"),
            ('maxItems="4"', 'maxItems="3"', "flow.local.invalid"),
            ('maxBytes="256"', 'maxBytes="255"', "flow.local.invalid"),
            ('from="entry.flag"', 'from="entry.unknown"', "flow.local.invalid"),
            ('from="outer.memo"', 'from="outer.unknown"', "flow.local.invalid"),
        ):
            with self.subTest(change=new):
                self.assertIn(old, self.original)
                self.model.write_text(self.original.replace(old, new))
                self.check(code)

    def test_each_table_requires_unique_coverage_for_absent_flag(self):
        table = self.source / "decisions/classify.dmn"
        original = table.read_text()
        self.check()
        for value, code in (("true", "flow.decision.gap"), ("-", "flow.decision.overlap")):
            with self.subTest(value=value):
                table.write_text(original.replace(">null<", f">{value}<"))
                self.check(code)

    def test_project_item_and_outer_fields_then_drop_private_fields(self):
        self.simulate()
        values = self.expected_values("many")
        self.assertEqual(values["details.rows"], [
            {"finding": name, "note": controls.NOTE} for name in ("alert", "clear", "alert", "clear")
        ])
        self.assertEqual(values["summary.alerts"], [{"finding": "alert"}, {"finding": "alert"}])
        # Each item reserves 92 bytes including a worst-case escaped note.
        # The array adds two brackets and three separators.
        self.assertIn('maxBytes="373"', self.original)
        self.model.write_text(self.original.replace('maxBytes="373"', 'maxBytes="372"'))
        self.check("flow.local.invalid")

    def test_counter_and_existence_follow_their_own_named_inputs(self):
        examples = self.simulate()
        rows = []
        for name, count, any_match, verdict in [("false", 0, False, "clear"),
                                                ("hold-clear", 2, False, "incomplete"),
                                                ("signal-clear", 0, True, "flagged")]:
            book = examples[f"examples/{name}.json"]
            values = self.expected_values(name)
            self.assertEqual(values["summary.held"], count)
            self.assertIs(values["summary.flagged"], any_match)
            self.reject_expectation(name, "summary.held", count + 1)
            self.reject_expectation(name, "summary.flagged", not any_match)
            self.assertEqual(book["output"], {"verdict": verdict})
            if name != "false":
                rows.append(read(self.source / f"examples/{name}.json")["input"]["entries"])
        self.assertEqual(rows[0], rows[1])
        for key in ("hold", "signal"):
            target = f'equalsInput="{key}"'
            self.assertIn(target, self.original)
            self.model.write_text(self.original.replace(target, 'equalsInput="undeclared"'))
            self.check("flow.local.invalid")

    def test_item_and_outer_decision_preserves_order_rule_ids_and_only_selected_fields(self):
        examples = self.simulate()
        original = examples["examples/many.json"]
        reversed_policy = examples["examples/reverse.json"]
        reversed_values = self.expected_values("reverse")
        self.assertEqual(self.expected_values("many")["classes.items"], reversed_values["classes.items"])
        self.assertEqual([original["rule"][f"policy[{i}]"] for i in range(4)],
                         ["normal_alert", "normal_clear", "normal_alert", "normal_clear"])
        self.assertEqual([reversed_policy["rule"][f"policy[{i}]"] for i in range(4)],
                         ["reverse_alert", "reverse_clear", "reverse_alert", "reverse_clear"])
        self.assertEqual(reversed_values["details.rows"], [
            {"finding": name, "note": "field-only"} for name in ("clear", "alert", "clear", "alert")
        ])
        self.assertEqual(reversed_values["summary.alerts"], [{"finding": "alert"}] * 2)
        self.assertEqual(reversed_values["selection.identities"],
                         [{"id": key} for key in ("z", "a", "b", "d")])
        self.assertEqual(self.expected_values("mixed")["selection.identities"],
                         [{"id": "x"}, {"id": "z"}])
        self.assertEqual([examples["examples/mixed.json"]["rule"][f"policy[{i}]"] for i in range(3)],
                         ["normal_alert", "keep_deferred", "keep_missing"])
        for ref in ("item.finding", "outer.mode"):
            target = f'from="{ref}"'
            self.assertIn(target, self.original)
            self.model.write_text(self.original.replace(target, 'from="outer.undeclared"'))
            self.check("flow.local.invalid")

    def test_replay_rejects_reordering_changed_rule_and_unselected_fields(self):
        self.simulate()
        for field in ("policy.items", "classes.items", "selection.identities", "details.rows"):
            self.reject_expectation("reverse", field, self.expected_values("reverse")[field][::-1])
        for field, leaked in (("summary.alerts", {"note": controls.OTHER_NOTE}),
                              ("details.rows", {"note": controls.NOTE}),
                              ("selection.identities", {"flag": True})):
            rows = self.expected_values("reverse")[field]
            rows[0].update(leaked)
            self.reject_expectation("reverse", field, rows)
        self.reject_expectation("reverse", "policy[0]", "normal_clear", section="rule")

    def test_persisted_inputs_must_match_the_filing_and_original_order(self):
        digest = self.check()["digest"]
        keys = {key: f"run-{key}" for key in controls.scenarios()}
        observed = {run: read(self.source / f"examples/{key}.json")["input"] for key, run in keys.items()}
        first = controls.replay_inputs(self.root, BIN, digest, observed, keys)
        changed = {run: dict(reversed(list(body.items()))) for run, body in observed.items()}
        self.assertEqual(controls.replay_inputs(self.root, BIN, digest, changed, keys), first)
        many = observed["run-many"]
        for rows in (many["entries"][::-1], [dict(many["entries"][0], flag=1), *many["entries"][1:]]):
            with self.assertRaises(AssertionError):
                controls.replay_inputs(self.root, BIN, digest, {**observed, "run-many": dict(many, entries=rows)},
                                       keys)
        with self.assertRaises(AssertionError):
            controls.replay_inputs(self.root, BIN, digest, observed, dict(keys, reverse="run-many"))
        with self.assertRaises(AssertionError):
            controls.replay_inputs(self.root, BIN, "sha256:" + "0" * 64, observed, keys)

    def test_invalid_second_row_cannot_yield_a_partial_example(self):
        case = self.source / "examples/many.json"
        scenario = read(case)
        scenario["input"]["entries"][1]["flag"] = 0
        write(case, scenario)
        report = controls.flow(BIN, "test", self.source, error="flow.value.invalid")
        self.assertNotIn("examples/many.json", report.get("examples", {}))
        self.assertNotIn(controls.NOTE, str(report["diagnostics"]))

    def test_declared_two_hundred_cannot_enter_a_hundred_item_loop(self):
        path = self.source / controls.CONTRACT
        contract = read(path)
        fields = contract["requests"]["assess"]["fields"]
        self.assertEqual(len(read(self.source / "examples/mixed.json")["input"]["entries"]), 3)
        model = self.original.replace('maxItems="4"', 'maxItems="100"').replace(
            'maxBytes="256"', 'maxBytes="16384"').replace('maxBytes="373"', 'maxBytes="16384"')
        self.model.write_text(model)
        fields["entries"].update(maximumItems=100, maximumBytes=16384)
        write(path, contract)
        self.check()
        fields["entries"]["maximumItems"] = 200
        write(path, contract)
        self.check("flow.local.invalid")

    def test_multibyte_projection_has_its_own_output_limit(self):
        path = self.source / "examples/many.json"
        case = read(path)
        note = "𠮷" * 10
        case["input"]["note"] = note
        rows = case["expect"]["values"]["details.rows"]
        for row in rows:
            row["note"] = note
        path.write_text(json.dumps(case, ensure_ascii=False) + "\n", encoding="utf-8")

        def size(value):
            return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())

        self.assertLess(size(case["input"]["entries"]), 256)
        self.assertGreater(size(rows), 256)
        result = controls.flow(BIN, "test", self.source)
        self.assertEqual(result["examples"]["examples/many.json"]["values"], {})
        self.reject_expectation("many", "details.rows", rows[:-1])
        self.model.write_text(self.original.replace('maxBytes="373"', 'maxBytes="256"'))
        self.check("flow.local.invalid")

    def test_global_work_limit_charges_intermediate_collections(self):
        path = self.source / controls.CONTRACT
        provider = read(path)
        fields = provider["requests"]["assess"]["fields"]
        fields["entries"].update(maximumItems=10000, maximumBytes=1048576)
        write(path, provider)
        model = self.original.replace('maxItems="4"', 'maxItems="10000"').replace(
            'maxBytes="256"', 'maxBytes="1048576"').replace('maxBytes="373"', 'maxBytes="1048576"')
        # Input, three maps, two preparations and four projections cost 100,000 rows.
        for case in (self.source / "examples").glob("*.json"):
            scenario = read(case)
            scenario["expect"]["route"][1:1] = [f"copy{i}" for i in range(4)]
            write(case, scenario)
        for n in range(5):
            previous = "start" if not n else f"copy{n-1}"
            model = model.replace(f'sourceRef="{previous}" targetRef="classes"',
                                  f'sourceRef="copy{n}" targetRef="classes"')
            extra = f"""<task id="copy{n}"><extensionElements><flow:prepare>
              <flow:input name="list" from="{previous}.entries"/>
              <flow:project name="entries" from="list"/>
            </flow:prepare></extensionElements></task>
            <sequenceFlow id="link{n}" sourceRef="{previous}" targetRef="copy{n}"/>"""
            model = model.replace("</process>", extra + "\n  </process>")
            if n == 3:
                self.model.write_text(model)
                report = self.check()
                self.assertEqual(report["plan"]["processes"]["triage"]["work"]["rows"], 100000)
        self.model.write_text(model)
        self.check("flow.work.limit")


if __name__ == "__main__":
    unittest.main()
