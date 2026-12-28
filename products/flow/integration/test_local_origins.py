# SPDX-License-Identifier: Apache-2.0
"""Local selection, DMN rules and the reviewed source of equal counts."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import local_origins as journey
from licensing import report
from projects import PRODUCTS, read, write
from test_currency_runs import check_example

FLOW = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug")) / "flow"


@unittest.skipUnless(FLOW.is_file(), "requires the installed Flow CLI")
class LocalOrigins(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="local-origin-")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def rejected(self, project, code, field):
        result = subprocess.run([FLOW, "check", project, "--format", "json"], capture_output=True,
                                timeout=60, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn((code, field), [(row["code"], row["field"]) for row in json.loads(result.stdout)["diagnostics"]])

    def test_equal_counts_have_different_sources_and_package_digests(self):
        project = journey.project(self.root)
        base = report(FLOW, "inspect", project)
        checked = journey.verify_selection(base, project, FLOW)
        check_example(self, project, checked, "examples/count.json", 1, "counted", {
            "total.amount": 2, "unrelated.amount": 2, "search.label": "West"})
        other = self.root / "other"
        shutil.copytree(project, other)
        process = other / "processes/count.bpmn"
        process.write_text(process.read_text().replace('from="total.amount"', 'from="unrelated.amount"'))
        substitute = report(FLOW, "inspect", other)
        self.assertEqual(base["examples"], substitute["examples"])
        self.assertNotEqual(base["digest"], substitute["digest"])
        self.assertEqual(substitute["objects"]["count.decide"]["inputs"]["units"]["from"], "unrelated.amount")
        review = report(FLOW, "review", other, "--against", project)["review"]["changes"]["count.decide"]
        self.assertEqual(review["before"]["inputs"]["units"]["from"], "total.amount")
        self.assertEqual(review["after"]["inputs"]["units"]["from"], "unrelated.amount")
        self.assertRaises(AssertionError, journey.verify_selection, substitute, other, FLOW)
        package = self.root / "candidate"
        changed = report(FLOW, "build", other, "--output", package)
        self.assertEqual(changed["digest"], substitute["digest"])
        check = subprocess.run([FLOW, "verify", package, "--digest", base["digest"], "--format", "json"],
                               capture_output=True, timeout=60, check=False)
        self.assertEqual(check.returncode, 1)

    def test_equal_labels_from_the_wrong_source_do_not_satisfy_the_recipient(self):
        project = journey.project(self.root)
        paths = project / "processes/count.bpmn"
        process = paths.read_text()
        self.assertIn('from="start.label"', process)
        paths.write_text(process.replace('from="start.label"', 'from="now.label"'))
        self.rejected(project, "flow.mapping.origin", "search.label")

    def test_proposed_selection_cannot_drive_counted_or_per_item_decisions(self):
        for each, error in ((True, "flow.local.invalid"), (False, "flow.mapping.invalid")):
            with self.subTest(each=each):
                project = journey.project(self.root / str(each), each=each)
                report(FLOW, "test", project)
                provider = project / "contracts/providers/breg.inventory.json"
                contract = read(provider)
                pair, = [op for op in contract["operations"]["read"] if op["settings"]["projection"] == "pair"]
                slots = pair["outputs"]["slots"]
                slots["basis"] = slots["items"]["label"]["basis"] = "proposed"
                write(provider, contract)
                self.rejected(project, error, "classes" if each else "decide.units")

    def test_proposed_filter_value_cannot_turn_confirmed_rows_into_confirmed_evidence(self):
        project = journey.project(self.root, each=False)
        path = project / "processes/count.bpmn"
        path.write_text(path.read_text().replace(
            "<flow:filter", '<flow:input name="filterLabel" from="start.criterion"/>\n<flow:filter'
        ).replace('equalsInput="choice"', 'equalsInput="filterLabel"'))
        example = project / "examples/count.json"
        case = read(example)
        case["input"]["criterion"] = case["input"]["label"]
        write(example, case)
        provider = project / "contracts/providers/service.stocktaking.json"
        definition = read(provider)
        fields = definition["requests"]["count"]["fields"]
        fields["criterion"] = dict(fields["label"])
        write(provider, definition)
        report(FLOW, "test", project)
        fields["criterion"]["basis"] = "proposed"
        write(provider, definition)
        self.rejected(project, "flow.mapping.invalid", "decide.units")


if __name__ == "__main__":
    unittest.main()
