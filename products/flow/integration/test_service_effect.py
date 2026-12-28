# SPDX-License-Identifier: Apache-2.0
"""Check the excursion service with the installed CLI and no owner credentials."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().with_name("service_effect")


@unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the installed CLI")
class Excursion(unittest.TestCase):
    def report(self, path, expected=0):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        run = subprocess.run([flow, "test", path, "--format", "json"], env={}, timeout=30, capture_output=True, check=False)
        self.assertEqual(run.stderr, b"")
        report = json.loads(run.stdout)
        self.assertEqual(run.returncode, expected, report["diagnostics"])
        return report

    def test_staffing_and_district_outcomes_have_distinct_authority(self):
        report = self.report(SOURCE)
        self.assertEqual(report["simulation"]["passed"], 3)
        self.assertEqual(report["simulation"]["liveCalls"], 0)
        self.assertEqual(report["simulation"]["coverage"]["untested"], [])
        script = report["objects"]["excursion.assess"]
        self.assertEqual(script["capabilities"], ["local-script"])
        self.assertEqual(set(script["inputTypes"]), {"pupils", "escorts"})
        for result in report["examples"].values():
            if result["end"] == "staffed":
                self.assertEqual(result["calls"], [])
                self.assertEqual(result["disclosures"], {})
            else:
                self.assertEqual([c["operation"] for c in result["calls"]], ["district.arrange"])
                self.assertEqual(result["disclosures"]["consult"]["fields"], ["trip"])

    def test_calculation_cannot_call_the_district_or_mint_a_confirmed_trip(self):
        with tempfile.TemporaryDirectory() as home:
            copy = Path(shutil.copytree(SOURCE, Path(home) / "trip"))
            script = copy / "scripts/escorts.rhai"
            original = script.read_text()
            for body, code in [
                ("fn transform(input) { arrange_visit(input.pupils) }", "flow.script.helper"),
                (original, "flow.mapping.origin"),
            ]:
                with self.subTest(code=code):
                    script.write_text(body)
                    if body == original:
                        model = copy / "processes/excursion.bpmn"
                        model.write_text(model.read_text().replace('from="intake.tripRef"', 'from="assess.cover"'))
                    refusal = self.report(copy, 1)
                    self.assertIn(code, {d["code"] for d in refusal["diagnostics"]})
                    self.assertEqual(refusal["simulation"]["liveCalls"], 0)
