# SPDX-License-Identifier: Apache-2.0
"""Native guard checks, separate from the live BReg races in currency_runs.py."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import currency_runs as currency
import licensing
from control_runs import flow
from projects import PRODUCTS, read, response, write

BIN = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))


def check_example(test, project, checked, file, count, end, challenges):
    """The CLI verifies private expectations, even though the report omits their values."""
    example = checked["examples"][file]
    test.assertEqual(example["end"], end)
    test.assertEqual(example["values"], {})
    test.assertTrue(all(call["values"] == {} for call in example["calls"]))
    counts = ("discovered", "run", "passed", "failed", "skipped", "liveCalls")
    test.assertEqual([checked["simulation"][key] for key in counts], [count, count, count, 0, 0, 0])
    path = project / file
    original = path.read_bytes()
    for field, wrong in challenges.items():
        with test.subTest(field=field):
            scenario = json.loads(original)
            expect = scenario["expect"]
            if field in expect.get("values", {}):
                expect["values"][field] = wrong
            else:
                step, port = field.split(".")
                call, = [call for call in expect["calls"] if call["step"] == step]
                call["values"][port] = wrong
            try:
                write(path, scenario)
                failed = flow(BIN, "test", project, error="flow.example.mismatch")
            finally:
                path.write_bytes(original)
            error, = failed["diagnostics"]
            test.assertEqual((error["file"], error["field"]), (file, field))
            test.assertEqual([failed["simulation"][key] for key in counts], [count, count, count - 1, 1, 0, 0])


@unittest.skipUnless(all((BIN / name).is_file() for name in ("bregctl", "caseworkctl", "flow", "flow-host")),
                     "requires the native owner and Flow commands")
class Currency(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="currency-check-")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def test_one_owner_action_guards_the_approved_name_and_both_effects(self):
        owners = currency.owners(self.root, BIN, "http://127.0.0.1:49162")
        model = read(owners / "breg/registry.yaml")
        key, = model["recordTypes"]["business"]["constraints"]
        self.assertEqual((key["type"], key["fields"]), ("unique", ["business-name", "standing"]))
        renew = model["actions"]["renew_licence"]
        self.assertEqual(set(renew["commitGuards"]["approval"]["contextInputs"]),
                         {"new-expiry", "business-name", "standing"})
        patch, create = renew["plan"]["effects"]
        self.assertEqual(patch["operation"], "patch")
        self.assertEqual(create["operation"], "create")
        self.assertEqual(create["set"], {"business-name": {"fromInput": "business-name"},
                                        "standing": {"value": "reserved"}})
        service = SimpleNamespace(source=owners, bin_dir=BIN)
        authored, checked = currency.package(self.root, service, BIN / "flow")
        provider = read(authored / "contracts/providers/breg.licensing.json")
        action, = provider["operations"]["action"]
        self.assertEqual(set(action["native"]["effects"]), {"licence", "reservation"})
        file = "examples/success.json"
        calls = checked["examples"][file]["calls"]
        self.assertEqual([entry["step"] for entry in calls], ["read", "company", "review", "later", "renew"])
        scenario = read(authored / file)
        expected = scenario["expect"]["calls"]
        approved, committed = expected[2]["values"], expected[-1]["values"]
        self.assertEqual(committed["businessName"], approved["businessName"])
        self.assertEqual(committed["standing"], approved["standing"])
        later = response(scenario, "later")["businessName"]
        check_example(self, authored, checked, file, 2, "done", {
            "review.businessName": later, "review.standing": "reserved",
            "renew.businessName": later, "renew.standing": "reserved"})

    def test_frozen_file_facts_cannot_supply_a_current_record_guard(self):
        import rich_projects

        source = rich_projects.owners(self.root, BIN, "http://127.0.0.1:49162", True)
        path = source / "breg/registry.yaml"
        licensing.report(BIN / "bregctl", "check", path.parent)
        model = read(path)
        guards = model["actions"]["renew_licence"]["commitGuards"]
        self.assertEqual(guards["approval"]["contextFiles"], ["report"])
        # A reviewed version is an exact file fact. It cannot authorize a
        # commitment conditional on the Document Store's latest version.
        guards["targets"].append(dict(input="report", revision="unchanged"))
        write(path, model)
        check = subprocess.run([BIN / "bregctl", "check", path.parent, "--format", "json"],
                               capture_output=True, timeout=60, check=False)
        self.assertEqual(check.returncode, 1)
        codes = [item["code"] for item in json.loads(check.stdout)["diagnostics"]]
        self.assertIn("breg.action.commit-guards.targets-reference-required", codes)

    def test_file_display_requires_matching_guard_and_selection(self):
        currency.check_file_installation(self.root, BIN)


if __name__ == "__main__":
    unittest.main()
