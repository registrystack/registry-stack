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
from projects import PRODUCTS, read, write

BIN = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))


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
        calls = checked["examples"]["examples/success.json"]["calls"]
        self.assertEqual([entry["step"] for entry in calls], ["read", "company", "review", "later", "renew"])
        approved, committed = calls[2]["values"], calls[-1]["values"]
        self.assertEqual(committed["businessName"], approved["businessName"])
        self.assertEqual(committed["standing"], approved["standing"])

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
