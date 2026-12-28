# SPDX-License-Identifier: Apache-2.0
"""Native offline checks for the same bounded fixture used by renewal_batches.py."""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import licensing
import renewal_batches as batches
from control_runs import flow
from projects import read, write
from services import STACK

BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))


class RenewalBatches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = tempfile.TemporaryDirectory(prefix="batch-sources-")
        cls.addClassCleanup(private.cleanup)
        cls.root = Path(private.name)
        cls.pins = batches.definitions(cls.root, "http://127.0.0.1:4141", BIN)
        owners = SimpleNamespace(bin_dir=BIN, source=cls.root / "owners")
        cls.source = licensing.authored(cls.root, batches.sources(cls.root), owners, BIN / "flow")

    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(directory.cleanup)
        self.project = shutil.copytree(self.source, Path(directory.name) / "project")

    def test_native_guards_and_exact_work(self):
        record = read(self.root / "owners/breg/registry.yaml")
        guard = record["actions"]["renew_licence"]["commitGuards"]["approval"]
        self.assertEqual(guard["answerGroups"], {"sites": {"relationship": "sites", "maximumItems": 8}})
        self.assertEqual(guard["policy"], self.pins["licence_renewal"])
        self.assertEqual(guard["requiredAnswers"], ["file", "sites"])
        self.assertEqual(record["recordTypes"]["licence-site"]["constraints"], [
            dict(id="one-link", type="unique", fields=["licence", "site"])])
        office = read(self.root / "owners/casework/casework.yaml")
        roles = office["reviewPolicies"]["licence_renewal"]["answerRoles"]
        self.assertEqual(roles["file"]["policy"], self.pins["check_file"])
        self.assertEqual(roles["sites"]["policy"], self.pins["visit"])
        self.assertEqual(roles["sites"]["maximumItems"], 8)
        checked = flow(BIN, "check", self.project)["plan"]
        self.assertEqual(set(checked["processes"]), {"renewal", "check_file", "inspect_site", "visit"})
        service = checked["processes"]["renewal"]
        self.assertEqual(service["steps"]["survey"]["control"], dict(
            type="items", source="members.sites", item="site", output="results", concurrency=2))
        self.assertEqual(service["steps"]["survey"]["localOutputs"]["results"]["maximumItems"], 8)
        self.assertEqual(service["steps"]["decide"]["sources"], {"file": "file", "sites": "survey"})
        self.assertEqual(service["steps"]["decide"]["sourceNames"], {"file": "finding", "sites": "finding"})
        calls = {(name, step, task["reference"]) for name, process in checked["processes"].items()
                 for step, task in process["steps"].items() if task["kind"] in ("user", "service")}
        self.assertEqual(calls, {
            ("renewal", "read", "register.read"), ("renewal", "members", "register.read"),
            ("renewal", "decide", "offices.review"), ("renewal", "renew", "register.action"),
            ("visit", "ask", "offices.ask"), ("check_file", "ask", "offices.ask")})

    def test_empty_example_expects_incomplete_without_any_visit(self):
        report = flow(BIN, "test", self.project)
        booked = report["examples"]["examples/missing.json"]
        self.assertEqual(booked["end"], "incomplete")
        self.assertEqual(booked["rule"]["assess"], "no_sites")
        self.assertEqual([call["step"] for call in booked["calls"]], ["read", "members", "file_path/file/ask"])
        self.assertEqual(report["simulation"]["liveCalls"], 0)

    def rejected_members(self, members):
        # A separate, non-installed copy. The native checker must reject the
        # collection itself, before the next timeline event or expected end.
        file = "examples/missing.json"
        path = self.project / file
        example = read(path)
        self.assertEqual(example["events"][1], dict(step="members", response=dict(status="current", sites=[])))
        example["events"][1]["response"]["sites"] = members
        write(path, example)
        report = flow(BIN, "test", self.project, error="flow.value.invalid")
        simulation = report["simulation"]
        self.assertEqual((simulation["failed"], simulation["skipped"], simulation["liveCalls"]), (1, 0, 0))
        self.assertEqual(simulation["discovered"], simulation["run"])
        [error] = report["diagnostics"]
        self.assertEqual((error["file"], error["field"], error["path"]),
                         (file, "members.sites", "/events/1/response/sites"))

    def test_repeated_member_fails_even_within_the_limit(self):
        item = dict(site="A", name="One", version=1)
        self.rejected_members([item, item])

    def test_duplicate_identity_with_distinct_labels_and_versions_fails(self):
        self.rejected_members([dict(site="A", name="One", version=1), dict(site="A", name="Two", version=2)])

    def test_ninth_distinct_identity_fails(self):
        self.rejected_members([dict(site=str(i), name="Site", version=1) for i in range(9)])

    def test_call_cannot_exceed_collection_bound(self):
        path = self.project / "processes/service.bpmn"
        text = path.read_text()
        self.assertEqual(text.count('concurrency="2"'), 1)
        path.write_text(text.replace('concurrency="2"', 'concurrency="9"'))
        report = flow(BIN, "check", self.project, error="flow.call.bounds")
        self.assertIn("survey", [d["field"] for d in report["diagnostics"]])

    def test_a_larger_read_cannot_authorize_more_than_the_office_role(self):
        path = self.root / "mappings/renewal-sites/breg.json"
        mapping = read(path)
        mapping["operations"]["read"][1]["contract"]["outputs"]["sites"]["maximumItems"] = 9
        altered = self.project.parent / "altered.json"
        write(altered, mapping)
        exported = self.project.parent / "export.json"
        flow(BIN, "export", altered, "--owner-report", self.root / "breg-report.json", "--output", exported)
        exported.replace(self.project / "contracts/providers/breg.licensing.json")
        report = flow(BIN, "check", self.project, error="flow.decision.findings")
        self.assertIn("decide", [d["field"] for d in report["diagnostics"]])


if __name__ == "__main__":
    unittest.main()
