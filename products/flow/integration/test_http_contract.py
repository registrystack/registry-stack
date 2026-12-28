# SPDX-License-Identifier: Apache-2.0
"""Generic HTTP is authored in the project under a separately approved signature."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from projects import read, write


@unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the native checker")
class RequestContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "flow"
        shutil.copytree(Path(__file__).with_name("direct_booking"), self.root)
        self.path = self.root / "contracts/providers/partner.inspection.json"
        self.export = read(self.path)
        op = self.export["operations"].pop("book")[0]
        self.export["operations"]["request"] = [op]
        self.op = op
        op["activity"] = "http-request"
        op["settings"]["request"] = "visit"
        op["outputs"]["visit"]["basis"] = "proposed"
        self.mapping = op.pop("http")
        self.request = dict(self.mapping, connection="inspection", inputs=op["inputs"].copy(),
                            recovery=op["recovery"].copy())
        self.assertEqual(self.request.pop("type"), "direct")
        self.manifest = read(self.root / "flow.yaml")
        self.manifest["httpRequests"] = {"visit": self.request}
        xml = self.root / "processes/booking.bpmn"
        xml.write_text(xml.read_text().replace('ref="inspection.book"', 'ref="inspection.request" request="visit"'))
        for path in (self.root / "examples").glob("*.json"):
            example = read(path)
            call = example["expect"]["disclosures"]["reserve"]
            call["operation"] = "inspection.request"
            call["settings"]["request"] = "visit"
            example["expect"]["calls"][0]["operation"] = "inspection.request"
            write(path, example)

    def verify(self, accepted):
        write(self.path, self.export)
        write(self.root / "flow.yaml", self.manifest)
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        command = [Path(os.environ["FLOW_BIN_DIR"]) / "flow", "test", self.root, "--format", "json"]
        result = subprocess.run(command, capture_output=True, timeout=30, check=False)
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0 if accepted else 1, report["diagnostics"])
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        if accepted:
            self.assertEqual(report["simulation"]["passed"], 2)
            self.assertEqual(report["simulation"]["liveCalls"], 0)

    def test_one_mapping(self):
        self.verify(True)
        self.op["http"] = self.mapping
        self.verify(False)

    def test_missing_mapping(self):
        self.manifest.pop("httpRequests")
        self.verify(False)

    def test_connection_and_recovery(self):
        self.request["connection"] = "unapproved"
        self.verify(False)
        self.request["connection"] = "inspection"
        self.request["recovery"]["maximumAttempts"] = 3
        self.verify(False)

    def test_only_proposed_fields(self):
        self.op["outputs"]["visit"]["basis"] = "confirmed"
        self.verify(False)
