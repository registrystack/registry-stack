# SPDX-License-Identifier: Apache-2.0
"""Offline checks for the same project used against the live Function host."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import function_runs as run


class FunctionProject(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pin = dict(service=run.SERVICE, handler="round_amount", bundleDigest="sha256:" + "a" * 64)
        self.source = run.project(Path(tmp.name), self.pin)
        self.provider = self.source / "contracts/providers" / ("functions." + run.SERVICE + ".json")

    def test_only_the_amount_is_disclosed(self):
        operation, = json.loads(self.provider.read_text())["operations"]["round_amount"]
        self.assertEqual(operation["function"], self.pin)
        self.assertEqual(operation["settings"], dict(version="1"))
        self.assertEqual(operation["inputs"], {"amount": dict(type="integer", minimum=0,
                                                               maximum=1_000_000, basis="confirmed")})
        self.assertNotIn("http", operation)
        self.assertEqual(set(operation["outputs"]), {"status", "rounded"})
        self.assertEqual(operation["outputs"]["rounded"]["basis"], "derived")

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the installed CLI")
    def test_checked_examples_and_closed_contract(self):
        def simulate(accepted):
            command = [Path(os.environ["FLOW_BIN_DIR"]) / "flow", "test", self.source, "--format", "json"]
            result = subprocess.run(command, timeout=30, capture_output=True, check=False)
            report = json.loads(result.stdout)
            self.assertEqual((result.returncode, report["ok"]), (int(not accepted), accepted),
                             report.get("diagnostics"))

        simulate(True)
        original = self.provider.read_text()
        for change in (dict(handler="other"), dict(bundleDigest="sha256:abc")):
            with self.subTest(change=change):
                provider = json.loads(original)
                provider["operations"]["round_amount"][0]["function"].update(change)
                self.provider.write_text(json.dumps(provider))
                simulate(False)
        self.provider.write_text(original)
        path = self.source / "examples/round.json"
        sample = json.loads(path.read_text())
        sample["expect"]["output"]["rounded"] = 300
        path.write_text(json.dumps(sample))
        simulate(False)


if __name__ == "__main__":
    unittest.main()
