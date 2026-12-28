# SPDX-License-Identifier: Apache-2.0
"""Regression checks for the native, mapping-free HTTP provider and its hosted journey."""

import json
import os
from pathlib import Path
import subprocess
import unittest

SOURCE = Path(__file__).resolve().parent / "http_requests"


@unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR to test the installed checker")
class NativeRequests(unittest.TestCase):
    def test_project_mapping_and_proposed_response(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        for name, count in (("submit", 1), ("search", 2)):
            with self.subTest(name=name):
                result = subprocess.run([flow, "test", SOURCE / name, "--format", "json"],
                                        capture_output=True, timeout=30)
                report = json.loads(result.stdout)
                self.assertEqual(result.returncode, 0, report["diagnostics"])
                self.assertEqual(report["simulation"]["passed"], count)
                self.assertEqual(report["simulation"]["liveCalls"], 0)
                step = report["objects"][name + ".send"]
                self.assertEqual(step["reference"], "web.request")
                self.assertEqual(step["settings"], {"request": name, "version": "1"})
                self.assertEqual({f["basis"] for f in step["outputs"].values()}, {"proposed"})


if __name__ == "__main__":
    unittest.main()
