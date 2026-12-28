# SPDX-License-Identifier: Apache-2.0
"""Check the fee notice disclosure at the evaluator boundary using the installed CLI."""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from control_runs import flow
from projects import read, write
from services import STACK

BIN = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
RULES = STACK / "crates/registry-flow-core/tests/fixtures/rules"


class FeeNotice(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name) / "quote"
        shutil.copytree(RULES / "calls", self.source)
        (self.source / "decisions").mkdir()
        shutil.copyfile(RULES / "levels.dmn", self.source / "decisions/levels.dmn")

    def test_notice_gets_the_selected_reason_and_no_other_fee_column(self):
        report = flow(BIN, "test", self.source)
        self.assertEqual(report["simulation"]["liveCalls"], 0)
        example = report["examples"]["examples/fees.json"]
        self.assertEqual(example["matchedRules"]["fee"], ["ordinary"])
        self.assertEqual(example["calls"], [dict(step="notice", operation="outbox.deliver",
                                                 values=dict(application="fixture:quote", reason="standard_rate"))])
        self.assertEqual(example["disclosures"]["notice"]["fields"], ["application", "reason"])
        self.assertEqual(example["output"], {})


if __name__ == "__main__":
    unittest.main()
