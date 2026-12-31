# SPDX-License-Identifier: Apache-2.0
"""Check a start through Session with python3 -m unittest -v test_session_start."""

import os
import unittest
from argparse import Namespace
from pathlib import Path

import session_start_runs
from services import STACK


class SessionStart(unittest.TestCase):
    def test_the_person_whom_session_names_opens_the_letter_of_one_case(self):
        binaries = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
        session_start_runs.exercise(Namespace(bin_dir=binaries, flow_bin_dir=binaries,
                                              postgres_bin_dir=Path(os.environ["FLOW_PG_BIN"])))


if __name__ == "__main__":
    unittest.main()
