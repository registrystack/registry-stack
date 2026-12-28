# SPDX-License-Identifier: Apache-2.0
"""Capture with FLOW_CONTROL_REPLAY_DIR set to a new private directory and
cargo test --locked --offline -p registry-flow-core --test replay_controls.
Then, with the same directory, run python3 -IB test_control_replay.py -v.

The captures are offline evaluator decisions with invented read observations.
No owner execution, hosted restore or earlier writer is implied.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECKER = Path(__file__).with_name("execution_replay.py")
CAPTURE = os.environ.get("FLOW_CONTROL_REPLAY_DIR")


def check_controls(document):
    # Baseline the generic comparisons if both readers lost the same arrival.
    with tempfile.TemporaryDirectory() as root:
        case = Path(root) / "trace"
        case.write_text(json.dumps(document))
        r = subprocess.run([sys.executable, "-IB", CHECKER, case, case],
                           text=True, capture_output=True, check=False)
        if r.returncode:
            raise AssertionError(r.stderr)


@unittest.skipUnless(CAPTURE or __name__ == "__main__", "requires private evaluator captures")
class ControlReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CAPTURE:
            raise RuntimeError("Set FLOW_CONTROL_REPLAY_DIR to the evaluator capture directory")
        cls.directory = Path(CAPTURE)
        cls.reference = json.loads((cls.directory / "expected.json").read_bytes())
        cls.restarted = json.loads((cls.directory / "actual.json").read_bytes())

    def check(self, expected, actual, *, failure=None):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "expected", Path(root) / "actual"
            a.write_text(json.dumps(expected))
            b.write_text(json.dumps(actual))
            result = subprocess.run(
                [sys.executable, "-IB", CHECKER, a, b, "--restart-dir", self.directory],
                text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.stdout, "")
        if failure is None:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
        else:
            self.assertEqual(result.returncode, 1)
            self.assertRegex(result.stderr, failure)

    def test_interleavings_and_all_restored_suffixes(self):
        for document in self.reference, self.restarted:
            check_controls(document)
        self.check(self.reference, self.restarted)

    def test_independent_model_rejects_lost_doubled_and_crossed_contributions(self):
        # Both scoped joins have one arrival. Keep the final state and total
        # number of arrivals unchanged when crossing the two contributions.
        for fault in ("lost", "doubled", "crossed"):
            with self.subTest(fault=fault):
                damaged = copy.deepcopy(self.restarted)
                state = damaged["cases"][0]["checkpoints"][2]["state"]
                arrivals = state["completed"]
                keys = [key for key, row in arrivals.items() if row["receipt"]]
                self.assertEqual(len(keys), 2)
                if fault == "lost":
                    del arrivals[keys[0]]
                elif fault == "doubled":
                    arrivals["duplicate"] = copy.deepcopy(arrivals[keys[0]])
                else:
                    first, second = [arrivals[key]["occurrence"] for key in keys]
                    a, b = first["scope"], second["scope"]
                    a[0], b[0] = b[0], a[0]
                with self.assertRaisesRegex(AssertionError, "boundary=2 contributions"):
                    check_controls(damaged)

    def test_wrong_intermediate_state_then_same_end(self):
        damaged = copy.deepcopy(self.restarted)
        checkpoints = damaged["cases"][0]["checkpoints"]
        checkpoints[1]["state"]["scopes"][0]["waiting"]["items"]["next"] -= 1
        self.assertEqual(checkpoints[-1]["state"]["progress"]["end"], "reviewed")
        self.check(self.reference, damaged, failure=r"boundary=1 .*checkpoints/1/state/")

    def test_changed_deadline_then_cleared(self):
        damaged = copy.deepcopy(self.restarted)
        checkpoints = damaged["cases"][0]["checkpoints"]
        checkpoints[4]["next"]["due"] += 1
        self.assertIsNone(checkpoints[-1]["next"]["due"])
        self.check(self.reference, damaged, failure=r"boundary=4 .*checkpoints/4/next/")

    def test_completed_key_becomes_available_again(self):
        damaged = copy.deepcopy(self.restarted)
        steps = damaged["cases"][0]["checkpoints"]
        claimed = next(e for e in steps[1]["effects"] if e["disposition"] == "completed")
        steps[2]["effects"].append(dict(claimed, disposition="reserved"))
        self.check(damaged, damaged, failure=r"boundary=2 .*effects/\d+/disposition")

    def test_missing_checkpoint_even_in_both_histories(self):
        damaged = copy.deepcopy(self.restarted)
        del damaged["cases"][0]["checkpoints"][1]
        self.check(damaged, damaged, failure=r"boundary=1 .*checkpoints/1/boundary")

    def test_missing_required_class_even_in_both_histories(self):
        damaged = copy.deepcopy(self.restarted)
        damaged["cases"].pop()
        self.check(damaged, damaged, failure=r"path=/required/1\n$")


if __name__ == "__main__":
    unittest.main()
