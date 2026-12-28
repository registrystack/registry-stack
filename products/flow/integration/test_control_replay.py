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
DUE = 86_400_004
# New, accepted arrivals only. Boundary 3 repeats the reply at 1.
ARRIVALS = {
    1: ("A", 1, "left"), 2: ("B", 1, "right"), 4: ("A", 1, "right"),
    5: ("B", 1, "left"), 8: ("A", 2, "right"), 9: ("A", 2, "left"),
}
ARMS = {"left": "first", "right": "second"}


def visit(path):
    # The same two local arms are reused for every member and every pass.
    return path[0]["key"], path[2]["pass"]


def check_controls(document):
    """Independently account for actual branch, item and timer records."""
    classes = ["parallel-items", "stop-before-repeat"]
    if [row["capability"] for row in document["cases"]] != classes:
        raise AssertionError("missing control class")
    for case in document["cases"]:
        stop = case["capability"] == "stop-before-repeat"
        times = [0, 1, 2, 3, 4, 5, DUE - 1]
        times += [DUE - 1, DUE + 1] if stop else [DUE, DUE + 1, DUE + 2]
        issued = set()
        done = set()
        for i, (step, now) in enumerate(zip(case["checkpoints"], times, strict=True)):
            def require(condition, label):
                if not condition:
                    raise AssertionError(f"case={case['capability']} boundary={i} {label}")

            state = step["state"]
            require(i == step["boundary"] and now == step["logicalTime"] == state["logicalTime"],
                    "clock")
            if i in ARRIVALS and not (stop and i == 8):
                done.add(ARRIVALS[i])
            rows = list(state["completed"].values())
            arrivals = {key: (*visit(r["occurrence"]["scope"]), r["occurrence"]["step"])
                        for key, r in state["completed"].items() if r["receipt"]}
            require(sorted(arrivals.values()) == sorted(done), "contributions")
            visits = {("A", 1), ("B", 1)}
            if i >= 7 and not stop:
                visits.add(("A", 2))
            joined = {v for v in visits if all((*v, arm) in done for arm in ARMS)}
            joins = [visit(r["occurrence"]["scope"]) for r in rows
                     if r["occurrence"]["step"] == "together"]
            require(sorted(joins) == sorted(joined), "joins")
            open_arms = {(*v, arm) for v in visits for arm in ARMS} - done
            parents = [s for s in state["scopes"] if s["at"] == "together"]
            credited = [(*visit(s["path"]), arm, key) for s in parents
                        for arm, proof in s["private"].items() if arm in ARMS for key in proof[""]]
            outstanding = [(*arrival, key) for key, arrival in arrivals.items()
                           if arrival[:2] not in joined]
            require(sorted(credited) == sorted(outstanding), "credited contributions")
            waiting = [(*visit(s["path"]), edge) for s in parents for edge in s["waiting"]["branches"]]
            require(sorted(waiting) == sorted((m, n, ARMS[a]) for m, n, a in open_arms),
                    "open arms")
            pending = [(*visit(r["occurrence"]["scope"]), r["occurrence"]["step"])
                       for r in state["pending"].values()]
            require(sorted(pending) == sorted(open_arms), "pending reads")
            require(sorted(step["issued"]) == sorted(set(state["pending"]) - issued),
                    "issued reads")
            issued.update(step["issued"])

            finished = not stop and i == 9
            stopped = stop and i >= 7
            require(state["stopping"] is stopped, "stop")
            require(state["progress"].get("end") == ("reviewed" if finished else None), "end")
            due = state["deadline"]
            if stopped or finished:
                due = None
            elif 4 <= i < 7:
                due = DUE
            require(step["next"] == {"more": False, "due": due}, "next wake")
            if not stopped:
                waiting_for = {s["path"][0]["key"]: s["waiting"]["pass"]["due"]
                               for s in state["scopes"] if s["at"] == "reassess"
                               and s["waiting"]["pass"]["due"] is not None}
                timers = {"A": DUE} if 4 <= i < 7 else {}
                if stop and i >= 5:
                    timers["B"] = DUE + 1
                require(waiting_for == timers, "queued repeats")
            if finished:
                collected = [r["output"] for r in rows if r["occurrence"]["step"] == "survey"]
                require(collected == [{"count": 2, "results": [
                    {"outcome": "limit_reached"}, {"outcome": "clear"}]}], "membership order")
                continue
            items = state["scopes"][0]["waiting"]["items"]
            require(items["keys"] == (["A", "B", "C"] if stop else ["A", "B"]) and
                    items["next"] == items["slots"] == 2, "occupied slots")
            returned = {key: value["output"]["outcome"] for key, value in items["results"].items()}
            require(returned == ({"B": "clear"} if not stop and i >= 5 else {}), "item return")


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

    def test_intact_replies_cannot_be_credited_to_a_sibling(self):
        damaged = copy.deepcopy(self.restarted)
        scopes = damaged["cases"][0]["checkpoints"][2]["state"]["scopes"]
        first, second = [next(iter(row["private"].values())) for row in scopes
                         if row["at"] == "together"]
        first[""], second[""] = second[""], first[""]
        with self.assertRaisesRegex(AssertionError, "boundary=2 credited contributions"):
            check_controls(damaged)

    def test_zero_free_slots_and_stop_suppress_new_work(self):
        for boundary in (6, 8):
            with self.subTest(boundary=boundary):
                damaged = copy.deepcopy(self.restarted)
                steps = damaged["cases"][1]["checkpoints"]
                steps[boundary]["issued"].append(steps[0]["issued"][0])
                with self.assertRaisesRegex(AssertionError, f"boundary={boundary} issued reads"):
                    check_controls(damaged)

    def test_wrong_intermediate_state_then_same_end(self):
        damaged = copy.deepcopy(self.restarted)
        checkpoints = damaged["cases"][0]["checkpoints"]
        checkpoints[1]["state"]["scopes"][0]["waiting"]["items"]["next"] -= 1
        self.assertEqual(checkpoints[-1]["state"]["progress"]["end"], "reviewed")
        with self.assertRaisesRegex(AssertionError, "boundary=1 occupied slots"):
            check_controls(damaged)
        self.check(self.reference, damaged, failure=r"boundary=1 .*checkpoints/1/state/")

    def test_changed_deadline_then_cleared(self):
        damaged = copy.deepcopy(self.restarted)
        checkpoints = damaged["cases"][0]["checkpoints"]
        checkpoints[4]["next"]["due"] += 1
        self.assertIsNone(checkpoints[-1]["next"]["due"])
        with self.assertRaisesRegex(AssertionError, "boundary=4 next wake"):
            check_controls(damaged)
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
