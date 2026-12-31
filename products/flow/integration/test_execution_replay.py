# SPDX-License-Identifier: Apache-2.0
"""CLI tests with original, synthetic traces. These are not writer captures."""

import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "execution_replay.py"
CORPUS = HERE / "replay" / "sample.json"


class ReplayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.expected = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.actual = deepcopy(self.expected)
        self.case = self.actual["cases"][1]
        self.steps = self.case["checkpoints"]

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", "-S", SCRIPT, *args],
                              cwd=self.root, capture_output=True, text=True, timeout=10, check=False)

    def check(self, path=None, *, both=False, restarts=False):
        left = self.root / "private-expected.json"
        right = self.root / "private-actual.json"
        left.write_text(json.dumps(self.actual if both else self.expected), encoding="utf-8")
        right.write_text(json.dumps(self.actual), encoding="utf-8")
        args = ["--restart-dir", self.root] if restarts else []
        result = self.run_cli(left, right, *args)
        self.assertEqual(result.returncode, 0 if path is None else 1, result.stderr)
        self.assertEqual(result.stdout, "")
        if path is None:
            self.assertEqual(result.stderr, "")
        else:
            self.assertRegex(result.stderr, r"^case=(?:-|\d+) boundary=(?:-|\d+) "
                                            r"occurrence=(?:-|\d+) path=/[\w/@-]*\n\Z")
            self.assertTrue(result.stderr.endswith(f"path={path}\n"), result.stderr)
        return result.stderr

    def test_sample_covers_current_format(self):
        for entries in ("required", "cases"):
            self.assertEqual({row["format"] for row in self.expected[entries]}, {"v1alpha2"})

    def test_open_wait(self):
        for document in self.expected, self.actual:
            document["cases"] = document["cases"][:1]
            document["required"] = document["required"][:1]
        self.check()

    def test_shifted_deadline_at_intermediate_boundary(self):
        self.steps[1]["next"]["deadline"] += 1
        diagnostic = self.check("/cases/1/checkpoints/1/next/deadline")
        self.assertTrue(diagnostic.startswith("case=1 boundary=1 occurrence=0 "))

    def test_writer_pin_and_first_difference(self):
        self.case["writer"] = "private-writer"
        self.steps[-1]["effects"][0]["receipt"] = "private-stale"
        self.check("/cases/1/writer")
        self.case["writer"] = self.expected["cases"][1]["writer"]
        self.check("/cases/1/checkpoints/2/effects/0/receipt")

    def test_exact_values_types_and_safe_dynamic_paths(self):
        for old, new in [(1, True), (0, 0.0), (1, "1"), (None, {}), ("é", "e\u0301"),
                         (["a", "b"], ["b", "a"])]:
            with self.subTest(old=old, new=new):
                self.expected["cases"][1]["checkpoints"][1]["state"]["private-name"] = old
                self.steps[1]["state"]["private-name"] = new
                suffix = "/0" if isinstance(old, list) else ""
                self.check("/cases/1/checkpoints/1/state/@1" + suffix)

    def test_extra_fields_and_timestamps(self):
        self.actual["private-ID/with\nlines"] = True
        self.check("/@2")
        self.expected.update({"private-ID/with\nlines": True})
        self.steps[1]["logicalTime"] += 1
        self.check("/cases/1/checkpoints/1/logicalTime")

    def test_missing_cases_and_mandatory_coverage(self):
        self.actual["cases"].pop()
        self.check("/cases/1")
        self.check("/required/1", both=True)
        self.actual["required"].pop()
        self.check("/required/1")
        self.actual["required"].clear()
        self.check("/required", both=True)

    def test_duplicate_case_and_duplicate_requirement(self):
        self.actual["cases"].append(deepcopy(self.case))
        self.check("/cases/2/id", both=True)
        self.actual["cases"].pop()
        self.actual["required"].append(deepcopy(self.actual["required"][1]))
        self.check("/required/2", both=True)

    def test_non_vacuous_and_well_typed(self):
        for field, bad in [("writer", ""), ("packageDigest", None), ("bindingDigest", 3),
                           ("checkpoints", [])]:
            with self.subTest(field=field):
                old = self.case[field]
                self.case[field] = bad
                self.check("/cases/1/" + field, both=True)
                self.case[field] = old
        for field, bad in [("boundary", False), ("logicalTime", 1000.0),
                           ("occurrence", 1), ("effects", {})]:
            with self.subTest(field=field):
                old = self.steps[0][field]
                self.steps[0][field] = bad
                self.check("/cases/1/checkpoints/0/" + field, both=True)
                self.steps[0][field] = old
        del self.steps[0]["next"]
        self.check("/cases/1/checkpoints/0/next", both=True)

    def test_equal_invalid_traces_still_fail(self):
        self.steps[1]["logicalTime"] -= 1
        self.check("/cases/1/checkpoints/1/logicalTime", both=True)
        del self.steps[1]
        self.check("/cases/1/checkpoints/1/boundary", both=True)

    def test_duplicate_effect_and_mutated_identity(self):
        effects = self.steps[1]["effects"]
        effects.append(deepcopy(effects[0]))
        self.check("/cases/1/checkpoints/1/effects/1/key", both=True)
        effects.pop()
        for field in ["occurrence", "requestDigest"]:
            with self.subTest(field=field):
                old = effects[0][field]
                effects[0][field] = "changed"
                self.check("/cases/1/checkpoints/1/effects/0/" + field, both=True)
                effects[0][field] = old
        del effects[0]["requestDigest"]
        self.check("/cases/1/checkpoints/1/effects/0/requestDigest", both=True)

    def test_spent_keys_stay_spent_across_gaps(self):
        self.steps[1]["effects"].clear()
        # Both confirmed effects and terminal dispositions spend the key,
        # even when the baseline itself tries to reuse it.
        for prior in ["completed", "spent", "confirmed", "committed", "closed", "prevented"]:
            self.steps[0]["effects"][0]["disposition"] = prior
            for reuse in ["reserved", "available", "dispatched"]:
                with self.subTest(prior=prior, reuse=reuse):
                    self.steps[2]["effects"][0]["disposition"] = reuse
                    self.check("/cases/1/checkpoints/2/effects/0/disposition", both=True)

    def test_unknown_claim_cannot_be_dropped_or_freed(self):
        self.steps[2]["effects"][0]["disposition"] = "unknown"
        self.check(both=True)
        self.steps[2]["effects"][0]["disposition"] = "available"
        self.check("/cases/1/checkpoints/2/effects/0/disposition", both=True)
        self.steps[2]["effects"].clear()
        self.check("/cases/1/checkpoints/2/effects", both=True)

    def test_strict_json_and_untrusted_diagnostics(self):
        good = CORPUS.read_bytes()
        for bad in [b'{"private-name":0,"private-\\u006eame":1}', b'{"x":NaN}',
                    b'{"x":Infinity}', b'{"x":-Infinity}', b'["\\ud800"]', b"\xff", good + b"{}"]:
            with self.subTest(bad=bad[:12]):
                source = self.root / "private-filename"
                source.write_bytes(bad)
                for pair in [(source, CORPUS), (CORPUS, source)]:
                    result = self.run_cli(*pair)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr, "case=- boundary=- occurrence=- path=/\n")
                    self.assertEqual(result.stdout, "")
        result = self.run_cli(CORPUS, CORPUS, "--private-option")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("private", result.stderr)

    def test_no_rounding_of_decimal_tokens(self):
        left = self.root / "left"
        right = self.root / "right"
        for file, value in [(left, "1.00000000000000001"), (right, "1.00000000000000002")]:
            file.write_text('{"extra":' + value + "," + json.dumps(self.expected)[1:],
                            encoding="utf-8")
        result = self.run_cli(left, right)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "case=- boundary=- occurrence=- path=/@0\n")

    def write_restarts(self):
        for index, case in enumerate(self.expected["cases"]):
            for split in range(len(case["checkpoints"])):
                suffix = dict(case, checkpoints=case["checkpoints"][split:])
                path = self.root / f"{index}-{split}.json"
                path.write_text(json.dumps(suffix), encoding="utf-8")

    def test_restart_coverage_includes_first_and_last(self):
        self.write_restarts()
        self.check(restarts=True)
        for index, split in [(0, 0), (1, 0), (1, 1), (1, 2)]:
            with self.subTest(index=index, split=split):
                (self.root / f"{index}-{split}.json").unlink()
                self.check(f"/restart/{split}/cases/{index}/checkpoints/{split}", restarts=True)
                self.write_restarts()

    def test_restart_suffix_includes_metadata_position_and_next_ticket(self):
        self.write_restarts()
        path = self.root / "1-1.json"
        suffix = json.loads(path.read_text(encoding="utf-8"))
        for field, changed in [("writer", "other"), ("checkpoints", suffix["checkpoints"][1:])]:
            with self.subTest(field=field):
                path.write_text(json.dumps(dict(suffix, **{field: changed})), encoding="utf-8")
                where = "writer" if field == "writer" else "checkpoints/1/boundary"
                self.check("/restart/1/cases/1/" + where, restarts=True)
        suffix["checkpoints"][1]["next"]["ticket"] = "private-ticket"
        path.write_text(json.dumps(suffix), encoding="utf-8")
        diagnostic = self.check("/restart/1/cases/1/checkpoints/2/next/ticket", restarts=True)
        self.assertTrue(diagnostic.startswith("case=1 boundary=2 occurrence=1 "))


if __name__ == "__main__":
    unittest.main()
