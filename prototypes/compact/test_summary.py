# SPDX-License-Identifier: Apache-2.0
import unittest
import summary

PLAN = {
    "planned_layouts": ["split", "compact"],
    "planned_pairs": 1,
    "worker_policy": "budget",
    "worker_count": 10,
}


class Pairs(unittest.TestCase):
    def test_paired_change_is_robust_to_order_and_speed_shifts(self):
        trials = [
            {
                **PLAN,
                "planned_pairs": 3,
                "pair": p,
                "layout": layout,
                "requests": 100,
                "metric": value,
            }
            for p, layout, value in [
                (1, "compact", 8),
                (1, "split", 10),
                (2, "split", 50),
                (2, "compact", 45),
                (3, "split", 40),
                (3, "compact", 20),
            ]
        ]
        pairs = summary.index(trials)
        self.assertAlmostEqual(
            summary.percent_changes(pairs, "split", "compact", lambda r: r["metric"])[
                1
            ],
            -20,
        )

    def test_missing_or_mismatched_trials_are_refused(self):
        a = {**PLAN, "pair": 1, "layout": "split", "requests": 100}
        b = dict(a, layout="compact")
        for rows in [
            [a, a, b],
            [a, b, dict(a, pair=2)],
            [a, dict(b, requests=50)],
            [a, dict(b, clients=1)],
            [a, dict(b, posture="production")],
            [dict(a, planned_pairs=2), dict(b, planned_pairs=2)],
            [a],
            [a, dict(b, worker_policy="default")],
            [a, dict(b, worker_count=5)],
            [a, dict(b, evidence_clients=2)],
        ]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                summary.index(rows)

    def test_after_load_is_never_substituted_for_missing_samples(self):
        with self.assertRaisesRegex(ValueError, "samples"):
            summary.measures()["memory MiB"](
                {"memory_bytes": [], "after": {"memory": 10}}
            )
