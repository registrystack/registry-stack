# SPDX-License-Identifier: Apache-2.0
import os
import sys
import time
import unittest
from pathlib import Path

from bench import PreparedService, launches, sample, percentile


class Layouts(unittest.TestCase):
    def test_prepared_service_equality_includes_declaration_and_functions(self):
        path = Path("/one/service.yaml")
        fixtures = {"breg": object()}
        service = PreparedService(path, fixtures)
        self.assertEqual(service, PreparedService(path, fixtures))
        self.assertNotEqual(
            service, PreparedService(Path("/two/service.yaml"), fixtures)
        )
        self.assertNotEqual(service, PreparedService(path, {}))
        self.assertNotEqual(
            service, PreparedService(path, fixtures, external_functions=True)
        )
        self.assertNotEqual(service, fixtures)

    def test_a_supervisor_is_not_killed_before_its_own_children(self):
        from unittest.mock import Mock, patch

        from bench import servers
        from deployment import STOP_SECONDS

        child = Mock()
        child.poll.return_value = None
        child.wait.return_value = 0
        with (
            patch("bench.subprocess.Popen", return_value=child),
            patch("bench.time.monotonic", return_value=100.0),
        ):
            with servers([["launcher"]], {}):
                pass
        self.assertGreater(child.wait.call_args.kwargs["timeout"], STOP_SECONDS)

    def test_excluded_listener_must_refuse_connections(self):
        from qualify import closed
        from types import SimpleNamespace
        from unittest.mock import patch

        fixture = SimpleNamespace(ready="http://127.0.0.1:9/ready")
        with patch("socket.create_connection") as connect:
            with self.assertRaisesRegex(RuntimeError, "listener"):
                closed({"unselected": fixture})
            connect.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                closed({"unselected": fixture})
            connect.side_effect = ConnectionRefusedError
            closed({"unselected": fixture})

    def test_only_samples_inside_workload_count(self):
        from bench import during

        self.assertEqual(during([(1, 8), (2, 7), (4, 6)], 1.5, 3), ([0.5], [7]))

    def test_extra_signing_work_is_separate_from_peer_latencies(self):
        from bench import exercise
        from unittest.mock import Mock

        evidence, register = Mock(), Mock()
        evidence.request.side_effect = lambda: time.sleep(0.001)
        primary, extra = exercise(
            {"0/breg": register, "0/evidence": evidence}, 8, 2, 200, 2
        )
        self.assertEqual(register.request.call_count, 8)
        self.assertGreater(extra, 0)
        self.assertEqual(evidence.request.call_count, 8 + extra)
        self.assertEqual(len(primary["0/evidence"]), 8)

    def test_each_copy_keeps_its_own_process_and_worker_allocation(self):
        from bench import deployment
        from types import SimpleNamespace

        copies = [
            PreparedService(
                Path(f"/fixture/{n}/service.yaml"),
                {
                    "breg": SimpleNamespace(config=Path(f"/fixture/{n}")),
                    "evidence": SimpleNamespace(config=Path(f"/fixture/e{n}")),
                },
            )
            for n in range(3)
        ]
        for layout, processes in (("compact", 3), ("split", 6)):
            commands, fixtures, counts = deployment(
                Path("/bin"), copies, layout, 10, None
            )
            self.assertEqual(len(commands), processes)
            self.assertEqual(len(fixtures), 6)
            self.assertEqual(sum(counts), 30)
            self.assertEqual(len(counts), processes)
            self.assertIn("/fixture/0", list(map(str, commands[0])))
            self.assertNotIn("/fixture/1", list(map(str, commands[0])))
            self.assertIn(Path("/fixture/0/service.yaml"), commands[0])

    def test_every_layout_uses_each_order_position_equally(self):
        from bench import order, LAYOUTS

        for count in (2, 3, 4):
            layouts = LAYOUTS[:count]
            positions = [order(layouts, pair) for pair in range(2 * count)]
            for group in zip(*positions, strict=True):
                self.assertEqual(sorted(group), sorted(layouts * 2))

    def test_offered_load_covers_every_product_once_per_cycle(self):
        from unittest.mock import Mock
        from bench import workload

        fixtures = {"a": Mock(), "b": Mock()}
        samples = workload(fixtures, 7, 3, rate=500)
        for name in fixtures:
            self.assertEqual(fixtures[name].request.call_count, 7)
            self.assertEqual(len(samples[name]), 7)

    def test_worker_budget_is_identical_across_layouts(self):
        from bench import allocations

        for members in [1, 2, 5]:
            budget = allocations(13, members)
            self.assertEqual(sum(budget), 13)
            self.assertEqual(len(budget), members)
            self.assertGreater(min(budget), 0)

    def test_same_config_per_member_across_all_layouts(self):
        from types import SimpleNamespace

        files = {
            p: Path("/fixtures") / p
            for p in ["breg", "casework", "coordinator", "messaging", "evidence"]
        }
        for layout, expected in (
            ("standalone", 5),
            ("split", 5),
            ("compact", 1),
            ("isolated", 2),
        ):
            service = Path("/fixtures/service.yaml")
            fixtures = PreparedService(
                service,
                {p: SimpleNamespace(config=file) for p, file in files.items()},
                external_functions=True,
            )
            commands = launches(Path("/bin"), fixtures, layout)
            self.assertEqual(len(commands), expected)
            for command in commands:
                if layout == "standalone":
                    self.assertNotIn(service, command)
                    self.assertNotIn("--external-functions", command)
                else:
                    self.assertEqual(
                        command[1:4], ["--development", service, "--external-functions"]
                    )
                    self.assertEqual("--only" in command, layout != "compact")
            for path in files.values():
                self.assertEqual(
                    sum(list(map(str, c)).count(str(path)) for c in commands), 1
                )
            if layout == "isolated":
                self.assertEqual(
                    len([c for c in commands if "evidence" in c and "breg" in c]), 0
                )

    def test_nearest_rank(self):
        self.assertEqual(percentile(list(reversed(range(1, 101))), 95), 95)

    def test_peer_latency_excludes_evidence_even_without_extra_clients(self):
        from bench import latencies

        foreground = {
            "0/breg": [1],
            "0/evidence": [99],
            "1/evidence": [100],
            "1/messaging": [2],
        }
        measured = latencies(foreground)
        self.assertEqual(measured["all"]["95"], 100)
        self.assertEqual(measured["peers"]["95"], 2)
        self.assertNotIn("peers", latencies({"0/breg": [1]}))
        self.assertNotIn("peers", latencies({"0/evidence": [1]}))

    def test_live_process_counters(self):
        before = sample(os.getpid())
        begin = time.process_time()
        while time.process_time() - begin < 0.08:
            pass
        after = sample(os.getpid())
        self.assertGreater(after["memory"], 0)
        if sys.platform.startswith("linux"):
            self.assertGreater(after["private"], 0)
            self.assertLessEqual(after["private"], after["memory"])
        self.assertGreater(after["threads"], 0)
        self.assertAlmostEqual(
            after["cpu"] - before["cpu"], time.process_time() - begin, delta=0.03
        )
