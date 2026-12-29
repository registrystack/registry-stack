# SPDX-License-Identifier: Apache-2.0
"""Planning is safe to repeat even when there is a live owner."""

import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import deployment as deploy
import qualify


class InstallationTests(unittest.TestCase):
    def test_qualification_distinguishes_invalid_arguments_from_refused_inputs(self):
        for argument_error, reason, status in (
            (True, "expected service.yaml", 2),
            (False, "product is not declared or selected", 1),
        ):
            with self.subTest(reason=reason), patch.object(qualify.subprocess, "run") as run:
                result = run.return_value
                result.stderr = f"registry-compact stopped: {reason}".encode()
                result.returncode = status
                qualify.expect_refusal(["registry-compact"], reason, usage=argument_error)
                result.returncode = 1 if argument_error else 2
                with self.assertRaisesRegex(RuntimeError, "missing expected refusal"):
                    qualify.expect_refusal(["registry-compact"], reason, usage=argument_error)

    def test_native_casework_must_acknowledge_shutdown(self):
        process = Mock(args=[Path("/bin/casework")])
        process.poll.return_value = None
        process.wait.return_value = -signal.SIGTERM
        with self.assertRaisesRegex(deploy.Refused, "unclean shutdown of casework"):
            with deploy.children([]) as children:
                children["casework"] = process
        process.terminate.assert_called_once_with()

    def test_a_child_gets_longer_than_the_slowest_member_before_it_is_killed(self):
        process, clock = self.never_stops()
        with patch("deployment.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(deploy.Refused, "unclean shutdown of breg"):
                with deploy.children([]) as children:
                    children["breg"] = process
        # The host adds its own margin to BReg's longest configurable grace.
        self.assertGreater(deploy.STOP_SECONDS, 300 + 30)
        self.assertAlmostEqual(clock[0], deploy.STOP_SECONDS, delta=1)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()

    def never_stops(self):
        clock = [0.0]

        def wait(timeout=None):
            if timeout is None:
                return -signal.SIGKILL
            clock[0] += timeout
            raise subprocess.TimeoutExpired("compact", timeout)

        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = wait
        return process, clock

    def test_a_second_stop_request_reaches_the_children_and_ends_the_wait(self):
        for before, during in ((1, 2), (0, 1)):
            # A drain that a failed child began needs only one request.
            with self.subTest(before=before):
                process, clock = self.never_stops()
                stops = [None] * before
                wait = process.wait.side_effect

                def interrupted(timeout=None):
                    if clock[0] > 5 and len(stops) < during:
                        stops.append(None)
                    return wait(timeout)

                process.wait.side_effect = interrupted
                with patch("deployment.time.monotonic", side_effect=lambda: clock[0]):
                    with self.assertRaisesRegex(deploy.Refused, "unclean shutdown"):
                        with deploy.children(stops) as children:
                            children["breg"] = process
                self.assertEqual(process.terminate.call_count, 2)
                self.assertLess(clock[0], 5 + deploy.HURRIED_STOP_SECONDS + 1)
                process.kill.assert_called_once_with()

    def test_the_host_reports_every_line_of_its_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            host = Path(folder) / "registry-compact"
            for lines, expected in (
                (
                    "registry-compact stopped: casework: refused\n  next: caf\u00e9\n",
                    "^casework: refused\n  next: caf\u00e9$",
                ),
                ("thread main panicked at private.rs\n", "^runtime inspection failed$"),
            ):
                host.write_text(f"#!/bin/sh\ncat >&2 <<'END'\n{lines}END\nexit 1\n")
                host.chmod(0o700)
                with self.assertRaisesRegex(deploy.Refused, expected):
                    deploy.inspect(Path(folder), Path("/service.yaml"), {})

    def test_all_products_share_a_process_unless_another_layout_is_named(self):
        required = ["deployment.py", "plan", "--development", "/service.yaml"]
        required += ["--binaries", "/bin", "--runtime", "breg", "/breg.yaml"]
        for named, layout in (([], "compact"), (["--layout", "isolated"], "isolated")):
            with (
                self.subTest(named=named),
                patch("sys.argv", required + named),
                patch("deployment.os.umask"),
                patch("deployment.runtimes"),
                patch("deployment.print", create=True),
                patch("deployment.prepare", return_value=({}, {})) as prepare,
            ):
                deploy.main()
                self.assertEqual(prepare.call_args.args[0].layout, layout)
        products = ["breg", "casework", "notifications", "evidence"]
        self.assertEqual(deploy.groups(products, "compact"), [tuple(sorted(products))])
        self.assertEqual(
            deploy.groups(products, "isolated"),
            [("breg", "casework", "notifications"), ("evidence",)],
        )

    def test_assign_once_and_keep_evidence_separate(self):
        products = ["evidence", "casework", "breg"]
        for layout in ("standalone", "split", "isolated", "compact"):
            with self.subTest(layout=layout):
                tasks = deploy.groups(products, layout)
                self.assertEqual(
                    sorted(x for group in tasks for x in group), sorted(products)
                )
                if layout != "compact":
                    self.assertIn(("evidence",), tasks)
                if layout in ("standalone", "split"):
                    self.assertEqual(len(tasks), 3)
                self.assertEqual(tasks, deploy.groups(reversed(products), layout))
                self.assertEqual([("evidence",)], deploy.groups(["evidence"], layout))
        for bad in (["breg", "breg"], []):
            with self.assertRaises(deploy.Refused):
                deploy.groups(bad, "split")

    def test_no_duplicate_or_symlink_can_redirect_an_input(self):
        with tempfile.TemporaryDirectory() as td:
            original = Path(td).resolve() / "original"
            original.write_bytes(b"ok")
            alias = original.with_name("alias")
            alias.symlink_to(original)
            for mapping in [
                [("breg", original), ("breg", original)],
                [("breg", alias)],
                [("breg", Path("relative"))],
                [("breg", original), ("notifications", original)],
            ]:
                with self.subTest(mapping=mapping), self.assertRaises(deploy.Refused):
                    deploy.runtimes(mapping)

    def test_lock_covers_aliases_and_releases_after_a_refused_handover(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td).resolve()
            first = folder / "first"
            first.write_bytes(b"private")
            alias = folder / "alias"
            os.link(first, alias)
            second = folder / "second"
            second.touch()
            with deploy.ownership([first]) as held:
                self.assertEqual(len(held), 1)
                with self.assertRaisesRegex(deploy.Refused, "owner"):
                    with deploy.ownership([second, alias]):
                        self.fail("two owners")
                with deploy.ownership([second]):
                    pass
            with deploy.ownership([first, second]):
                pass
            self.assertEqual(first.read_bytes(), b"private")

    def test_no_product_inherits_other_credentials_or_posture_overrides(self):
        with patch.dict(
            os.environ, {"DB_PASSWORD": "fixture", "NODE_OPTIONS": "fixture"}
        ):
            self.assertNotIn("DB_PASSWORD", deploy.child_env())
            self.assertNotIn("NODE_OPTIONS", deploy.child_env())
        with patch.dict(os.environ, {"REGISTRY_STACK_POSTURE": "production"}):
            with self.assertRaisesRegex(deploy.Refused, "posture"):
                deploy.child_env()

    def test_unit_receives_only_its_own_runtime(self):
        files = {"breg": Path("/private/breg"), "evidence": Path("/private/evidence")}
        for layout in ("standalone", "split"):
            actual = deploy.command(
                Path("/bin"), Path("/service.yaml"), files, layout, ("breg",)
            )
            self.assertIn(files["breg"], actual)
            self.assertNotIn(files["evidence"], actual)
            self.assertNotIn("evidence", actual)

    def test_refuses_a_service_needing_a_separate_functions_host(self):
        with tempfile.TemporaryDirectory() as td:
            service = Path(td) / "service.yaml"
            service.touch()
            args = Mock(binaries=service.parent, development=service)
            with patch.object(deploy, "inspect", return_value={"functions": ["example"]}):
                with self.assertRaisesRegex(deploy.Refused, "product services only"):
                    deploy.prepare(args, {})

    def test_changes_require_a_new_review(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host"
            path.write_bytes(b"first")
            plan = {"app": deploy.file_digest(path), "layout": "split"}
            self.assertEqual(
                deploy.digest(plan), deploy.digest(dict(reversed(plan.items())))
            )
            path.write_bytes(b"next")
            self.assertNotEqual(
                deploy.digest(plan),
                deploy.digest({**plan, "app": deploy.file_digest(path)}),
            )
            self.assertNotEqual(
                deploy.digest(plan), deploy.digest({**plan, "layout": "isolated"})
            )
