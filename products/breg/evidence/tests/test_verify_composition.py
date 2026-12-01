# SPDX-License-Identifier: Apache-2.0

import importlib.util
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "verify_composition", Path(__file__).with_name("verify-composition.py"),
)
composition = importlib.util.module_from_spec(spec)
spec.loader.exec_module(composition)


class DevelopmentStartupTest(unittest.TestCase):
    def test_slow_launch_gets_the_native_startup_window(self):
        argv = ["rstack", "dev", "start", "/fixture"]
        with patch.object(composition.subprocess, "Popen") as start:
            process = start.return_value.__enter__.return_value
            process.communicate.return_value = (b'{"status":"ready"}', b"")
            process.returncode = 0
            output, interrupted = composition.start_development(argv, {})
        self.assertIsNone(interrupted)
        self.assertEqual(output.stdout, b'{"status":"ready"}')
        self.assertGreater(process.communicate.call_args.kwargs["timeout"], 360)
        process.send_signal.assert_not_called()

    def test_timed_out_launch_can_return_a_ready_run_for_cleanup(self):
        argv = ["rstack", "dev", "start", "/fixture"]
        deadline = subprocess.TimeoutExpired(argv, 390)
        with patch.object(composition.subprocess, "Popen") as start:
            process = start.return_value.__enter__.return_value
            process.communicate.side_effect = [deadline, (b'{"status":"ready"}', b"")]
            process.returncode = 0
            output, interrupted = composition.start_development(argv, {})
        process.send_signal.assert_called_once_with(signal.SIGINT)
        process.kill.assert_not_called()
        self.assertIs(interrupted, deadline)
        self.assertEqual(output.returncode, 0)

    def test_stalled_cancellation_reports_uncertain_cleanup(self):
        argv = ["rstack", "dev", "start", "/fixture"]
        with patch.object(composition.subprocess, "Popen") as start:
            process = start.return_value.__enter__.return_value
            process.communicate.side_effect = [
                subprocess.TimeoutExpired(argv, 390),
                subprocess.TimeoutExpired(argv, 30),
            ]
            with self.assertRaises(composition.DevCleanupPending):
                composition.start_development(argv, {})
        process.send_signal.assert_called_once_with(signal.SIGINT)
        process.kill.assert_called_once()
        process.wait.assert_called_once()

    def test_ready_run_returned_after_timeout_is_stopped_before_the_error(self):
        argv = ["rstack", "dev", "start", "/fixture"]
        deadline = subprocess.TimeoutExpired(argv, 390)
        run = subprocess.CompletedProcess(
            argv, 0, b'{"status":"ready","run_id":"synthetic-run","database":{"mode":"managed"}}',
        )
        stopped = subprocess.CompletedProcess(argv, 0, b'{"status":"stopped"}')
        binaries = {name: Path(name) for name in ("rstack", "evidence", "evidencectl", "breg", "bregctl")}
        with patch.object(composition, "start_development", return_value=(run, deadline)), \
                patch.object(composition.subprocess, "run", return_value=stopped) as launcher:
            with self.assertRaises(subprocess.TimeoutExpired):
                with composition.managed_product(binaries, Path("/state"), Path("/fixture"), "breg"):
                    self.fail("the timed-out run must not execute a fixture")
        self.assertEqual(launcher.call_args.args[0][-3:], ["stop", "synthetic-run", "--clean"])

    def test_uncertain_cleanup_preserves_the_private_run_directory(self):
        with tempfile.TemporaryDirectory() as parent:
            with self.assertRaisesRegex(composition.DevCleanupPending, "Private recovery state"):
                with composition.dev_workspace(Path(parent)) as scratch:
                    raise composition.DevCleanupPending("launcher cancellation did not settle")
            self.assertTrue(scratch.is_dir())


if __name__ == "__main__":
    unittest.main()
