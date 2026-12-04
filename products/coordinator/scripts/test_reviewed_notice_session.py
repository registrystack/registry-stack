# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the reviewed-notice tutorial session owner."""

import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile
from types import SimpleNamespace
import unittest.mock


REPO = Path(__file__).resolve().parents[3]
SESSION_SOURCE = REPO / "products/coordinator/examples/reviewed-notice/session.py"
INVOCATION = "a" * 32


def load_session():
    spec = importlib.util.spec_from_file_location("reviewed_notice_session", SESSION_SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def current_journal(session, root, **fields):
    with session.supervisor_lock(root, INVOCATION, create=True):
        pass
    state = {"invocationId": INVOCATION, "supervisorPid": 99, **fields}
    session.write_private(root / session.STATE, state)
    return state


class ReviewedNoticeSessionStartupTests(unittest.TestCase):
    def test_start_passes_a_private_supervisor_log_to_the_child(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "session"
            root.mkdir(mode=0o755)
            args = session.parser().parse_args(["start", "--session-dir", str(root)])
            child = unittest.mock.Mock()

            def spawn(_command, *, stdout, stderr, **_kwargs):
                self.assertIs(stdout, stderr)
                self.assertEqual(stat.S_IMODE(os.fstat(stdout.fileno()).st_mode), 0o600)
                return child

            def poll():
                session.update_state(root / session.STATE, status="ready")

            child.poll.side_effect = poll
            previous_umask = os.umask(0o022)
            try:
                with unittest.mock.patch.object(session.subprocess, "Popen", side_effect=spawn), \
                        unittest.mock.patch("builtins.print"):
                    session.start(args)
            finally:
                os.umask(previous_umask)
            self.assertEqual(stat.S_IMODE((root / "supervisor.log").stat().st_mode), 0o600)

    def test_competing_start_cannot_claim_the_same_session(self):
        session = load_session()
        for precreated in (False, True):
            with self.subTest(precreated=precreated), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "session"
                if precreated:
                    root.mkdir()
                args = session.parser().parse_args(["start", "--session-dir", str(root)])
                state_path = root / session.STATE
                write_private = session.write_private
                child = unittest.mock.Mock()

                def write_starting(path, state):
                    if write.call_count == 1:
                        # The second launcher arrives after preflight and before the journal.
                        with self.assertRaisesRegex(SystemExit, "a reviewed-notice start is already in progress"):
                            session.start(args)
                        self.assertFalse(state_path.exists())
                        launch.assert_not_called()
                    write_private(path, state)

                def spawn(*_args, **_kwargs):
                    state = state_path.read_bytes()
                    with self.assertRaisesRegex(SystemExit, "a reviewed-notice start is already in progress"):
                        session.start(args)
                    self.assertEqual(state_path.read_bytes(), state)
                    return child

                def poll():
                    session.update_state(state_path, status="ready")

                child.poll.side_effect = poll
                with unittest.mock.patch.object(session, "write_private", side_effect=write_starting) as write, \
                        unittest.mock.patch.object(session.subprocess, "Popen", side_effect=spawn) as launch, \
                        unittest.mock.patch("builtins.print") as output:
                    session.start(args)

                launch.assert_called_once()
                output.assert_called_once()
                state = session.read_state(root)
                command = launch.call_args.args[0]
                self.assertEqual(state["invocationId"], command[command.index("--invocation") + 1])
                self.assertEqual(state["status"], "ready")

    def test_start_reports_cleanup_after_supervisor_exit_or_at_the_deadline(self):
        session = load_session()
        tutorial_fields = {
            "workflow": "reviewed-notice", "runId": "synthetic-run", "coordinatorRestarts": 0,
            "coordinatorApi": "http://127.0.0.1:8001", "caseworkApi": "http://127.0.0.1:8002",
            "mailpit": "http://127.0.0.1:8003", "staffHeaderFile": "synthetic-staff.headers",
            "coordinatorHeaderFile": "synthetic-coordinator.headers",
        }
        cases = (
            ("settled complete", [
                ("failed", "pending", None), ("failed", "complete", None), ("failed", "complete", 1),
            ],
             r"session failed\. Cleanup completed"),
            ("settled failed", [("failed", "pending", None), ("failed", "failed", 1)],
             r"session failed\. Cleanup is incomplete"),
            ("exited pending", [("failed", "pending", 1)],
             r"session failed\. Cleanup is unconfirmed"),
            ("exited with stale ready", [("ready", "pending", 1)],
             r"session failed\. Cleanup is unconfirmed"),
            ("cleanup settled at deadline", [("failed", "pending", None)] * 3 + [("failed", "failed", 1)],
             r"session failed\. Cleanup is incomplete"),
            ("cleanup pending at deadline", [("failed", "pending", None)] * 4,
             r"did not become ready within 2 seconds\. Cleanup is unconfirmed"),
            ("startup pending at deadline", [("starting", "pending", None)] * 4,
             r"did not become ready within 2 seconds\. Cleanup is unconfirmed"),
            ("ready", [("ready", "pending", None)], None),
        )
        for name, observations, error in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "session"
                args = SimpleNamespace(session_dir=root, bin_dir=root, messaging_image=None,
                                       released_clients=False, start_timeout=2)
                states = iter(observations)

                def poll():
                    status, cleanup, returncode = next(states)
                    session.update_state(root / session.STATE, status=status, cleanupStatus=cleanup,
                                         error="synthetic startup diagnostic", **tutorial_fields)
                    return returncode

                child = unittest.mock.Mock()
                child.poll.side_effect = poll
                with unittest.mock.patch.object(session.subprocess, "Popen", return_value=child), \
                        unittest.mock.patch.object(session.time, "monotonic", side_effect=[0, 0, 0.5, 1.5, 2]), \
                        unittest.mock.patch.object(session.time, "sleep"), \
                        unittest.mock.patch("builtins.print") as output:
                    if error:
                        with self.assertRaisesRegex(SystemExit, error):
                            session.start(args)
                        output.assert_not_called()
                    else:
                        session.start(args)
                        output.assert_called_once()
                        report = json.loads(output.call_args.args[0])
                        self.assertFalse("error" in report, "start exposed a private diagnostic")
                        self.assertEqual(report, {"status": "ready", "cleanupStatus": "pending", **tutorial_fields})
                self.assertEqual(child.poll.call_count, len(observations))
                self.assertEqual(session.read_state(root)["cleanupStatus"], observations[-1][1])
                self.assertEqual(session.read_state(root)["error"], "synthetic startup diagnostic")
                self.assertFalse((root / "control").exists())

    def test_status_and_restart_report_outcomes_with_private_diagnostics_kept_in_the_journal(self):
        session = load_session()
        diagnostics = {
            "error": "synthetic startup diagnostic",
            "cleanupError": "synthetic cleanup diagnostic",
            "futureDiagnostic": {"value": "synthetic journal addition"},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(session_dir=root, command_timeout=1)
            current_journal(session, root, status="failed", cleanupStatus="failed", **diagnostics)
            with unittest.mock.patch("builtins.print") as output:
                session.status(args)
            report = json.loads(output.call_args.args[0])
            self.assertFalse(diagnostics.keys() & report.keys(), "status exposed private journal fields")
            self.assertEqual(report, {"status": "failed", "cleanupStatus": "failed", "supervisorRunning": False})

            session.update_state(root / session.STATE, status="ready", cleanupStatus="pending")
            control = root / "control"

            def complete_restart(_delay):
                self.assertTrue((control / "restart.request").exists())
                session.update_state(root / session.STATE, coordinatorRestarts=1)
                (control / "restart.done").touch()

            with session.supervisor_lock(root, INVOCATION) as lock, \
                    unittest.mock.patch.object(session.time, "sleep", side_effect=complete_restart), \
                    unittest.mock.patch("builtins.print") as output:
                self.assertTrue(session.take_lock(lock))
                session.signal_command(args, "restart")
            report = json.loads(output.call_args.args[0])
            self.assertFalse(diagnostics.keys() & report.keys(), "restart exposed private journal fields")
            self.assertEqual(report, {
                "status": "ready", "cleanupStatus": "pending", "supervisorRunning": True, "coordinatorRestarts": 1,
            })
            state = session.read_state(root)
            self.assertEqual({key: state[key] for key in diagnostics}, diagnostics)

    def test_status_and_restart_preflight_refuse_an_unavailable_lock(self):
        session = load_session()
        commands = {
            "status": session.status,
            "start": session.start,
            "restart-coordinator": lambda args: session.signal_command(args, "restart"),
        }
        for name, command in commands.items():
            for lock_exists in (False, True):
                with self.subTest(command=name, lock_exists=lock_exists), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    state = {"invocationId": INVOCATION, "status": "stopped", "cleanupStatus": "complete"}
                    if lock_exists:
                        with session.supervisor_lock(root, INVOCATION, create=True):
                            pass
                    session.write_private(root / session.STATE, state)
                    args = SimpleNamespace(session_dir=root, messaging_image=None)
                    flock_failure = [None, OSError] if name == "start" else OSError
                    with unittest.mock.patch.object(session.fcntl, "flock", side_effect=flock_failure), \
                            unittest.mock.patch.object(session.subprocess, "Popen") as launch, \
                            unittest.mock.patch("builtins.print") as output:
                        with self.assertRaisesRegex(SystemExit, r"lock is unavailable\. Supervisor status is unconfirmed"):
                            command(args)
                    output.assert_not_called()
                    launch.assert_not_called()
                    self.assertEqual(session.read_state(root), state)
                    self.assertFalse((root / "control").exists())

    def test_pinned_messaging_tool_pulls_and_mounts_issuer_files_on_the_owned_engine(self):
        session = load_session()
        fixture = session.load_fixture()
        image = "ghcr.io/registrystack/messaging@sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "owned"
            journey = fixture.Journey.__new__(fixture.Journey)
            journey.root, journey.bin, journey.env, journey.invocation = root, root / "bin", {}, INVOCATION
            journey.bin.mkdir(parents=True)
            journey.pin_docker = unittest.mock.Mock()
            journey.docker = unittest.mock.Mock()

            session.messaging_image_tools(journey, image)

            journey.docker.assert_called_once_with("pull", "--platform", "linux/amd64", image)
            wrapper = journey.bin / "messagingctl"
            command = shlex.split(wrapper.read_text().splitlines()[-1])
            self.assertEqual(command[3:6], [
                "--run-image-tool", str(fixture.container_receipts(root, INVOCATION)), INVOCATION,
            ])
            self.assertEqual(command[-4:], ["--entrypoint", "/usr/local/bin/messagingctl", image, "$@"])
            self.assertIn(f"org.registrystack.invocation={INVOCATION}", command)
            mount = command[command.index("--mount") + 1]
            self.assertEqual(mount, f"type=bind,source={root},target={root}")
            scratch = Path(journey.env["TMPDIR"])
            self.assertEqual(scratch.parent, root)
            self.assertEqual(stat.S_IMODE(scratch.stat().st_mode), 0o700)

    def test_startup_passes_the_breg_owner_project_to_coordinator(self):
        session = load_session()
        fixture = unittest.mock.Mock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "breg"
            fixture.write_breg.return_value = owner
            fixture.free_ports.return_value = (18102, 18103)
            journey = fixture.Journey.return_value
            journey.root = root
            journey.bin = root / "bin"
            journey.dev_issuer_run = "0123456789abcdef0123456789abcdef"
            journey.casework_resource = "urn:test:casework"
            journey.env = {}
            journey.ports = {"breg": 18100, "issuer": 18101, "bregdb": 15432}
            journey.urls = {"breg": "http://127.0.0.1:18100"}
            journey.tls_database.side_effect = [("coordinator-test-db", None, "1" * 64),
                                                ("messaging-test-db", None, "2" * 64)]
            journey.start_breg.return_value = {"resource": "urn:test:breg"}
            journey.messaging_service.return_value = ("http://127.0.0.1:18104", root / "messaging.yaml")
            journey.export.return_value = {"resource": "urn:test:messaging"}
            journey.coordinator_service.side_effect = RuntimeError("stopped before starting Coordinator")
            args = SimpleNamespace(
                session_dir=root, bin_dir=journey.bin, released_clients=False, messaging_image=None,
                invocation=INVOCATION,
            )
            session.write_private(root / session.STATE, {"invocationId": INVOCATION, "status": "starting"})

            with unittest.mock.patch.object(session, "load_fixture", return_value=fixture), \
                    unittest.mock.patch.object(session.os, "umask"), \
                    unittest.mock.patch.object(session.secrets, "token_hex", return_value="synthetic"), \
                    unittest.mock.patch.dict(session.os.environ, {}, clear=True):
                with self.assertRaisesRegex(SystemExit, "session failed"):
                    session.serve(args)

            receiver = "http://127.0.0.1:18102/v1/review-completions"
            journey.start_dev_issuer.assert_called_once_with(owner, session.HERE, receiver)
            journey.review_casework.assert_called_once_with(
                owner, journey.casework_resource, 18103, receiver, root / "coordinator-review-secrets",
            )
            fixture.free_ports.assert_called_once_with(2)
            self.assertTrue(fixture.Journey.call_args.kwargs["use_dev_issuer"])
            journey.coordinator_service.assert_called_once()
            self.assertEqual(journey.coordinator_service.call_args.args[:2], (owner, "reviewed-notice"))
            state = session.read_state(root)
            self.assertEqual(state["error"], "RuntimeError: stopped before starting Coordinator")
            self.assertEqual(state["cleanupStatus"], "complete")


class ReviewedNoticeSessionCleanupTests(unittest.TestCase):
    def test_supervisor_reports_nonzero_and_preserves_state_on_uncertain_cleanup(self):
        session = load_session()
        fixture = unittest.mock.Mock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journey = fixture.Journey.return_value
            journey.bin = root / "owned/bin"
            journey.tls_database.side_effect = RuntimeError("synthetic startup interruption")
            journey.cleanup.side_effect = RuntimeError("issuer launch is unconfirmed")
            args = SimpleNamespace(session_dir=root, bin_dir=journey.bin, released_clients=False,
                                   messaging_image=None, invocation=INVOCATION)
            session.write_private(root / session.STATE, {"invocationId": INVOCATION, "status": "starting"})
            with unittest.mock.patch.object(session, "load_fixture", return_value=fixture), \
                    unittest.mock.patch.object(session.os, "umask"):
                with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                    session.serve(args)
            state = session.read_state(root)
            self.assertEqual(state["cleanupStatus"], "failed")
            self.assertIn("issuer launch is unconfirmed", state["cleanupError"])
            self.assertFalse((root / "control/stop.done").exists())

    def test_current_invocation_lock_controls_liveness_independent_of_stale_pid(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = current_journal(session, root)
            with session.supervisor_lock(root, INVOCATION) as acquired:
                self.assertTrue(session.take_lock(acquired))
                self.assertTrue(session.supervisor_running(root, state))
            self.assertFalse(session.supervisor_running(root, state))

    def test_historic_shared_container_name_never_reaches_docker(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = {"supervisorPid": 99, "ownedContainers": ["owned-mailpit"], "ownedRuns": [],
                     "cleanupStatus": "complete"}
            session.write_private(root / session.STATE, state)
            with unittest.mock.patch.object(session.subprocess, "run") as run:
                with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                    session.signal_command(SimpleNamespace(session_dir=root), "stop")
            run.assert_not_called()
            self.assertEqual(session.read_state(root)["cleanupStatus"], "failed")
            self.assertFalse((root / "control/stop.done").exists())

    def test_missing_supervisor_lock_refuses_all_cleanup_operations(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            session.write_private(root / session.STATE, {"invocationId": INVOCATION, "supervisorPid": 99})
            with unittest.mock.patch.object(session.subprocess, "run") as run:
                with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                    session.signal_command(SimpleNamespace(session_dir=root), "stop")
            run.assert_not_called()

    def test_finished_stop_is_repeatable_without_opening_the_launch_directory(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="stopped", cleanupStatus="complete")
            args = SimpleNamespace(session_dir=root)
            with unittest.mock.patch.object(session, "load_fixture") as load:
                session.signal_command(args, "stop")
                session.signal_command(args, "stop")
            load.assert_not_called()
            self.assertEqual(session.read_state(root)["cleanupStatus"], "complete")

    def test_stop_with_no_supervisor_preserves_pending_state_and_does_not_invoke_tools(self):
        session = load_session()
        for state in ("starting", "ready", "failed"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                current_journal(session, root, status=state, cleanupStatus="pending")
                owned = root / "owned"
                owned.mkdir()
                evidence = owned / "diagnostics"
                evidence.write_text("synthetic diagnostics")

                with unittest.mock.patch.object(session, "load_fixture") as load, \
                        unittest.mock.patch.object(session.subprocess, "run") as run:
                    with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                        session.signal_command(SimpleNamespace(session_dir=root), "stop")
                load.assert_not_called()
                run.assert_not_called()
                self.assertEqual(evidence.read_text(), "synthetic diagnostics")
                self.assertEqual(session.read_state(root)["cleanupStatus"], "failed")
                self.assertIn("without confirming cleanup", session.read_state(root)["cleanupError"])
                self.assertFalse((root / "control/stop.done").exists())

    def test_repeat_stop_preserves_the_supervisors_reported_failure(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="failed", cleanupStatus="failed",
                            cleanupError="synthetic unconfirmed tool completion")
            with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                session.signal_command(SimpleNamespace(session_dir=root), "stop")
            self.assertEqual(session.read_state(root)["cleanupError"], "synthetic unconfirmed tool completion")

    def test_stop_waits_for_the_live_supervisors_cleanup_result(self):
        session = load_session()
        for complete in (False, True):
            with self.subTest(complete=complete), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                current_journal(session, root, status="ready", cleanupStatus="pending")
                args = SimpleNamespace(session_dir=root, command_timeout=1)

                def supervisor():
                    self.assertTrue((root / "control/stop.request").exists())
                    if complete:
                        session.finish_cleanup(root, session.read_state(root), [])
                    return True

                with unittest.mock.patch.object(session, "take_lock", side_effect=[False, False, True]), \
                        unittest.mock.patch.object(session.time, "sleep", side_effect=lambda _: supervisor()):
                    if complete:
                        session.signal_command(args, "stop")
                    else:
                        with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                            session.signal_command(args, "stop")
                self.assertEqual(session.read_state(root)["cleanupStatus"], "complete" if complete else "failed")


if __name__ == "__main__":
    unittest.main()
