# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the reviewed-notice tutorial session owner."""

import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile
import threading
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
                        unittest.mock.patch.object(session, "pull_images"), \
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
                        unittest.mock.patch.object(session, "pull_images"), \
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
            ("cleanup completed with a live supervisor", [("failed", "pending", None), ("failed", "complete", None)],
             r"session failed\. Cleanup completed"),
            ("settled failed", [("failed", "pending", None), ("failed", "failed", 1)],
             r"session failed\. Cleanup is incomplete"),
            ("cleanup failed with a live supervisor", [("failed", "pending", None), ("failed", "failed", None)],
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
                        unittest.mock.patch.object(session, "pull_images"), \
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

    def test_pinned_messaging_tool_mounts_issuer_files_on_the_owned_engine_without_a_pull(self):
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
            journey.pull_policy = "never"

            session.messaging_image_tools(journey, image)

            journey.docker.assert_not_called()
            wrapper = journey.bin / "messagingctl"
            command = shlex.split(wrapper.read_text().splitlines()[-1])
            self.assertEqual(command[3:6], [
                "--run-image-tool", str(fixture.container_receipts(root, INVOCATION)), INVOCATION,
            ])
            self.assertEqual(command[-4:], ["--entrypoint", "/usr/local/bin/messagingctl", image, "$@"])
            self.assertEqual(command[command.index("--pull") + 1], "never")
            self.assertEqual(command[command.index("--platform") + 1], "linux/amd64")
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
            self.assertEqual(journey.pull_policy, "never")
            journey.coordinator_service.assert_called_once()
            self.assertEqual(journey.coordinator_service.call_args.args[:2], (owner, "reviewed-notice"))
            state = session.read_state(root)
            self.assertEqual(state["error"], "RuntimeError: stopped before starting Coordinator")
            self.assertEqual(state["cleanupStatus"], "complete")


class ReviewedNoticeSessionCleanupTests(unittest.TestCase):
    def test_live_supervisor_retries_failed_startup_and_normal_stop(self):
        session = load_session()
        for failed_start in (False, True):
            with self.subTest(failed_start=failed_start), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state_path = root / session.STATE
                current_journal(session, root, status="starting", cleanupStatus="pending")
                fixture = unittest.mock.Mock()
                fixture.free_ports.return_value = (18002, 18003)
                fixture.http.return_value = {"data": {"recordId": "synthetic-application"}}
                journey = fixture.Journey.return_value
                journey.root = root / "owned"
                journey.urls = {"breg": "http://127.0.0.1:18001"}
                journey.env = {}
                journey.tls_database.return_value = ("synthetic-db", None, None)
                if failed_start:
                    journey.tls_database.side_effect = RuntimeError("synthetic startup interruption")
                journey.messaging_service.return_value = ("http://127.0.0.1:18004", root / "messaging.yaml")
                journey.review_casework.return_value = "http://127.0.0.1:18002"
                journey.mailpit_url = "http://127.0.0.1:18005"
                journey.coordinator_service.return_value = (root / "runtime", "http://127.0.0.1:18003", object())
                journey.inspect.return_value = {"run": {
                    "step": "await-review", "workflow": "reviewed-notice", "workflowRevision": "synthetic",
                }}
                journey.token_file.return_value = {"headerFile": "synthetic.headers"}
                journey.start.return_value = "synthetic-run"
                journey.export.return_value = {"resource": "urn:test:messaging"}
                journey.cleanup.side_effect = [RuntimeError("synthetic cleanup diagnostic"), None]
                args = SimpleNamespace(session_dir=root, bin_dir=root / "bin", released_clients=False,
                                       messaging_image=None, invocation=INVOCATION, command_timeout=2)
                ready = threading.Event()
                failed = threading.Event()
                result = []
                write_private = session.write_private

                def observe_state(path, state):
                    write_private(path, state)
                    if path == state_path:
                        if state["status"] == "ready":
                            ready.set()
                        if state["cleanupStatus"] == "failed":
                            failed.set()

                def supervise():
                    with session.supervisor_lock(root, INVOCATION) as lock:
                        result.append(session.take_lock(lock))
                        try:
                            session.serve(args)
                        except BaseException as error:
                            result.append(error)

                with unittest.mock.patch.object(session, "load_fixture", return_value=fixture), \
                        unittest.mock.patch.object(session, "write_private", side_effect=observe_state), \
                        unittest.mock.patch.object(session.os, "umask"), \
                        unittest.mock.patch.dict(session.os.environ, {}, clear=True), \
                        unittest.mock.patch.object(session.subprocess, "Popen") as launch:
                    worker = threading.Thread(target=supervise, daemon=True)
                    worker.start()
                    try:
                        if failed_start:
                            self.assertTrue(failed.wait(2))
                        else:
                            self.assertTrue(ready.wait(2))
                            self.assertEqual(
                                journey.token_file.call_args_list,
                                [unittest.mock.call("staff"), unittest.mock.call("coordinator-operator")],
                            )
                            with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                                session.signal_command(args, "stop")
                        state = session.read_state(root)
                        self.assertEqual(state["cleanupStatus"], "failed")
                        self.assertIn("synthetic cleanup diagnostic", state["cleanupError"])
                        self.assertFalse((root / "control/stop.done").exists())
                        with unittest.mock.patch("builtins.print") as output:
                            session.status(args)
                        report = json.loads(output.call_args.args[0])
                        self.assertEqual(report["cleanupStatus"], "failed")
                        self.assertTrue(report["supervisorRunning"])
                        self.assertNotIn("cleanupError", report)
                        with self.assertRaisesRegex(SystemExit, "already runs"):
                            session.start(args)
                        for name in ("restart", "refresh"):
                            with self.assertRaisesRegex(SystemExit, "cleanup"):
                                session.signal_command(args, name)
                            self.assertFalse((root / f"control/{name}.request").exists())
                        journey.cleanup.assert_called_once_with(True)
                    finally:
                        if worker.is_alive():
                            session.signal_command(args, "stop")
                            worker.join(2)
                    self.assertFalse(worker.is_alive())
                    session.signal_command(args, "stop")
                self.assertEqual(result[0], True)
                if failed_start:
                    self.assertEqual(len(result), 2)
                    self.assertIsInstance(result[1], SystemExit)
                    self.assertIn("session failed", str(result[1]))
                else:
                    self.assertEqual(result, [True])
                state = session.read_state(root)
                self.assertEqual(state["status"], "failed" if failed_start else "stopped")
                self.assertEqual(state["cleanupStatus"], "complete")
                self.assertEqual(state["invocationId"], INVOCATION)
                self.assertNotIn("cleanupError", state)
                self.assertTrue((root / "control/stop.done").exists())
                self.assertEqual(journey.cleanup.call_args_list, [unittest.mock.call(True)] * 2)
                fixture.Journey.assert_called_once()
                journey.spawn.assert_not_called()
                launch.assert_not_called()

    def test_current_invocation_lock_controls_liveness_independent_of_stale_pid(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = current_journal(session, root)
            with session.supervisor_lock(root, INVOCATION) as acquired:
                self.assertTrue(session.take_lock(acquired))
                self.assertTrue(session.supervisor_running(root, state))
            self.assertFalse(session.supervisor_running(root, state))

    def test_retry_rechecks_launch_receipts_before_any_external_cleanup(self):
        session = load_session()
        fixture = session.load_fixture()
        for invalid in ("missing", "corrupt"):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                current_journal(session, root, status="failed", cleanupStatus="pending")
                journey = fixture.Journey.__new__(fixture.Journey)
                journey.root = root / "owned"
                journey.root.mkdir()
                journey.invocation = INVOCATION
                journey.children = {}
                journey.proxies = []
                journey.check_containers = unittest.mock.Mock()
                fixture.initialize_launches(journey.root, INVOCATION)
                journal = journey.root / f"launches-{INVOCATION}.json"
                saved = journal.with_suffix(".saved")
                journal.rename(saved)
                if invalid == "corrupt":
                    journal.write_text("synthetic invalid JSON")
                args = SimpleNamespace(session_dir=root, command_timeout=2)
                failed = threading.Event()
                write_private = session.write_private

                def observe_state(path, state):
                    write_private(path, state)
                    if path == root / session.STATE and state["cleanupStatus"] == "failed":
                        failed.set()

                def supervise():
                    with session.supervisor_lock(root, INVOCATION) as lock:
                        session.take_lock(lock)
                        session.cleanup_session(root, INVOCATION, journey, False)

                with unittest.mock.patch.object(session, "write_private", side_effect=observe_state):
                    worker = threading.Thread(target=supervise, daemon=True)
                    worker.start()
                    try:
                        self.assertTrue(failed.wait(2))
                        with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                            session.signal_command(args, "stop")
                        self.assertEqual(session.read_state(root)["cleanupStatus"], "failed")
                        self.assertFalse((root / "control/stop.done").exists())
                        journey.check_containers.assert_not_called()
                    finally:
                        saved.replace(journal)
                        session.signal_command(args, "stop")
                        worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(journey.check_containers.call_args_list, [
                    unittest.mock.call(verify_only=True), unittest.mock.call(),
                ])

    def test_stop_joins_running_cleanup_and_times_out_without_scheduling_a_retry(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="stopping", cleanupStatus="running", cleanupAttempt=1)
            request = root / "control/stop.request"
            original_ticket = {"invocationId": INVOCATION, "attempt": 1}
            session.write_private(request, original_ticket)
            args = SimpleNamespace(session_dir=root, command_timeout=0)

            with session.supervisor_lock(root, INVOCATION) as lock:
                self.assertTrue(session.take_lock(lock))
                with self.assertRaisesRegex(SystemExit, "cleanup is unconfirmed"):
                    session.signal_command(args, "stop")
                self.assertEqual(json.loads(request.read_text()), original_ticket)
                self.assertFalse((root / "control/stop.done").exists())

                args.command_timeout = 2

                def fail_attempt(_delay):
                    session.finish_cleanup(root, session.read_state(root), ["synthetic failure"])

                with unittest.mock.patch.object(session.time, "sleep", side_effect=fail_attempt):
                    with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                        session.signal_command(args, "stop")
                self.assertEqual(json.loads(request.read_text()), original_ticket)
                self.assertTrue(session.supervisor_running(root, session.read_state(root)))

    def test_completed_retry_does_not_acknowledge_the_previous_attempt(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="stopping", cleanupStatus="running", cleanupAttempt=1)
            args = SimpleNamespace(session_dir=root, command_timeout=2)

            def finish_retry(_delay):
                session.update_state(root / session.STATE, status="stopped", cleanupStatus="complete", cleanupAttempt=2)

            with session.supervisor_lock(root, INVOCATION) as lock:
                self.assertTrue(session.take_lock(lock))
                with unittest.mock.patch.object(session.time, "sleep", side_effect=finish_retry):
                    with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                        session.signal_command(args, "stop")
                session.signal_command(args, "stop")

    def test_stop_request_matches_its_invocation_and_attempt(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / "control/stop.request"
            session.write_private(request, {"invocationId": "b" * 32, "attempt": 2})
            self.assertFalse(session.stop_requested(root, INVOCATION, 2))
            session.write_private(request, {"invocationId": INVOCATION, "attempt": 1})
            self.assertFalse(session.stop_requested(root, INVOCATION, 2))
            session.write_private(request, {"invocationId": INVOCATION, "attempt": 2})
            self.assertTrue(session.stop_requested(root, INVOCATION, 2))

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

                def supervisor(_delay):
                    self.assertTrue((root / "control/stop.request").exists())
                    if complete:
                        session.finish_cleanup(root, session.read_state(root), [])
                    lock.close()

                with session.supervisor_lock(root, INVOCATION) as lock, \
                        unittest.mock.patch.object(session.time, "sleep", side_effect=supervisor):
                    self.assertTrue(session.take_lock(lock))
                    if complete:
                        session.signal_command(args, "stop")
                    else:
                        with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                            session.signal_command(args, "stop")
                self.assertEqual(session.read_state(root)["cleanupStatus"], "complete" if complete else "failed")


if __name__ == "__main__":
    unittest.main()
