# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the reviewed-notice tutorial session owner."""

import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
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


def current_journal(session, root, *, runs=(), issuer=None, **fields):
    owned = root / "owned"
    fixture = session.load_fixture()
    owned.mkdir(exist_ok=True)
    fixture.initialize_launches(owned, INVOCATION)
    fixture.write_launches(owned, INVOCATION, {"workers": [], "runs": list(runs), "issuer": issuer})
    fixture.container_receipts(owned, INVOCATION).mkdir()
    with session.supervisor_lock(root, INVOCATION, create=True):
        pass
    state = {"invocationId": INVOCATION, "supervisorPid": 99, **fields}
    session.write_private(root / session.STATE, state)
    return state


class ReviewedNoticeSessionStartupTests(unittest.TestCase):
    def test_pinned_messaging_tool_can_exchange_issuer_files_inside_the_owned_mount(self):
        session = load_session()
        image = "ghcr.io/registrystack/messaging@sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "owned"
            journey = SimpleNamespace(root=root, bin=root / "bin", env={}, invocation=INVOCATION,
                                      docker_launch_options=lambda: [
                                          "--label", f"org.registrystack.invocation={INVOCATION}",
                                      ])
            journey.bin.mkdir(parents=True)

            session.messaging_image_tools(journey, image)

            wrapper = journey.bin / "messagingctl"
            command = shlex.split(wrapper.read_text().splitlines()[-1])
            self.assertEqual(command[:3], ["exec", str(journey.bin / "docker"), "run"])
            self.assertEqual(command[-4:], ["--entrypoint", "/usr/local/bin/messagingctl", image, "$@"])
            self.assertEqual(command[command.index("--cidfile") + 1], "$launch/id")
            self.assertIn(f"org.registrystack.invocation={INVOCATION}", command)
            self.assertEqual(command[command.index("--name") + 1],
                             f"coordinator-{INVOCATION}-${{launch##*/}}")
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

    def test_missing_supervisor_lock_refuses_all_recovery_operations(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            session.write_private(root / session.STATE, {"invocationId": INVOCATION, "supervisorPid": 99})
            with unittest.mock.patch.object(session, "retry_cleanup") as retry, \
                    unittest.mock.patch.object(session.os, "kill") as kill:
                with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                    session.signal_command(SimpleNamespace(session_dir=root), "stop")
            retry.assert_not_called()
            kill.assert_not_called()

    def test_dead_supervisor_requires_same_invocation_native_exit_receipts(self):
        session = load_session()
        fixture = session.load_fixture()
        invocation = INVOCATION
        for disposition in ("done", "pending", "lost receipt", "wrong invocation", "missing journal"):
            with self.subTest(disposition=disposition), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                owned = root / "owned"
                owned.mkdir()
                receipt_invocation = invocation if disposition != "wrong invocation" else "b" * 32
                if disposition != "missing journal":
                    fixture.initialize_launches(owned, receipt_invocation)
                    worker = "1" * 32
                    fixture.write_launches(owned, receipt_invocation, {"workers": [worker], "runs": [], "issuer": None})
                    if disposition != "lost receipt":
                        receipts = fixture.worker_receipts(owned, receipt_invocation)
                        suffix = "pending" if disposition == "pending" else "done"
                        (receipts / (worker + "." + suffix)).touch()
                fixture.container_receipts(owned, invocation).mkdir(parents=True)
                state = {"invocationId": invocation, "supervisorPid": 99, "ownedRuns": []}
                if disposition == "done":
                    session.retry_cleanup(root, state)
                    self.assertTrue((root / "control/stop.done").exists())
                else:
                    with unittest.mock.patch.object(session.subprocess, "run") as run:
                        with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                            session.retry_cleanup(root, state)
                        run.assert_not_called()
                    self.assertEqual(session.read_state(root)["cleanupStatus"], "failed")
                    self.assertFalse((root / "control/stop.done").exists())

    def test_dead_supervisor_recovers_with_the_frozen_breg_tools(self):
        session = load_session()
        fixture = session.load_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "owned/bin"
            bin_dir.mkdir(parents=True)
            install_root = root / "owned/rstack-install"
            install_root.mkdir()
            for name in ("rstack", "breg", "bregctl"):
                (bin_dir / name).touch(mode=0o700)
            issuer, managed = "1" * 32, "2" * 32
            worker = root / "owned/rstack-runs" / issuer
            fixture.private(worker / "worker.lock", "")
            current_journal(session, root, status="failed", cleanupStatus="failed",
                            ownedBinDir=str(bin_dir), runs=[managed], issuer={
                                "kind": "rstack", "id": issuer, "confirmed": True,
                                "lock": fixture.issuer_lock_identity((worker / "worker.lock").stat()),
                            })
            os.link(worker / "worker.lock", fixture.worker_receipts(root / "owned", INVOCATION) / "issuer.lock")
            args = SimpleNamespace(session_dir=root, command_timeout=1)
            codes = iter((1, 0, 1, 0, 0))

            def rstack(command, **kwargs):
                status = next(codes)
                if command[-2:] == [issuer, "--recover"]:
                    worker.rename(worker.with_name("stopped"))
                return subprocess.CompletedProcess(command, status)

            with unittest.mock.patch.dict(session.os.environ, {
                        "HOME": str(root / "test-home"),
                        "RSTACK_BREG_BIN": "/synthetic/other-breg",
                        "RSTACK_BREGCTL_BIN": "/synthetic/other-bregctl",
                    }, clear=True), \
                    unittest.mock.patch.object(session, "load_fixture", return_value=fixture), \
                    unittest.mock.patch.object(fixture, "delegated_docker_environment", side_effect=lambda *args: args[-1]), \
                    unittest.mock.patch.object(session.subprocess, "run", side_effect=rstack) as run:
                session.signal_command(args, "stop")

            expected_commands = [
                (issuer,), (issuer, "--recover"),
                (managed, "--clean"), (managed, "--recover"), (managed, "--clean"),
            ]
            self.assertEqual(run.call_count, len(expected_commands))
            for actual, options in zip(run.call_args_list, expected_commands, strict=True):
                self.assertEqual(actual.args, ([
                    str(bin_dir / "rstack"), "--format", "json", "--install-root", str(install_root),
                    "dev", "stop", *options,
                ],))
                self.assertEqual(actual.kwargs["timeout"], 120)
                self.assertTrue(actual.kwargs["capture_output"])
                environment = actual.kwargs["env"]
                self.assertEqual(environment["HOME"], str(root / "test-home"))
                self.assertEqual(environment["RSTACK_DEV_STATE_DIR"], str(root / "owned/rstack-runs"))
                self.assertEqual(environment["RSTACK_BREG_BIN"], str(bin_dir / "breg"))
                self.assertEqual(environment["RSTACK_BREGCTL_BIN"], str(bin_dir / "bregctl"))
            self.assertEqual(list(install_root.iterdir()), [])
            self.assertFalse((root / "test-home").exists())
            self.assertEqual(session.read_state(root)["cleanupStatus"], "complete")
            self.assertTrue((root / "control/stop.done").is_file())

    def test_run_cleanup_refuses_missing_or_unowned_executables(self):
        session = load_session()
        for problem in ("missing breg", "nonexecutable bregctl", "symlinked bregctl",
                        "directory rstack", "foreign bin", "symlinked bin"):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bin_dir = root / "owned/bin"
                bin_dir.parent.mkdir()
                tools = root / "other-bin" if problem in ("foreign bin", "symlinked bin") else bin_dir
                tools.mkdir()
                for name in ("rstack", "breg", "bregctl"):
                    executable = tools / name
                    if problem == f"missing {name}":
                        continue
                    if problem == f"directory {name}":
                        executable.mkdir()
                    elif problem == f"symlinked {name}":
                        target = root / "other-tool"
                        target.touch(mode=0o700)
                        executable.symlink_to(target)
                    else:
                        executable.touch(mode=0o600 if problem == f"nonexecutable {name}" else 0o700)
                if problem == "symlinked bin":
                    bin_dir.symlink_to(tools, target_is_directory=True)
                state = current_journal(session, root, ownedBinDir=str(tools if problem == "foreign bin" else bin_dir),
                                        runs=["2" * 32])

                with unittest.mock.patch.dict(session.os.environ, {}, clear=True), \
                        unittest.mock.patch.object(session.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
                    with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                        session.retry_cleanup(root, state)
                self.assertEqual(run.call_count, 0)
                retained = session.read_state(root)
                self.assertEqual(retained["cleanupStatus"], "failed")
                self.assertIn("owned", retained["cleanupError"])
                self.assertFalse((root / "control/stop.done").exists())

    def test_retry_refuses_an_install_root_with_a_generation_or_symlink(self):
        session = load_session()
        for symlink in (False, True):
            with self.subTest(symlink=symlink), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bin_dir = root / "owned/bin"
                bin_dir.mkdir(parents=True)
                for name in ("rstack", "breg", "bregctl"):
                    (bin_dir / name).touch(mode=0o700)
                install_root = root / "owned/rstack-install"
                if symlink:
                    other = root / "other-install"
                    other.mkdir()
                    install_root.symlink_to(other, target_is_directory=True)
                else:
                    install_root.mkdir()
                    (install_root / "current").touch()
                state = current_journal(session, root, ownedBinDir=str(bin_dir), runs=["2" * 32])

                with unittest.mock.patch.dict(session.os.environ, {}, clear=True), \
                        unittest.mock.patch.object(session.subprocess, "run") as run:
                    with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                        session.retry_cleanup(root, state)
                self.assertEqual(run.call_count, 0)
                self.assertIn("owned rstack install root", session.read_state(root)["cleanupError"])

    def test_dead_failed_session_retries_and_records_completed_cleanup(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="failed", cleanupStatus="failed")
            args = SimpleNamespace(session_dir=root, command_timeout=1)
            with unittest.mock.patch.object(session.os, "kill") as kill:
                session.signal_command(args, "stop")
            kill.assert_not_called()
            state = json.loads((root / session.STATE).read_text(encoding="utf-8"))
            self.assertEqual(state["cleanupStatus"], "complete")
            self.assertTrue((root / "control/stop.done").is_file())

    def test_stop_retries_cleanup_when_the_supervisor_dies_while_waiting(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_journal(session, root, status="failed", cleanupStatus="failed")
            args = SimpleNamespace(session_dir=root, command_timeout=1)
            with unittest.mock.patch.object(session, "take_lock", side_effect=[False, True]), \
                    unittest.mock.patch.object(session, "retry_cleanup") as retry:
                session.signal_command(args, "stop")
            retry.assert_called_once()
            self.assertEqual(retry.call_args.args[1]["cleanupStatus"], "failed")

    def test_retry_refuses_rstack_work_with_an_unconfirmed_launch(self):
        session = load_session()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = current_journal(session, root, status="failed", cleanupStatus="failed",
                                    runs=["2" * 32], issuer={"kind": "rstack", "confirmed": False})
            with unittest.mock.patch.dict(session.os.environ, {}, clear=True), \
                    unittest.mock.patch.object(session.subprocess, "run") as run:
                with self.assertRaises(SystemExit):
                    session.retry_cleanup(root, state)
            run.assert_not_called()
            retained = json.loads((root / session.STATE).read_text(encoding="utf-8"))
            self.assertEqual(retained["cleanupStatus"], "failed")
            self.assertEqual("issuer launch is unconfirmed", retained["cleanupError"])
            self.assertFalse((root / "control/stop.done").exists())

    def test_retry_refuses_all_teardown_when_the_issuer_exit_receipt_is_lost(self):
        session = load_session()
        fixture = session.load_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owned = root / "owned"
            bin_dir = owned / "bin"
            bin_dir.mkdir(parents=True)
            for name in ("rstack", "breg", "bregctl"):
                (bin_dir / name).touch(mode=0o700)
            (owned / "rstack-runs").mkdir()
            state = current_journal(session, root, ownedBinDir=str(bin_dir), runs=["2" * 32],
                                    issuer={"kind": "rstack", "id": "1" * 32, "confirmed": True, "lock": [1, 2]})
            with unittest.mock.patch.object(session, "load_fixture", return_value=fixture), \
                    unittest.mock.patch.object(fixture, "cleanup_containers") as docker, \
                    unittest.mock.patch.object(session.subprocess, "run") as run:
                with self.assertRaisesRegex(SystemExit, "cleanup is incomplete"):
                    session.retry_cleanup(root, state)
            run.assert_not_called()
            docker.assert_not_called()
            self.assertEqual(session.read_state(root)["cleanupStatus"], "failed")
            self.assertFalse((root / "control/stop.done").exists())


if __name__ == "__main__":
    unittest.main()
