# SPDX-License-Identifier: Apache-2.0

import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch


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


class _StopBeforeLiveRun(Exception):
    pass


class PublicCheckAuthoringTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        self.export = self.root / "export"
        self.binaries = {"evidencectl": Path("/bin/evidencectl")}
        self.env = {"PATH": "/bin"}
        self._seed_project(self.project)

    @staticmethod
    def _seed_project(project: Path) -> None:
        project.mkdir(parents=True, exist_ok=True)
        composition.write(
            project / "evidence.yaml",
            {
                "derivations": {"extract-record-active": {}},
                "assertionDefinitions": {"extract-record-active": {}},
                "lookups": {"record-by-code-v1": {}},
                "sources": {"record-status": {}},
            },
        )

    @staticmethod
    def _expected_args(project: Path, export: Path, *, released_049: bool = False) -> list[tuple]:
        starter = composition.INPUTS / "offline-starter"
        if released_049:
            return [
                ("init", project, "--starter", starter, "--profile", "local"),
                ("source", "import", export, "--project", project),
            ]
        return [
            ("init", project, "--template-dir", starter, "--profile", "local"),
            ("source", "import", "--export", export, project),
        ]

    def _expected_calls(self, project: Path, export: Path, *, released_049: bool = False) -> list:
        return [
            call(self.binaries["evidencectl"], *args, environment=self.env)
            for args in self._expected_args(project, export, released_049=released_049)
        ]

    def _assert_shared_setup(self, project: Path) -> None:
        authored = composition.read(project / "evidence.yaml")
        self.assertIn("record-check", authored["derivations"])
        self.assertIn("record-check", authored["assertionDefinitions"])
        for name in ("functions", "fixtures", "schemas"):
            self.assertTrue((project / name).is_dir())

    def test_author_public_check_uses_current_grammar_by_default(self):
        with patch.object(composition, "run", return_value="") as runner:
            composition.author_public_check(self.project, self.export, self.binaries, self.env)
        self.assertEqual(runner.call_args_list, self._expected_calls(self.project, self.export))
        self._assert_shared_setup(self.project)

    def test_author_public_check_keeps_current_grammar_for_other_versions_and_runpy(self):
        with patch.object(composition, "run", return_value="") as runner:
            composition.author_public_check(
                self.project, self.export, self.binaries, self.env, evidencectl_version="0.60.0",
            )
        self.assertEqual(runner.call_args_list, self._expected_calls(self.project, self.export))
        self._assert_shared_setup(self.project)

        runpy_project = self.root / "runpy-project"
        self._seed_project(runpy_project)
        loaded = runpy.run_path(str(Path(__file__).with_name("verify-composition.py")))
        completed = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(subprocess, "run", return_value=completed) as proc:
            loaded["author_public_check"](runpy_project, self.export, self.binaries, self.env)
        self.assertEqual(
            [entry.args[0] for entry in proc.call_args_list],
            [
                [str(self.binaries["evidencectl"]), *map(str, args)]
                for args in self._expected_args(runpy_project, self.export)
            ],
        )
        self.assertEqual([entry.kwargs["env"] for entry in proc.call_args_list], [self.env, self.env])
        self._assert_shared_setup(runpy_project)

    def test_author_public_check_uses_released_049_grammar_only_for_049(self):
        with patch.object(composition, "run", return_value="") as runner:
            composition.author_public_check(
                self.project, self.export, self.binaries, self.env, evidencectl_version="0.49.0",
            )
        self.assertEqual(
            runner.call_args_list,
            self._expected_calls(self.project, self.export, released_049=True),
        )
        self._assert_shared_setup(self.project)
        with self.assertRaises(TypeError):
            composition.author_public_check(
                self.project, self.export, self.binaries, self.env, "0.49.0",
            )

    def test_verify_live_public_check_uses_checked_049_version_without_extra_process(self):
        workspace = self.root / "workspace"
        workspace.mkdir()
        project = workspace / "licence-evidence"
        exported = workspace / "licence-source"
        self._seed_project(project)
        public_check = self.root / "public-check"
        shutil.copytree(composition.PUBLIC_CHECK, public_check)
        pack_files = {
            "adapter-packs/registry-check/pack.yaml": (
                "sourceRoutes:\n  - evidence:\n      factsSchema:\n        path: schemas/facts.json\n"
            ).encode(),
            "adapter-packs/registry-check/schemas/facts.json": json.dumps(
                {"properties": {"check-code": {"type": "string"}, "status": {"type": "string"}}},
            ).encode(),
        }
        (public_check / "bregctl-v0.49.0.SHA256SUMS").write_text(
            "".join(
                f"{hashlib.sha256(content).hexdigest()}  {name}\n"
                for name, content in sorted(pack_files.items())
            ),
        )
        binaries = {
            name: Path(f"/release/v0.49.0/{name}")
            for name in ("breg", "bregctl", "evidence", "evidencectl", "rstack")
        }
        evidencectl_calls = []

        def fake_run(binary, *args, environment, refused=False):
            self.assertEqual(environment, self.env)
            if binary == binaries["evidencectl"]:
                evidencectl_calls.append(args)
            if args == ("--version",):
                return f"{binary.name} 0.49.0\n"
            if binary == binaries["bregctl"]:
                output = Path(args[args.index("--output") + 1])
                for rel_path, content in pack_files.items():
                    target = output / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content)
                return ""
            if binary == binaries["evidencectl"] and (args[:1] == ("init",) or args[:2] == ("source", "import")):
                return ""
            raise AssertionError(f"unexpected invocation: {binary} {args}")

        with patch.dict(composition.os.environ, self.env, clear=True), \
                patch.object(composition, "PUBLIC_CHECK", public_check), \
                patch.object(composition, "run", side_effect=fake_run), \
                patch.object(composition, "dev_workspace", side_effect=_StopBeforeLiveRun):
            with self.assertRaises(_StopBeforeLiveRun):
                composition.verify_live_public_check(workspace, binaries)

        self.assertEqual(
            evidencectl_calls,
            [("--version",), *self._expected_args(project, exported, released_049=True)],
        )
        self._assert_shared_setup(project)
        authored = composition.read(project / "evidence.yaml")
        self.assertNotIn("extract-record-active", authored["assertionDefinitions"])


if __name__ == "__main__":
    unittest.main()
