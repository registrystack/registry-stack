# SPDX-License-Identifier: Apache-2.0
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from bench import PRODUCTS, PreparedService
from deployment import STOP_SECONDS
import image_trial as trial


class ImageTrial(unittest.TestCase):
    def test_response_verification_failure_cannot_report_a_successful_trial(self):
        root = Path("/tmp/compact-demo")
        fixtures = PreparedService(
            root / "service.yaml",
            {name: Mock(config=root / name / "runtime.yaml") for name in PRODUCTS},
        )
        fixtures["evidence"].verify.side_effect = RuntimeError("synthetic refusal")
        with (
            patch.object(
                trial.bench, "environment", return_value=nullcontext((fixtures, None))
            ),
            patch.object(trial.bench, "probe", return_value=True),
            patch.object(trial, "closed"),
            patch("builtins.input", return_value="probe"),
            redirect_stdout(StringIO()) as output,
            self.assertRaisesRegex(RuntimeError, "synthetic refusal"),
        ):
            trial.inside(["compact"])
        for fixture in fixtures.values():
            fixture.request.assert_called_once()
            fixture.verify.assert_called_once()
        self.assertNotIn("verified", output.getvalue())
        self.assertNotIn("synthetic refusal", output.getvalue())

    def test_only_the_fixture_mounts_build_inputs_and_owns_the_database(self):
        source = Path("/example")
        command = trial.fixture_command(
            "private-fixture", "postgres", source, source / "python", "split"
        )
        self.assertIn("--network=none", command)
        self.assertIn("--pull=never", command)
        self.assertIn("--rm", command)
        self.assertIn("type=volume,dst=/var/lib/postgresql/data", command)
        self.assertIn("type=volume,dst=/tmp", command)
        self.assertTrue(all("readonly" in arg for arg in command if "type=bind" in arg))

    def test_every_layout_runs_only_the_image_entrypoint_in_the_private_network(self):
        root = Path("/tmp/compact-demo")
        fixtures = PreparedService(
            root / "service.yaml",
            {
                name: SimpleNamespace(config=root / name / "runtime.yaml")
                for name in PRODUCTS
            },
        )
        for layout, count in (("compact", 1), ("split", 5), ("isolated", 2)):
            commands = trial.commands(fixtures, layout)
            self.assertEqual(len(commands), count)
            selected = []
            for args in commands:
                command = trial.candidate_command(
                    "fixture", "inputs", "candidate", args
                )
                self.assertIn("--network=container:fixture", command)
                self.assertIn("--pull=never", command)
                self.assertIn("--read-only", command)
                self.assertIn("--cap-drop=ALL", command)
                self.assertIn("--security-opt=no-new-privileges", command)
                self.assertNotIn("--entrypoint", command)
                self.assertEqual(command.count("--mount"), 1)
                self.assertIn(
                    "type=volume,src=inputs,dst=/tmp/compact-demo,volume-subpath=compact-demo,volume-nocopy",
                    command,
                )
                self.assertEqual(command[command.index("candidate") + 1 :], args)
                for index, arg in enumerate(args):
                    if arg == "--runtime":
                        selected.append(args[index + 1])
            self.assertCountEqual(selected, PRODUCTS)

    def test_partial_start_stops_only_this_trials_started_containers(self):
        docker = Mock(side_effect=["first", RuntimeError("failed"), "first"])
        with (
            patch.object(trial, "docker", docker),
            self.assertRaisesRegex(RuntimeError, "failed"),
        ):
            with trial.candidates(
                "fixture",
                "inputs",
                "candidate",
                [
                    ["--development", "/tmp/compact-demo/service.yaml"],
                    ["--development", "/tmp/compact-demo/service.yaml"],
                ],
            ):
                self.fail("the second container failed to start")
        docker.assert_called_with(
            "stop", f"--time={STOP_SECONDS}", "first", timeout=STOP_SECONDS + 30
        )

    def test_refuses_mounts_outside_the_private_service_directory(self):
        for path in (
            "/tmp/service.yaml",
            "/tmp/compact-demo/../service.yaml",
            "/etc/service.yaml",
        ):
            with self.assertRaises(ValueError):
                trial.candidate_command(
                    "fixture", "inputs", "image", ["--development", path]
                )
