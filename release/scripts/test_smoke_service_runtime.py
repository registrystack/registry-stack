# SPDX-License-Identifier: Apache-2.0
"""Local assertions for the candidate's live runtime probe."""

from importlib import import_module
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
probe = import_module("smoke-service-runtime")
IMAGE = "sha256:" + "a" * 64


class RuntimeProbeTest(unittest.TestCase):
    def test_every_runtime_selector_has_one_live_probe(self):
        import service_tls_probe

        selectors = ["flow-host", "breg", *map(probe.runtime_name, probe.STARTERS), *service_tls_probe.EXAMPLES]
        self.assertCountEqual(selectors, probe.release_roster.SERVICE_PRODUCTS)
        self.assertTrue(set(probe.STARTERS) <= probe.PLATFORM["PRODUCTION_STARTERS"].keys())

    def test_evidence_starter_lists_definitions_without_prompts_or_source_requests(self):
        from projects import read

        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "service"
            shutil.copytree(probe.PLATFORM["EVIDENCE"], source)
            probe.prepare_starter(source, "evidence")
            plan = read(source / "dev.yaml")
            self.assertNotIn("askOnStart", plan)
            self.assertNotIn("sourceMocks", plan)
            [journey] = read(source / plan["journeyFile"])["journeys"]
            [step] = journey["steps"]
            self.assertEqual(step["as"], "caller")
            self.assertEqual((step["method"], step["path"]), ("GET", "/v1/evidence-definitions"))
            self.assertEqual(step["expect"], {"status": 200})

    def test_notifications_starter_only_uses_the_local_http_gateway(self):
        from projects import read

        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "service"
            shutil.copytree(probe.ROOT / "products/notifications/examples/starter", source)
            probe.prepare_starter(source, "notifications")
            model = read(source / "notifications.yaml")
            self.assertEqual(list(model["providers"]), ["sms-gateway"])
            self.assertEqual(list(model["senderProfiles"]), ["reminders-sms"])
            self.assertEqual(model["accessProfiles"]["case-notices"]["templates"], ["appointment-reminder-sms"])
            self.assertCountEqual([item["id"] for item in model["templates"]],
                                  [directory.name for directory in (source / "templates").iterdir()])

    def test_require_the_exact_local_image(self):
        for image in ("latest", "registry-service-runtime:v0.63", IMAGE[:20], "sha256:" + "0" * 64):
            with self.assertRaises(ValueError):
                probe.image_id(image)
        self.assertEqual(probe.image_id(IMAGE), IMAGE)

    def test_development_services_use_only_their_fixture_and_selected_environment(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            command = probe.container_command(
                IMAGE, root, "flow-host", "trial", {"DATABASE": "synthetic-value", "CA": "test-pem"}
            )
            self.assertEqual(command[-2:], [IMAGE, "flow-host"])
            self.assertIn("--pull=never", command)
            self.assertIn("--network=host", command)
            self.assertIn("--read-only", command)
            self.assertIn("--cap-drop=ALL", command)
            self.assertIn("--security-opt=no-new-privileges", command)
            self.assertEqual([arg for arg in command if arg.startswith("--env=")], ["--env=DATABASE", "--env=CA"])
            self.assertNotIn("synthetic-value", " ".join(command))
            self.assertEqual([arg for arg in command if arg.startswith("--mount=")],
                             [f"--mount=type=bind,src={root},dst={root}"])

    def test_missing_native_tools_fail_before_starting_any_fixture(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with self.assertRaisesRegex(ValueError, "caseworkctl"):
                probe.require_executable(root / "caseworkctl")
            binary = root / "caseworkctl"
            binary.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "caseworkctl"):
                probe.require_executable(binary)
            binary.chmod(0o755)
            probe.require_executable(binary)

    def test_runtime_ready_requires_live_container_and_graceful_exit(self):
        state = {"Running": True, "ExitCode": 0}
        probe.check_state("discovery", state, running=True)
        for running, code in ((True, 0), (False, 137), (False, 1)):
            with self.assertRaises(RuntimeError):
                probe.check_state("discovery", {"Running": running, "ExitCode": code}, running=False)
        probe.check_state("discovery", {"Running": False, "ExitCode": 0}, running=False)
