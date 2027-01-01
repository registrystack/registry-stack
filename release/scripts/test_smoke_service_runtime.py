# SPDX-License-Identifier: Apache-2.0
"""Local assertions for the candidate's live runtime probe."""

from contextlib import contextmanager
from importlib import import_module
from importlib.util import find_spec
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
probe = import_module("smoke-service-runtime")
IMAGE = "sha256:" + "a" * 64
if find_spec("psycopg") is None:
    # The Flow helper imports the driver, and the probe opens no connection with it.
    sys.modules["psycopg"] = mock.MagicMock()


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

    def test_flow_probe_installs_the_maintained_submission_with_the_integration_helpers(self):
        # Only containers, databases and programs are stand-ins. The project,
        # installation and runtime files come from products/flow/integration.
        import hosted
        from projects import read

        calls, started = [], []
        digest, plan_digest = "sha256:" + "b" * 64, "sha256:" + "c" * 64

        @contextmanager
        def database(root, pg, *, test_clock=None):
            ca = root / "ca.pem"
            ca.write_text("test-pem")
            yield {"RSTACK_DEV_DATABASE_URL": "postgresql://127.0.0.1/trial", "RSTACK_DEV_DATABASE_CA": str(ca)}

        @contextmanager
        def owner(image, root, binaries, db, source, product):
            self.assertEqual(product, "breg")
            yield SimpleNamespace(source=source, run="trial")

        def program(command, *, env, **options):
            binary, *args = map(str, command)
            self.assertTrue(all(isinstance(value, str) for value in env.values()))
            calls.append((Path(binary).name, args))
            report = {"digest": digest} if args[0] == "build" else {"planDigest": plan_digest}
            return subprocess.CompletedProcess(command, 0, json.dumps(report).encode(), b"")

        @contextmanager
        def start(image, root, product, args, env, origin):
            started.append((product, args[-1], origin))
            installation, runtime = read(root / "installation.yaml"), read(root / "runtime.yaml")
            [hook] = installation["hooks"].values()
            self.assertEqual(hook["source"], "urn:registrystack:registry:conditional-documents:instance:dev-trial-breg")
            self.assertEqual(list(installation["providers"]), [hook["provider"]])
            references = [hook["hmacSha256KeyRef"], runtime["authentication"]["jwksSource"]["documentRef"],
                          *(item["contractRef"] for item in installation["providers"].values())]
            for reference in references:
                self.assertTrue(env[reference.removeprefix("secret:env/")])
            self.assertEqual(runtime["package"], {"root": str(root / "package"), "expectedDigest": digest})
            self.assertEqual("http://" + runtime["listener"]["bind"], origin)
            self.assertIn(runtime["clients"]["supervisor"]["role"], read(root / "service.yaml")["roles"])
            yield

        with (tempfile.TemporaryDirectory() as work,
              mock.patch.object(probe, "database", database), mock.patch.object(probe, "owner", owner),
              mock.patch.object(probe, "start", start),
              mock.patch.object(probe, "exchange", autospec=True) as exchange,
              mock.patch.object(hosted.subprocess, "run", side_effect=program)):
            probe.flow(IMAGE, Path(work), Path("/release/bin"), Path("/postgres/bin"))

        self.assertEqual([(name, args[0] if name == "flow" else args[6]) for name, args in calls],
                         [("flow", "build"), ("flow-host", "migrate"), ("flow-host", "plan"), ("flow-host", "apply")])
        self.assertEqual(Path(calls[0][1][1]), probe.ROOT / "products/flow" / hosted.PROJECTS["submission"])
        self.assertEqual(calls[-1][1][7:9], ["--approved-plan", plan_digest])
        [(product, action, origin)] = started
        self.assertEqual((product, action), ("flow-host", "serve"))
        exchange.assert_called_once_with(origin, "/v1/capabilities", expected=(401,))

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
