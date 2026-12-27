# SPDX-License-Identifier: Apache-2.0
"""Focused contract boundaries for the maintained native service journey."""
import contextlib
import fcntl
import importlib.util
import io
from itertools import product
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from urllib.error import HTTPError

import yaml
from unittest.mock import Mock, call, patch
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
DOCKER_COMMAND = ["/synthetic/docker", "--host", "unix:///synthetic/docker.sock"]
DOCKER_BINDING = {"program": DOCKER_COMMAND[0], "host": DOCKER_COMMAND[-1], "engine": "engine-a"}
PASSWORD_SETUP_OPTIONS = ("-c log_statement=none -c log_min_error_statement=panic "
                          "-c log_min_duration_statement=-1 -c log_min_duration_sample=-1 "
                          "-c log_transaction_sample_rate=0")
spec = importlib.util.spec_from_file_location("coordinator_native_journey", SCRIPTS / "test-real-services.py")
native = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(SCRIPTS))
try:
    spec.loader.exec_module(native)
finally:
    sys.path.pop(0)


class NativeFixtureContracts(unittest.TestCase):

    def test_http_refuses_a_response_larger_than_the_fixture_bound(self):
        # Valid JSON even at the extra byte, so parsing alone cannot enforce the bound.
        response = io.BytesIO(b"0" + b" " * 1_048_576)
        response.status = 200
        opener = Mock()
        opener.open.return_value = response
        with patch.object(native.urllib.request, "build_opener", return_value=opener), \
                patch.object(response, "read", wraps=response.read) as read:
            with self.assertRaisesRegex(AssertionError, "response exceeds fixture bound"):
                native.http("GET", "http://127.0.0.1:8001/ready")
        read.assert_called_once_with(1_048_577)

    def test_readiness_retries_a_503_then_accepts_a_200(self):
        url = "http://127.0.0.1:8001"
        opener = Mock()
        response = io.BytesIO(b"{}")
        response.status = 200
        unavailable = HTTPError(url + "/ready", 503, "Service Unavailable", {}, io.BytesIO(b""))
        opener.open.side_effect = [unavailable, response]
        child = Mock()
        child.poll.return_value = None
        journey = native.Journey.__new__(native.Journey)
        with patch.object(native.urllib.request, "build_opener", return_value=opener), \
                patch.object(native.time, "sleep") as sleep:
            journey.ready(child, url)
        self.assertEqual(opener.open.call_count, 2)
        sleep.assert_called_once_with(0.1)

    def test_dev_issuer_stages_authorities_and_completion_destination_before_reading_facts(self):
        project = native.REPO / "products/coordinator/examples/reviewed-notice"
        with tempfile.TemporaryDirectory() as directory:
            journey = native.Journey.__new__(native.Journey)
            journey.root = Path(directory)
            journey.bin = journey.root / "bin"
            journey.env = {}
            journey.urls = {"breg": "http://127.0.0.1:8123", "issuer": "http://127.0.0.1:8124"}
            journey.issuer_resource = "urn:example:bootstrap:breg"
            journey.casework_resource = native.CASEWORK_RESOURCE
            journey.use_dev_issuer = True
            owner = journey.root / "owner"
            owner.mkdir()
            (owner / "registry.yaml").write_text("{}\n")

            issuer_dir = journey.root / "dev-issuer"
            completion_url = "http://127.0.0.1:8126/v1/review-completions"

            def ctl_reply(binary, *args, **kwargs):
                if binary == "coordinatorctl":
                    self.assertEqual(args, ("explain", project))
                    return {"workflow": "reviewed-notice"}
                self.assertEqual((binary, *args[:2]), ("rstack", "dev", "issuer"))
                casework = args[2] / "casework"
                policy = json.loads((casework / "casework.yaml").read_text())
                completion = policy["trustedProducers"]["coordinator"]["completion"]
                runtime = json.loads((casework / "runtime.yaml").read_text())
                self.assertEqual(runtime["destinations"]["hooks"], {completion["destinationId"]: {
                    "url": completion_url,
                    "hmacSha256KeyRef": "secret:file/reviewed-notice-completion-key",
                }})
                self.assertFalse((journey.root / "coordinator-review-secrets").exists())
                service = json.loads((issuer_dir / "service.yaml").read_text())
                dev = json.loads((issuer_dir / "dev.yaml").read_text())
                sender = dev["people"]["case-system"]
                self.assertEqual(sender, {
                    "subject": "case-system", "client": "case-system", "roles": ["case-system"],
                })
                role = service["roles"][sender["roles"][0]]
                self.assertEqual(role["accessProfiles"]["messaging"], ["case-notices"])
                messaging = json.loads((issuer_dir / "messaging/messaging.yaml").read_text())
                profile = messaging["accessProfiles"]["case-notices"]
                self.assertIn(sender["client"], profile["requesterClients"])
                self.assertEqual(profile["actorKind"], role["actorKind"])
                self.assertEqual(profile["requiredScopes"], ["messaging:send"])
                return {"run_id": "issuer-run", "issuer": "http://127.0.0.1:8125", "clients": {}}

            with patch.object(journey, "ctl", side_effect=ctl_reply):
                journey.start_dev_issuer(owner, project, completion_url)

            runtime = json.loads((issuer_dir / "coordinator/runtime.yaml").read_text())
            self.assertEqual(runtime["connections"], {"applications": {
                "type": "breg",
                "baseUrl": "http://127.0.0.1:8123",
                "profile": "follow-up-reader",
                "authorization": {
                    "tokenEndpoint": "http://127.0.0.1:8124/oauth2/token",
                    "clientId": "application-reader",
                    "clientAssertionAudience": "https://dev-issuer.local.test",
                    "signingKeyRef": "secret:file/bootstrap-breg-assertion-key",
                    "resource": "urn:example:bootstrap:breg",
                    "scopes": ["records:get"],
                },
            }})

    def test_dev_issuer_uses_the_compiled_workflow_id_for_yaml_and_json(self):
        source = native.REPO / "products/coordinator/examples/reviewed-notice"
        issuer_report = {"run_id": "issuer-run", "issuer": "https://issuer.example.invalid", "clients": {}}
        reports = {"coordinatorctl": {"workflow": "reviewed-notice"}, "rstack": issuer_report}
        for encoding in ("yaml", "json"):
            with self.subTest(encoding=encoding), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                project = shutil.copytree(source, root / "project")
                workflow = project / "workflow.yaml"
                if encoding == "json":
                    workflow.write_text(json.dumps(yaml.safe_load(workflow.read_text())))
                owner = root / "owner"
                owner.mkdir()
                (owner / "registry.yaml").write_text("{}\n")
                binaries = root / "released"
                binaries.mkdir()
                cli_names = ("coordinatorctl", "messagingctl")
                for tool in cli_names:
                    (binaries / tool).write_text(f"released {tool}\n")
                owned = root / "journey"
                owned.mkdir()
                with patch.object(native, "source_digest", return_value="synthetic"), \
                        patch.dict(os.environ, {"RSTACK_COORDINATORCTL_BIN": "/synthetic/other-coordinatorctl",
                                                "RSTACK_MESSAGINGCTL_BIN": "/synthetic/other-messagingctl"}, clear=True), \
                        patch.object(native.socket, "socket") as socket:
                    socket.return_value.getsockname.return_value = ("127.0.0.1", 1)
                    journey = native.Journey(owned, binaries, 2, required_binaries=cli_names,
                                             require_reviewed_notice_starter=False, use_dev_issuer=True)

                def ctl_reply(binary, *args, **kwargs):
                    if binary == "rstack":
                        for tool in cli_names:
                            wrapper = Path(journey.env[f"RSTACK_{tool.upper()}_BIN"])
                            frozen = owned / "native-binaries" / tool
                            self.assertEqual(wrapper, journey.bin / tool)
                            self.assertEqual(shlex.split(wrapper.read_text().splitlines()[-1]),
                                             ["exec", str(frozen), "$@"])
                            self.assertEqual(frozen.read_bytes(), (binaries / tool).read_bytes())
                    return reports[binary]

                with patch.object(journey, "ctl", side_effect=ctl_reply) as ctl:
                    self.assertEqual(journey.start_dev_issuer(
                        owner, project, "http://127.0.0.1:8126/v1/review-completions",
                    ), issuer_report)

                issuer_dir = journey.root / "dev-issuer"
                coordinator = issuer_dir / "coordinator"
                for name in ("workflow.yaml", "procedure.bpmn"):
                    self.assertEqual((coordinator / name).read_bytes(), (project / name).read_bytes())
                runtime = json.loads((coordinator / "runtime.yaml").read_text())
                workflow_entry = runtime["deployment"]["workflows"]["reviewed-notice"]
                self.assertEqual(workflow_entry["startingProfiles"], ["coordinator-producer"])
                self.assertEqual(workflow_entry["operatorProfiles"], ["coordinator-operator"])
                self.assertEqual(workflow_entry["recoveryProfiles"], ["coordinator-operator"])
                profiles = runtime["deployment"]["authentication"]["accessProfiles"]
                self.assertEqual(profiles["coordinator-producer"]["actsAs"], "requester")
                self.assertEqual(profiles["coordinator-operator"]["actsAs"], "operator")
                self.assertEqual(ctl.call_args_list, [
                    call("coordinatorctl", "explain", project),
                    call("rstack", "dev", "issuer", issuer_dir, track_run=True),
                ])

    def test_dev_issuer_refuses_invalid_workflow_ids_before_launch(self):
        project = native.REPO / "products/coordinator/examples/reviewed-notice"
        issuer_report = {"run_id": "issuer-run", "issuer": "https://issuer.example.invalid", "clients": {}}
        completion_url = "http://127.0.0.1:8126/v1/review-completions"
        for report in ({}, {"workflow": ""}, {"workflow": 1}):
            with self.subTest(report=report), tempfile.TemporaryDirectory() as directory:
                journey = native.Journey.__new__(native.Journey)
                journey.root = Path(directory)
                journey.bin = journey.root / "bin"
                journey.env = {}
                journey.urls = {"breg": "http://127.0.0.1:8123", "issuer": "http://127.0.0.1:8124"}
                journey.issuer_resource = native.BREG_RESOURCE
                journey.casework_resource = native.CASEWORK_RESOURCE
                journey.use_dev_issuer = True
                owner = journey.root / "owner"
                owner.mkdir()
                (owner / "registry.yaml").write_text("{}\n")

                with patch.object(journey, "ctl", side_effect=[report, issuer_report]) as ctl:
                    with self.assertRaisesRegex(RuntimeError, "coordinatorctl explain did not report a workflow ID"):
                        journey.start_dev_issuer(owner, project, completion_url)
                ctl.assert_called_once_with("coordinatorctl", "explain", project)

    def test_dev_issuer_requires_explicit_opt_in(self):
        journey = native.Journey.__new__(native.Journey)
        journey.use_dev_issuer = False
        with patch.object(journey, "ctl") as ctl:
            with self.assertRaisesRegex(RuntimeError, "start_dev_issuer requires use_dev_issuer=True"):
                journey.start_dev_issuer(None, None, None)
        ctl.assert_not_called()

    def test_dev_issuer_token_file_selects_the_requested_resource(self):
        journey = native.Journey.__new__(native.Journey)
        journey.use_dev_issuer = True
        journey.issuer_resource = native.BREG_RESOURCE
        journey.casework_resource = native.CASEWORK_RESOURCE
        journey.dev_issuer_run = "test-run"
        with patch.object(journey, "ctl", return_value={"credentials": [
            {"product": "breg", "header_file": "breg-header"},
            {"product": "casework", "header_file": "casework-header"},
        ]}) as ctl:
            self.assertEqual(journey.token_file("staff"), {"headerFile": "casework-header"})
            self.assertEqual(
                journey.token_file("staff", native.BREG_RESOURCE),
                {"headerFile": "breg-header"},
            )
            with self.assertRaises(KeyError):
                journey.token_file("staff", "urn:example:unknown")
            self.assertEqual(ctl.call_count, 2)

    def test_rstack_commands_use_a_shared_empty_install_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released = root / "released"
            released.mkdir()
            (released / "rstack").write_text("frozen test rstack\n")
            owned = root / "owned"
            owned.mkdir()
            test_home = root / "home"
            installation = test_home / ".local/lib/registrystack"
            installation.mkdir(parents=True)
            (installation / "current").write_text("existing generation\n")
            with patch.dict(os.environ, {"HOME": str(test_home), "PATH": "/usr/bin"}, clear=True), \
                    patch.object(native, "source_digest", return_value="synthetic"):
                journey = native.Journey(owned, released, 2, required_binaries=["rstack"],
                                         require_reviewed_notice_starter=False, use_dev_issuer=True)

            commands = [
                ("issuer", owned / "dev-issuer"), ("start", owned / "project"),
                ("token", "issuer-run", "--as", "case-system"), ("stop", "issuer-run"),
                ("stop", "issuer-run", "--recover"),
            ]
            install_root = owned / "rstack-install"

            def invoke(command, *, env, **kwargs):
                self.assertEqual(command[:5], [
                    str(owned / "bin/rstack"), "--format", "json", "--install-root", str(install_root),
                ])
                self.assertTrue(install_root.is_dir())
                self.assertEqual(list(install_root.iterdir()), [])
                self.assertEqual(env["HOME"], str(test_home))
                return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")

            with patch.object(native.subprocess, "run", side_effect=invoke) as run, \
                    patch.object(native, "delegated_docker_environment", return_value=journey.env):
                for args in commands:
                    journey.ctl("rstack", "dev", *args)
            self.assertEqual([invocation.args[0][5:] for invocation in run.call_args_list],
                             [["dev", *map(str, args)] for args in commands])
            self.assertEqual((installation / "current").read_text(), "existing generation\n")

    def test_native_breg_start_uses_the_managed_database_and_validated_docker(self):
        fixture_environment = {
            "PATH": "/usr/bin",
            "DOCKER_HOST": DOCKER_BINDING["host"],
            "SSL_CERT_FILE": "/synthetic/fixture-ca.pem",
            "COORDINATOR_TEST_DATABASE_URL": "postgresql://127.0.0.1/fixture?sslmode=verify-full",
        }
        ca_override = {"RSTACK_DEV_DATABASE_CA": "/synthetic/external-ca.pem"}
        for overrides in (ca_override, dict(ca_override, RSTACK_DEV_DATABASE_URL="postgresql://external.invalid/test")):
            with self.subTest(overrides=tuple(overrides)), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                released = root / "released"
                released.mkdir()
                (released / "rstack").write_text("frozen test rstack\n")
                run = "b" * 32

                def invoke(command, *, env, **kwargs):
                    self.assertEqual(command[5:], ["dev", "start", str(root / "project")])
                    self.assertEqual(Path(env["PATH"].split(os.pathsep)[0]), root / "bin")
                    for name in fixture_environment.keys() - {"PATH"}:
                        self.assertEqual(env[name], fixture_environment[name])
                    self.assertFalse("RSTACK_DEV_DATABASE_URL" in env, "rstack inherited a database URL")
                    self.assertFalse("RSTACK_DEV_DATABASE_CA" in env, "rstack inherited a database CA")
                    native.private(Path(env["RSTACK_DEV_STATE_DIR"]) / run / "worker.lock", "")
                    return SimpleNamespace(returncode=0, stdout=json.dumps({"run_id": run}).encode(), stderr=b"")

                with patch.dict(os.environ, fixture_environment | overrides, clear=True), \
                        patch.object(native, "source_digest", return_value="synthetic"), \
                        patch.object(native, "discover_docker", return_value=DOCKER_BINDING) as discover, \
                        patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})) as verify, \
                        patch.object(native.subprocess, "run", side_effect=invoke):
                    journey = native.Journey(root, released, 2, required_binaries=["rstack"],
                                             require_reviewed_notice_starter=False, use_dev_issuer=True)
                    self.assertEqual(journey.ctl("rstack", "dev", "start", root / "project", track_run=True),
                                     {"run_id": run})
                    for name, value in overrides.items():
                        self.assertTrue(os.environ.get(name) == value, f"caller environment changed for {name}")
                discover.assert_called_once_with(journey.env)
                verify.assert_called_once_with(DOCKER_BINDING, journey.env)
                launches = native.read_launches(root, journey.invocation)
                self.assertEqual([receipt["id"] for receipt in launches["runs"]], [run])

    def test_cli_consumer_keeps_flat_casework_and_nested_coordinator_reports(self):
        journey = native.Journey.__new__(native.Journey)
        journey.bin = Path("/synthetic/bin")
        journey.env = {}
        journey.log_index = 0
        with tempfile.TemporaryDirectory() as directory:
            journey.root = Path(directory)
            journey.invocation = "a" * 32
            native.initialize_launches(journey.root, journey.invocation)
            casework = {
                "ok": True,
                "command": "dev-token",
                "status": "complete",
                "apiVersion": "id.registrystack.org/formats/casework/report/v1",
                "kind": "CaseworkReport",
                "version": "1.0.0",
                "headerFile": "casework.header",
                "diagnostics": [],
            }
            coordinator = {
                "ok": True,
                "command": "check",
                "status": "complete",
                "kind": "CoordinatorReport",
                "data": {"state": "ready"},
            }
            with patch.object(native.subprocess, "run", side_effect=[
                SimpleNamespace(returncode=0, stdout=json.dumps(casework).encode(), stderr=b""),
                SimpleNamespace(returncode=0, stdout=json.dumps(coordinator).encode(), stderr=b""),
            ]):
                self.assertEqual(journey.ctl("caseworkctl", "check", "project"), casework)
                self.assertEqual(journey.ctl("coordinatorctl", "check"), coordinator)

    def test_coordinator_producer_grants_the_policy_scopes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = native.write_breg(Path(directory), {"jwks": "http://127.0.0.1:1", "casework": "http://127.0.0.1:2"})
            facts = yaml.safe_load((root / "fixture/issuer-registration.json").read_text())
        producer = next(client for client in facts["clients"] if client["id"] == "coordinator-producer")
        operator = next(client for client in facts["clients"] if client["id"] == "coordinator-operator")
        audience = facts["issuer"]["clientResources"][producer["id"]]
        self.assertEqual(facts["issuer"]["clientResources"][operator["id"]], native.COORDINATOR_RESOURCE)
        resource = next(resource for resource in facts["issuer"]["resources"] if resource["audience"] == audience)
        self.assertEqual(audience, native.COORDINATOR_RESOURCE)
        self.assertEqual(set(producer["scopes"]), {"coordinator:start"})
        self.assertEqual(set(operator["scopes"]), {"coordinator:operate"})
        self.assertEqual(set(producer["scopes"]) | set(operator["scopes"]), set(resource["scopes"]))

    def test_start_discovers_exact_revision_and_replays_same_command(self):
        journey = native.Journey.__new__(native.Journey)
        requests = []
        revision = "sha256:" + "a" * 64
        def request(owner, method, url, body=None, headers=None):
            requests.append((method, url, body, headers))
            if method == "GET":
                return {"workflow": "deferred-appointment", "workflowRevision": revision}
            return {"runId": "synthetic-run"}
        journey.producer_request = request
        self.assertEqual(journey.start(None, "http://127.0.0.1:1", "original-key", {"correction": {}}, "deferred-appointment"), "synthetic-run")
        self.assertEqual([method for method, *_ in requests], ["GET", "POST", "POST"])
        self.assertEqual(requests[1], requests[2])
        self.assertEqual(requests[1][2], {"workflow": "deferred-appointment", "workflowRevision": revision, "input": {"correction": {}}})

    def test_another_workflow_contract_never_starts_a_run(self):
        journey = native.Journey.__new__(native.Journey)
        requests = []
        def request(owner, method, url, body=None, headers=None):
            requests.append(method)
            return {"workflow": "another", "workflowRevision": "sha256:" + "a" * 64}
        journey.producer_request = request
        with self.assertRaises(AssertionError):
            journey.start(None, "http://127.0.0.1:1", "original-key", {}, "deferred-appointment")
        self.assertEqual(requests, ["GET"])

    def test_real_policy_binding_changes_only_the_owned_request_binding(self):
        source = (native.REPO / "products/coordinator/examples/reviewed-notice/functions.rhai").read_text()
        binding = {"id": "application-review", "version": "1", "digest": "sha256:" + "a" * 64}
        example = native.REPO / "products/coordinator/examples/reviewed-notice"
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "project"
            shutil.copytree(example, project)
            native.bind_review_policy(project, binding)
            bound = (project / "functions.rhai").read_text()
            fixtures = {path.name: path.read_text() for path in (project / "fixtures").glob("*.yaml")}
        self.assertIn(binding["digest"], bound)
        self.assertEqual(source, bound.replace(binding["digest"], "sha256:" + "b" * 64))
        self.assertEqual((native.REPO / "products/coordinator/examples/reviewed-notice/functions.rhai").read_text(), source)
        # A fixture whose receipt names another policy cannot be packaged.
        placeholder = "sha256:" + "b" * 64
        for path in (example / "fixtures").glob("*.yaml"):
            self.assertEqual(fixtures[path.name],
                             path.read_text().replace(placeholder, binding["digest"]), path.name)
            self.assertNotIn(placeholder, fixtures[path.name])

    def test_short_review_copy_changes_only_its_id_timer_and_times(self):
        source = native.REPO / "products/coordinator/examples/reviewed-notice"
        original = {path.relative_to(source): path.read_bytes()
                    for path in source.rglob("*") if path.is_file()}
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "short"
            native.short_review_project(source, project, 2)
            copied = {name: (project / name).read_bytes() for name in original}
        self.assertEqual(
            copied[Path("workflow.yaml")],
            original[Path("workflow.yaml")].replace(
                b"\n  id: reviewed-notice\n", b"\n  id: reviewed-notice-short-timeout\n"))
        self.assertEqual(
            copied[Path("procedure.bpmn")],
            original[Path("procedure.bpmn")].replace(
                b"<bpmn:timeDuration>P14D</bpmn:timeDuration>",
                b"<bpmn:timeDuration>PT2S</bpmn:timeDuration>"))
        for name in ("workflow.yaml", "procedure.bpmn"):
            self.assertNotEqual(copied[Path(name)], original[Path(name)])
        for name in original:
            if name.parent != Path("fixtures"):
                if name.name not in ("workflow.yaml", "procedure.bpmn"):
                    self.assertEqual(copied[name], original[name])
                continue
            before, after = original[name].splitlines(), copied[name].splitlines()
            self.assertEqual(len(before), len(after))
            for old, new in zip(before, after, strict=True):
                if old != new:
                    self.assertRegex(old.strip(), rb"^(completedAt: |workflowElapsedSeconds: 1209600$)")
        self.assertEqual(original, {path.relative_to(source): path.read_bytes()
                                    for path in source.rglob("*") if path.is_file()})

    def test_short_review_copy_keeps_each_decision_on_its_side_of_the_limit(self):
        source = native.REPO / "products/coordinator/examples/reviewed-notice"
        decided = {
            "approved-unchanged-and-notice-accepted": "2026-10-12T09:00:01Z",
            "approved-before-limit-read-late": "2026-10-12T09:00:01Z",
            "approved-at-limit-read-late": "2026-10-12T09:00:02Z",
            "approved-after-limit-read-late": "2026-10-12T09:00:03Z",
            "decided-just-before-timeout-withdrawal": "2026-10-12T09:00:03Z",
        }
        elapsed = {
            "no-decision-within-fourteen-days": 2,
            "decided-just-before-timeout-withdrawal": 2,
            # The read stays a day after the original limit, and the run
            # deadline does not move.
            "approved-after-limit-read-late": 1296000,
            "run-deadline-leaves-review-open": 2592000,
        }
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "short"
            native.short_review_project(source, project, 2)
            fixtures = {path.stem: yaml.safe_load(path.read_text())
                        for path in (project / "fixtures").glob("*.yaml")}

        def completions(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield from [item] if key == "completedAt" else completions(item)
            elif isinstance(value, list):
                for item in value:
                    yield from completions(item)

        for name, instant in decided.items():
            with self.subTest(fixture=name):
                self.assertEqual(set(completions(fixtures[name])), {instant})
        for name, seconds in elapsed.items():
            with self.subTest(fixture=name):
                self.assertEqual(fixtures[name]["expect"]["workflowElapsedSeconds"], seconds)

    def test_maintained_late_approval_never_reaches_the_notice(self):
        fixtures = native.REPO / "products/coordinator/examples/reviewed-notice/fixtures"
        for name in ("approved-after-limit-read-late", "decided-just-before-timeout-withdrawal"):
            with self.subTest(fixture=name):
                fixture = yaml.safe_load((fixtures / f"{name}.yaml").read_text())
                receipt = fixture["replies"]["withdraw-timeout"][0]["value"]
                self.assertEqual((receipt["outcome"], receipt["result"]["status"]),
                                 ("already-terminal", "approved"))
                self.assertEqual(receipt["result"]["completedAt"], "2026-10-26T09:00:01Z")
                self.assertEqual(fixture["expect"]["outcome"]["value"], "decided-late")
                self.assertNotIn("notify", fixture["expect"]["path"])
                self.assertNotIn("notify", fixture["replies"])

    def test_breg_source_uses_standalone_proposals_without_service_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = native.write_breg(Path(directory), {"jwks": "http://127.0.0.1:1", "casework": "http://127.0.0.1:2"})
            project = json.loads((root / "registry.yaml").read_text())
        self.assertNotIn("entities", project)
        self.assertEqual(len(project["recordTypes"]), 1)
        self.assertEqual(project["recordTypes"]["application"]["mutationPolicy"], {"patch": "proposal-required"})
        for action in project["actions"].values():
            self.assertEqual(action["execution"]["mode"], "proposal")
            self.assertNotIn("application", action["execution"]["proposal"])
        for profile in project["accessProfiles"].values():
            if profile.get("actorKind") == "service":
                for grant in profile["permissions"].get("proposals", []):
                    self.assertFalse({"apply", "retry"}.intersection(grant["operations"]))

    def test_casework_and_breg_fixtures_separate_audiences_and_require_human_source_auth(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            urls = {
                "issuer": "http://127.0.0.1:1",
                "jwks": "http://127.0.0.1:1/.well-known/jwks.json",
                "breg": "http://127.0.0.1:2",
                "casework": "http://127.0.0.1:3",
                "authority": "http://127.0.0.1:4",
            }
            breg_root = native.write_breg(base / "breg", urls)
            breg_facts = json.loads((breg_root / "fixture/issuer-registration.json").read_text())
            self.assertNotEqual(native.CASEWORK_RESOURCE, native.BREG_RESOURCE)
            self.assertEqual(breg_facts["issuer"]["clientResources"]["staff"], native.CASEWORK_RESOURCE)
            staff = next(client for client in breg_facts["clients"] if client["id"] == "staff")
            self.assertEqual(staff["scopes"], ["casework:staff"])
            self.assertIn(
                {"audience": native.BREG_RESOURCE, "scopes": ["records:get"]},
                staff.get("grants", []),
            )

            borrower_root = native.write_breg(base / "borrower", urls, borrower=True)
            borrower_facts = json.loads((borrower_root / "fixture/issuer-registration.json").read_text())
            borrower_staff = next(client for client in borrower_facts["clients"] if client["id"] == "staff")
            self.assertEqual(borrower_staff["scopes"], ["records:get"])
            self.assertNotIn("grants", borrower_staff)

            schema_bytes = b'{"type":"object","additionalProperties":false,"properties":{}}'
            context_schema = {
                "bytes": schema_bytes,
                "contract": {
                    "id": "application-context",
                    "revision": "sha256:" + "a" * 64,
                    "schemaDigest": "sha256:" + "b" * 64,
                },
            }
            cw_root = native.write_casework(base / "casework", urls, native.BREG_RESOURCE, "agent", context_schema)
            cw_clients = yaml.safe_load((cw_root / "dev-clients.yaml").read_text())
            self.assertEqual(cw_clients["integrations"]["resource"], native.CASEWORK_RESOURCE)
            self.assertEqual(
                cw_clients["integrations"]["contextProviders"]["applications"]["humanSourceAuthentication"],
                {"audience": native.BREG_RESOURCE},
            )


class OwnedCleanupTests(unittest.TestCase):
    def journey(self, directory):
        journey = native.Journey.__new__(native.Journey)
        journey.root, journey.invocation = Path(directory), "a" * 32
        journey.children, journey.env, journey.proxies = {}, {}, []
        native.initialize_launches(journey.root, journey.invocation)
        return journey

    def record(self, journey, **fields):
        launches = native.read_launches(journey.root, journey.invocation)
        launches.update(fields)
        native.write_launches(journey.root, journey.invocation, launches)

    def rstack_run(self, journey, run):
        path = journey.root / "rstack-runs" / run
        native.private(path / "worker.lock", "")
        return path, native.record_rstack_run(journey.root, journey.invocation, run)

    def test_explicit_docker_host_wins_over_context_for_both_engine_probes(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as daemon:
            endpoint = Path(directory) / "engine.sock"
            daemon.bind(str(endpoint))
            host = f"unix://{endpoint}"
            environment = {"DOCKER_CONTEXT": "other", "DOCKER_HOST": host}
            result = subprocess.CompletedProcess([], 0, "engine-a\n", "")
            with patch.object(native.shutil, "which", return_value=DOCKER_COMMAND[0]), \
                    patch.object(native.subprocess, "run", return_value=result) as run:
                self.assertEqual(native.discover_docker(environment), dict(DOCKER_BINDING, host=host))
            self.assertCountEqual(
                [(item.args[0], item.kwargs["env"]) for item in run.call_args_list],
                [
                    ([DOCKER_COMMAND[0], "info", "--format", "{{.ID}}"], environment),
                    ([DOCKER_COMMAND[0], "--host", host, "info", "--format", "{{.ID}}"], {}),
                ],
            )
            with patch.object(native.shutil, "which", return_value=DOCKER_COMMAND[0]), \
                    patch.object(native.subprocess, "run", side_effect=[
                        result, subprocess.CompletedProcess([], 0, "engine-b\n", ""),
                    ]):
                with self.assertRaisesRegex(RuntimeError, "selected different engines"):
                    native.discover_docker(environment)

    def test_durable_container_intent_survives_a_missing_launch_directory(self):
        invocation = "a" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            receipts.mkdir()
            native.durable_write(receipts / "mailpit.intent", "")
            with patch.object(native.subprocess, "run") as run:
                self.assertTrue(native.cleanup_containers(root, invocation, {}))
            run.assert_not_called()

    def test_sync_tool_timeout_leaves_unconfirmed_exit_before_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = native.Journey.__new__(native.Journey)
            journey.root, journey.invocation = Path(directory), "a" * 32
            native.initialize_launches(journey.root, journey.invocation)
            journey.children, journey.env = {}, {}

            def timeout(*args, **kwargs):
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["tool"], "psql")
                raise subprocess.TimeoutExpired("synthetic tool", 1)

            with patch.object(native.subprocess, "run", side_effect=timeout), \
                    self.assertRaisesRegex(RuntimeError, "psql.*completion is unconfirmed"):
                journey.run_tool(["psql"], timeout=1)
            with patch.object(native, "cleanup_containers") as containers, \
                    self.assertRaisesRegex(RuntimeError, "psql.*completion is unconfirmed"):
                journey.cleanup(False)
            containers.assert_not_called()

    def test_signalled_docker_command_refuses_cleanup_even_with_a_container_id(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.log_index = 0
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            container = "c" * 64
            native.container_launch(receipts, "mailpit").write_text(container)
            with patch.object(native, "docker_binding", return_value=DOCKER_BINDING), \
                    patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})), \
                    patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess([], -15, b"", b"")), \
                    self.assertRaisesRegex(RuntimeError, "docker tool completion is unconfirmed"):
                journey.docker("start", container)
            self.assertEqual(native.read_launches(journey.root, journey.invocation)["tool"], "docker")
            with patch.object(journey, "check_containers") as containers, \
                    self.assertRaisesRegex(RuntimeError, "docker tool completion is unconfirmed"):
                journey.cleanup(False)
            containers.assert_not_called()

    def test_sync_tool_requires_the_exact_journal_to_record_completion(self):
        for change in (None, {"tool": None}, {"workers": ["b" * 32]}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journal = journey.root / f"launches-{journey.invocation}.json"

                def complete(*args, **kwargs):
                    if change is None:
                        journal.unlink()
                    else:
                        self.record(journey, **change)
                    return subprocess.CompletedProcess([], 0)

                with patch.object(native.subprocess, "run", side_effect=complete), \
                        self.assertRaisesRegex(RuntimeError, "completion is unconfirmed"):
                    journey.run_tool(["psql"])
                with patch.object(journey, "check_containers") as containers, \
                        self.assertRaisesRegex(RuntimeError, "completion is unconfirmed"):
                    journey.cleanup(False)
                containers.assert_not_called()
                if change is None:
                    self.assertFalse(journal.exists())
                else:
                    launches = native.read_launches(journey.root, journey.invocation)
                    self.assertEqual({key: launches[key] for key in change}, change)

    def test_sync_tool_clears_observed_normal_exit_even_on_command_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            for status in (0, 1):
                with patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess([], status)):
                    self.assertEqual(journey.run_tool(["psql"]).returncode, status)
                self.assertIsNone(native.read_launches(journey.root, journey.invocation)["tool"])
            with patch.object(journey, "check_containers") as containers:
                journey.cleanup(False)
            self.assertEqual(containers.call_args_list, [call(verify_only=True), call()])

    def test_sync_tool_requires_a_durable_completion_before_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            write = native.write_launches

            def unsettled(root, invocation, launches):
                write(root, invocation, launches)
                if launches["tool"] is None:
                    raise OSError("synthetic journal sync failure")

            with patch.object(native, "write_launches", side_effect=unsettled), \
                    patch.object(native.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)), \
                    self.assertRaisesRegex(RuntimeError, "psql tool completion is unconfirmed"):
                journey.run_tool(["psql"])
            self.assertIsNone(native.read_launches(journey.root, journey.invocation)["tool"])
            child = Mock()
            with patch.object(journey, "check_containers") as containers:
                with self.assertRaisesRegex(RuntimeError, "psql tool completion is unconfirmed"):
                    journey.stop(child)
                with self.assertRaisesRegex(RuntimeError, "psql tool completion is unconfirmed"):
                    journey.cleanup(False)
            child.terminate.assert_not_called()
            containers.assert_not_called()

    def test_worker_launch_without_its_child_handle_remains_unconfirmed(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            self.record(journey, workers=["b" * 32])
            with self.assertRaisesRegex(RuntimeError, "worker ownership is unconfirmed"):
                journey.cleanup(False)

    def test_lost_worker_proof_refuses_before_stopping_other_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            lost, live = "b" * 32, "c" * 32
            self.record(journey, workers=[lost, live])
            journey.children = {Mock(): live}
            journey.stop = Mock()
            with self.assertRaisesRegex(RuntimeError, "worker ownership is unconfirmed"):
                journey.cleanup(False)
            journey.stop.assert_not_called()

    def test_rstack_issuer_intent_precedes_invocation_and_survives_a_lost_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = native.Journey.__new__(native.Journey)
            journey.root, journey.invocation = Path(directory), "a" * 32
            journey.bin, journey.rstack_install_root = journey.root / "bin", journey.root / "install"
            journey.env, journey.log_index = {}, 0
            native.initialize_launches(journey.root, journey.invocation)

            def no_reply(*args, **kwargs):
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"],
                                 {"kind": "rstack", "confirmed": False})
                raise subprocess.TimeoutExpired("synthetic rstack", 1)

            with patch.object(journey, "pin_docker", return_value={}), \
                    patch.object(native.subprocess, "run", side_effect=no_reply):
                with self.assertRaisesRegex(RuntimeError, "rstack tool completion is unconfirmed"):
                    journey.ctl("rstack", "dev", "issuer", journey.root / "project", track_run=True)
            with self.assertRaisesRegex(RuntimeError, "issuer launch is unconfirmed"):
                native.confirmed_issuer(native.read_launches(journey.root, journey.invocation))

    def test_absent_rstack_run_needs_a_released_issuer_lock_before_other_teardown(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.ctl = Mock()
            journey.proxies = [Mock()]
            run = "b" * 32
            run_dir, receipt = self.rstack_run(journey, run)
            run_dir.rename(run_dir.with_name("stopped"))
            lock_path = native.worker_receipts(journey.root, journey.invocation) / (run + ".lock")
            issuer = {"kind": "rstack", "confirmed": True, **receipt}
            stopped = dict(issuer, stopped=True)
            self.record(journey, issuer=issuer)

            def cleanup_containers(*args, **kwargs):
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"], stopped)
                return []

            clock = SimpleNamespace(monotonic=Mock(side_effect=(0, 0, 5, 0, 0, 5, 5)), sleep=Mock())
            with patch.object(native, "cleanup_containers", side_effect=cleanup_containers) as docker, \
                    patch.object(native, "time", clock), \
                    lock_path.open("r+") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for recorded in (issuer, stopped):
                    with self.subTest(stopped=recorded.get("stopped", False)):
                        self.record(journey, issuer=recorded)
                        with self.assertRaisesRegex(RuntimeError, "rstack run exit is unconfirmed"):
                            journey.cleanup(False)
                        self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"], recorded)
                docker.assert_not_called()
                journey.proxies[0].close.assert_not_called()
                fcntl.flock(held, fcntl.LOCK_UN)
                self.record(journey, issuer=issuer)
                journey.cleanup(False)
            self.assertEqual(docker.call_count, 2)
            self.assertEqual(clock.sleep.call_count, 2)
            journey.proxies[0].close.assert_called_once_with()
            journey.ctl.assert_not_called()

    def test_naturally_expired_rstack_run_waits_for_the_exact_retained_lock(self):
        issues = (None, "changed", "missing", "modified", "directory reappeared", "still held")
        for issuer, issue in product((False, True), issues):
            with self.subTest(issuer=issuer, issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.ctl = Mock(return_value=0)
                run = "b" * 32
                run_dir, receipt = self.rstack_run(journey, run)
                (run_dir / "worker.lock").unlink()
                run_dir.rmdir()
                lock_path = native.worker_receipts(journey.root, journey.invocation) / (run + ".lock")
                if issuer:
                    receipt.update(kind="rstack", confirmed=True)
                    self.record(journey, issuer=receipt)
                else:
                    self.record(journey, runs=[receipt])
                original = native.read_launches(journey.root, journey.invocation)

                with lock_path.open("r+") as held, patch.object(journey, "check_containers") as containers:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)

                    def release(_interval):
                        containers.assert_not_called()
                        journey.ctl.assert_not_called()
                        self.assertEqual(native.read_launches(journey.root, journey.invocation), original)
                        if issue == "still held":
                            return
                        if issue in ("changed", "missing"):
                            lock_path.rename(lock_path.with_suffix(".original"))
                            if issue == "changed":
                                native.private(lock_path, "")
                        elif issue == "modified":
                            info = lock_path.stat()
                            os.utime(lock_path, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000_000))
                        elif issue == "directory reappeared":
                            run_dir.mkdir(mode=0o700)
                            os.link(lock_path, run_dir / "worker.lock")
                        fcntl.flock(held, fcntl.LOCK_UN)

                    clock = SimpleNamespace(monotonic=Mock(side_effect=(0, 0, native.RSTACK_EXIT_WAIT_SECONDS, 6)),
                                            sleep=Mock(side_effect=release))
                    with patch.object(native, "time", clock):
                        if issue is None:
                            journey.cleanup(False)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "rstack run .* is unconfirmed"):
                                journey.cleanup(False)
                    clock.sleep.assert_called_once()
                recorded = native.read_launches(journey.root, journey.invocation)
                if issue is None:
                    self.assertEqual(containers.call_args_list, [call(verify_only=True), call()])
                    stopped = dict(receipt, stopped=True)
                    if issuer:
                        journey.ctl.assert_not_called()
                        self.assertEqual(recorded, dict(original, issuer=stopped))
                    else:
                        journey.ctl.assert_called_once_with("rstack", "dev", "stop", run, "--clean", success=False)
                        self.assertEqual(recorded, dict(original, runs=[stopped]))
                else:
                    journey.ctl.assert_not_called()
                    containers.assert_not_called()
                    self.assertEqual(recorded, original)

    def test_rstack_cleanup_refuses_missing_or_ambiguous_ownership(self):
        for issuer, issue in product((False, True), ("missing", "mismatched", "incomplete run directory")):
            with self.subTest(issuer=issuer, issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.ctl = Mock()
                run = "b" * 32
                run_dir, receipt = self.rstack_run(journey, run)
                run_dir.rename(run_dir.with_name("stopped"))
                lock_path = native.worker_receipts(journey.root, journey.invocation) / (run + ".lock")
                if issue == "incomplete run directory":
                    run_dir.mkdir()
                else:
                    lock_path.rename(lock_path.with_suffix(".original"))
                    if issue == "mismatched":
                        native.private(lock_path, "")
                if issuer:
                    receipt.update(kind="rstack", confirmed=True)
                    self.record(journey, issuer=receipt)
                else:
                    self.record(journey, runs=[receipt])
                original = native.read_launches(journey.root, journey.invocation)
                with patch.object(journey, "check_containers") as containers, \
                        self.assertRaisesRegex(RuntimeError, "rstack run ownership is unconfirmed"):
                    journey.cleanup(False)
                containers.assert_not_called()
                journey.ctl.assert_not_called()
                self.assertEqual(native.read_launches(journey.root, journey.invocation), original)

    def test_absent_managed_rstack_run_retries_only_its_exact_deferred_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.bin, journey.rstack_install_root = journey.root / "bin", journey.root / "install"
            journey.bin.mkdir()
            journey.log_index = 0
            journey.proxies = [Mock()]
            run = "b" * 32
            run_dir, receipt = self.rstack_run(journey, run)
            unrelated_dir, _ = self.rstack_run(journey, "c" * 32)
            run_dir.rename(run_dir.with_name("stopped"))
            state = run_dir.parent
            journey.env = {"RSTACK_DEV_STATE_DIR": str(state), "PATH": "/usr/bin"}
            owned = state / ("development-project-" + "d" * 32)
            unrelated = state / ("development-project-" + "e" * 32)
            native.private(owned / ("run-" + run), "owned")
            native.private(unrelated / ("run-" + unrelated_dir.name), "unrelated")
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            native.durable_json(receipts / "engine", DOCKER_BINDING)
            self.record(journey, runs=[receipt])
            original = native.read_launches(journey.root, journey.invocation)
            statuses = iter((1, 0))

            def invoke(command, *, env, **kwargs):
                self.assertEqual(command, [str(journey.bin / "rstack"), "--format", "json",
                                           "--install-root", str(journey.rstack_install_root),
                                           "dev", "stop", run, "--clean"])
                self.assertEqual(env, dict(journey.env, PATH=str(journey.bin) + os.pathsep + "/usr/bin"))
                self.assertEqual(native.read_launches(journey.root, journey.invocation),
                                 dict(original, tool="rstack"))
                status = next(statuses)
                if status == 0:
                    owned.rename(journey.root / "cleaned-project")
                return subprocess.CompletedProcess(command, status, b"", b"")

            with patch.object(journey, "check_containers") as containers, \
                    patch.object(native, "verified_docker") as engine, \
                    patch.object(native.subprocess, "run", side_effect=invoke) as cli:
                with self.assertRaisesRegex(RuntimeError, "rstack run cleanup is unconfirmed"):
                    journey.cleanup(False)
                self.assertEqual(native.read_launches(journey.root, journey.invocation), original)
                self.assertTrue(owned.is_dir())
                containers.assert_called_once_with(verify_only=True)
                journey.proxies[0].close.assert_not_called()

                journey.cleanup(False)
                self.assertFalse(owned.exists())
                stopped = dict(original, runs=[dict(receipt, stopped=True)])
                self.assertEqual(native.read_launches(journey.root, journey.invocation), stopped)
                journey.cleanup(False)
                self.assertEqual(native.read_launches(journey.root, journey.invocation), stopped)
                self.assertEqual(cli.call_count, 2)
                self.assertEqual(engine.call_args_list, [call(DOCKER_BINDING, journey.env)] * 2)
                self.assertEqual(containers.call_args_list, [
                    call(verify_only=True), call(verify_only=True), call(), call(verify_only=True), call(),
                ])
            self.assertEqual((unrelated / ("run-" + unrelated_dir.name)).read_text(), "unrelated")
            self.assertTrue((unrelated_dir / "worker.lock").is_file())

    def test_managed_run_expiry_during_first_clean_waits_for_exit(self):
        for status in (0, 1):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                run = "b" * 32
                run_dir, receipt = self.rstack_run(journey, run)
                self.record(journey, runs=[receipt])
                with (run_dir / "worker.lock").open("r+") as held:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)

                    def stop(*args, **kwargs):
                        self.assertEqual(native.read_launches(journey.root, journey.invocation)["runs"], [receipt])
                        if journey.ctl.call_count == 1:
                            run_dir.rename(run_dir.with_name("stopped"))
                            return status
                        self.assertTrue(clock.sleep.called)
                        return 0

                    def release(_interval):
                        journey.ctl.assert_called_once_with("rstack", "dev", "stop", run, "--clean", success=False)
                        self.assertEqual(native.read_launches(journey.root, journey.invocation)["runs"], [receipt])
                        fcntl.flock(held, fcntl.LOCK_UN)

                    journey.ctl = Mock(side_effect=stop)
                    clock = SimpleNamespace(monotonic=Mock(side_effect=(0, 0, 0.1)), sleep=Mock(side_effect=release))
                    with patch.object(journey, "check_containers"), patch.object(native, "time", clock):
                        journey.cleanup(False)
                    clock.sleep.assert_called_once()
                self.assertEqual(journey.ctl.call_args_list,
                                 [call("rstack", "dev", "stop", run, "--clean", success=False)] * (1 + status))
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["runs"],
                                 [dict(receipt, stopped=True)])

    def test_managed_run_reappearing_after_preflight_refuses_stop(self):
        for stopped in (False, True):
            with self.subTest(stopped=stopped), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.ctl = Mock()
                run_dir, receipt = self.rstack_run(journey, "b" * 32)
                vanished = run_dir.rename(run_dir.with_name("stopped"))
                if stopped:
                    receipt["stopped"] = True
                self.record(journey, runs=[receipt])

                def reappear(*, verify_only):
                    self.assertTrue(verify_only)
                    vanished.rename(run_dir)

                with patch.object(journey, "check_containers", side_effect=reappear) as containers, \
                        self.assertRaisesRegex(RuntimeError, "rstack run .* is unconfirmed"):
                    journey.cleanup(False)
                containers.assert_called_once_with(verify_only=True)
                journey.ctl.assert_not_called()
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["runs"], [receipt])

    def test_run_recorded_as_both_issuer_and_managed_refuses_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.ctl = Mock()
            _, receipt = self.rstack_run(journey, "b" * 32)
            issuer = dict(receipt, kind="rstack", confirmed=True)
            self.record(journey, runs=[receipt], issuer=issuer)
            with patch.object(journey, "check_containers") as containers, \
                    self.assertRaisesRegex(RuntimeError, "duplicate rstack run identity"):
                journey.cleanup(False)
            containers.assert_not_called()
            journey.ctl.assert_not_called()

    def test_dev_issuer_expiry_during_stop_does_not_trigger_recovery(self):
        run = "b" * 32
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            run_dir, receipt = self.rstack_run(journey, run)
            issuer = {"kind": "rstack", "confirmed": True, **receipt}
            self.record(journey, issuer=issuer)

            with (run_dir / "worker.lock").open("r+") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)

                def stop(*args, **kwargs):
                    (run_dir / "worker.lock").unlink()
                    run_dir.rmdir()
                    return 1

                journey.ctl = Mock(side_effect=stop)
                clock = SimpleNamespace(monotonic=Mock(side_effect=(0, 0, 0.1)),
                                        sleep=Mock(side_effect=lambda _: fcntl.flock(held, fcntl.LOCK_UN)))
                with patch.object(native, "cleanup_containers", return_value=[]), patch.object(native, "time", clock):
                    journey.cleanup(False)
                clock.sleep.assert_called_once()
            journey.ctl.assert_called_once_with("rstack", "dev", "stop", run, success=False)
            self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"], dict(issuer, stopped=True))

    def test_reaped_child_with_no_launch_intent_still_fails_stop(self):
        child = Mock()
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.children = {child: "b" * 32}
            with self.assertRaisesRegex(RuntimeError, "worker ownership is unconfirmed"):
                journey.stop(child)
        child.terminate.assert_not_called()
        child.wait.assert_not_called()

    def test_unconfirmed_worker_or_issuer_prevents_other_teardown(self):
        for issue in ("worker", "issuer launch", "issuer receipt", "issuer stop"):
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.proxies = [Mock()]
                journey.issuer_root = journey.root / "thunderid"
                journey.issuer_command, journey.ctl = Mock(), Mock()
                issuer_id = "00000000-0000-4000-8000-000000000001"
                issuer = {"kind": "thunderid", "id": issuer_id, "confirmed": issue != "issuer launch"}
                if issue == "issuer stop":
                    native.private(journey.issuer_root / "fixture.json", {"id": issuer_id})
                    journey.issuer_command.side_effect = RuntimeError("synthetic stop failure")
                workers = ["b" * 32] if issue == "worker" else []
                run_dir, receipt = self.rstack_run(journey, "c" * 32)
                self.record(journey, workers=workers, runs=[receipt], issuer=issuer)
                with patch.object(native, "cleanup_containers", return_value=[]) as containers:
                    with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
                        journey.cleanup(False)
                self.assertEqual(containers.call_count, int(issue == "issuer stop"))
                journey.ctl.assert_not_called()
                journey.proxies[0].close.assert_not_called()
                if issue != "issuer stop":
                    journey.issuer_command.assert_not_called()
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"], issuer)
                if issue == "issuer stop":
                    journey.issuer_command.side_effect = None
                    def stop(*args, **kwargs):
                        run_dir.rename(run_dir.with_name("stopped"))
                        return 0
                    journey.ctl.side_effect = stop
                    with patch.object(native, "cleanup_containers", return_value=[]) as containers:
                        journey.cleanup(False)
                    self.assertEqual(containers.call_count, 2)
                    journey.ctl.assert_called_once_with("rstack", "dev", "stop", "c" * 32, "--clean", success=False)

    def test_docker_refuses_an_unsupported_endpoint_before_daemon_access(self):
        with patch.object(native.shutil, "which", return_value="/synthetic/docker"), \
                patch.object(native.subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "local Unix socket"):
                native.discover_docker({"DOCKER_HOST": "tcp://127.0.0.1:2375"})
        run.assert_not_called()

    def test_docker_resolves_linux_and_orbstack_sockets_once(self):
        for context in (None, "orbstack"):
            with self.subTest(context=context), tempfile.TemporaryDirectory() as directory, \
                    socket.socket(socket.AF_UNIX) as daemon:
                root = Path(directory)
                endpoint = root / "engine.sock"
                daemon.bind(str(endpoint))
                alias = root / "docker.sock"
                alias.symlink_to(endpoint)
                host = "unix://" + str(endpoint.resolve())
                environment = {"DOCKER_CONFIG": "/synthetic/config"}
                if context:
                    environment["DOCKER_CONTEXT"] = context
                replies = [subprocess.CompletedProcess([], 0, f"unix://{alias}\n", ""),
                           subprocess.CompletedProcess([], 0, "engine-a\n", ""),
                           subprocess.CompletedProcess([], 0, "engine-a\n", "")]
                with patch.object(native.shutil, "which", return_value=DOCKER_COMMAND[0]), \
                        patch.object(native.subprocess, "run", side_effect=replies) as run:
                    self.assertEqual(native.discover_docker(environment), dict(DOCKER_BINDING, host=host))
                discovery, probe, normal = run.call_args_list
                self.assertEqual(discovery.args[0], [DOCKER_COMMAND[0], "context", "inspect", "--format",
                                                    "{{.Endpoints.docker.Host}}"])
                self.assertEqual(discovery.kwargs["env"], environment)
                self.assertEqual(probe.args[0], [DOCKER_COMMAND[0], "--host", host, "info", "--format", "{{.ID}}"])
                self.assertEqual(probe.kwargs["env"], {"DOCKER_CONFIG": "/synthetic/config"})
                self.assertEqual(normal.kwargs["env"], environment)

    def test_docker_preserves_symlink_launcher_through_delegation(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as daemon:
            journey = self.journey(directory)
            journey.bin = journey.root / "bin"
            journey.bin.mkdir()
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            launchers = journey.root / "launchers"
            launchers.mkdir()
            endpoint = journey.root / "engine.sock"
            daemon.bind(str(endpoint))
            alias = journey.root / "docker.sock"
            alias.symlink_to(endpoint)
            host = f"unix://{endpoint.resolve()}"
            multicall = launchers / "multicall"
            native.durable_write(multicall,
                '#!/bin/sh\n'
                '[ "${0##*/}" = docker ] || exit 1\n'
                f'host={shlex.quote(host)}\n'
                f'context_host={shlex.quote(f"unix://{alias}")}\n'
                'case "$*" in\n'
                '  "context inspect --format {{.Endpoints.docker.Host}}") printf "%s\\n" "$context_host" ;;\n'
                '  "info --format {{.ID}}") printf "engine-a\\n" ;;\n'
                '  "--host $host info --format {{.ID}}") printf "engine-a\\n" ;;\n'
                '  "--host $host version") printf "synthetic Docker\\n" ;;\n'
                '  *) exit 2 ;;\n'
                'esac\n', mode=0o700)
            launcher = launchers / "docker"
            launcher.symlink_to(multicall)
            native.durable_write(launchers / "python3",
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B "$@"\n', mode=0o700)
            journey.env = {"PATH": str(launchers), "DOCKER_CONTEXT": "synthetic"}

            environment = journey.pin_docker()
            self.assertEqual(native.docker_binding(receipts),
                             {"program": str(launcher), "host": host, "engine": "engine-a"})
            result = subprocess.run([journey.bin / "docker", "version"], env=environment,
                                    capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "synthetic Docker\n", ""))

    def test_delegated_docker_refuses_changed_engine_before_exec(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as daemon:
            receipts = Path(directory)
            endpoint = receipts / "engine.sock"
            daemon.bind(str(endpoint))
            host = "unix://" + str(endpoint.resolve())
            native.durable_json(receipts / "engine", dict(DOCKER_BINDING, host=host))
            environment = {"DOCKER_CONTEXT": "other", "DOCKER_HOST": "ssh://synthetic.invalid"}
            with patch.object(native.os, "environ", environment), patch.object(native.os, "execve") as execute, \
                    patch.object(native, "docker_engine", side_effect=("engine-b", "engine-a")):
                with self.assertRaisesRegex(RuntimeError, "Docker engine changed"):
                    native.run_owned_docker(receipts, ["start", "a" * 64])
                execute.assert_not_called()
                native.run_owned_docker(receipts, ["port", "a" * 64, "5432/tcp"])
            execute.assert_called_once_with(DOCKER_COMMAND[0],
                [DOCKER_COMMAND[0], "--host", host, "port", "a" * 64, "5432/tcp"], {})
            self.assertEqual(environment["DOCKER_CONTEXT"], "other")

    def test_cleanup_rechecks_the_engine_between_inspection_and_remove(self):
        invocation, container = "a" * 32, "b" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            receipts.mkdir()
            native.container_launch(receipts, "mailpit").write_text(container)
            native.durable_json(receipts / "engine", DOCKER_BINDING)
            with patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                    patch.object(native, "docker_engine", side_effect=("engine-a", "engine-b")), \
                    patch.object(native.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout=f"{container} {invocation}\n")) as run:
                self.assertTrue(native.cleanup_containers(root, invocation, {}))
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:5], [*DOCKER_COMMAND, "container", "inspect"])

    def test_create_records_immutable_container_identity_before_using_it(self):
        journey = native.Journey.__new__(native.Journey)
        invocation = "a" * 32
        container = "c" * 64
        with tempfile.TemporaryDirectory() as directory:
            journey.root = Path(directory)
            journey.invocation = invocation
            journey.env = {}

            def docker(operation, *options, create_cidfile):
                self.assertEqual(operation, "create")
                self.assertEqual(options[options.index("--pull") + 1], journey.pull_policy)
                self.assertIn(f"org.registrystack.invocation={invocation}", options)
                self.assertIn(f"coordinator-{invocation}-mailpit", options)
                receipt = Path(options[options.index("--cidfile") + 1])
                self.assertEqual(create_cidfile, receipt)
                self.assertEqual(receipt.parent.parent, native.container_receipts(journey.root, invocation))
                self.assertTrue(receipt.parent.with_suffix(".intent").is_file())
                receipt.write_text(container)
                return (container + "\n").encode()

            native.container_receipts(journey.root, invocation).mkdir()
            with patch.object(journey, "docker", side_effect=docker), patch.object(journey, "pin_docker"):
                self.assertEqual(journey.create_container("mailpit", "synthetic-image"), container)
                native.container_receipts(journey.root, invocation).rename(journey.root / "first")
                native.container_receipts(journey.root, invocation).mkdir()
                journey.pull_policy = "never"
                self.assertEqual(journey.create_container("mailpit", "synthetic-image"), container)

    def test_refused_docker_preflight_leaves_no_container_or_rstack_launch_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.bin, journey.rstack_install_root = journey.root / "bin", journey.root / "install"
            journey.log_index = 0
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            with patch.object(journey, "pin_docker", side_effect=RuntimeError("local Unix socket")), \
                    patch.object(native.subprocess, "run") as invoke:
                with self.assertRaisesRegex(RuntimeError, "local Unix socket"):
                    journey.create_container("mailpit", "synthetic-image")
                with self.assertRaisesRegex(RuntimeError, "local Unix socket"):
                    journey.ctl("rstack", "dev", "issuer", "project", track_run=True)
            invoke.assert_not_called()
            self.assertEqual(list(receipts.iterdir()), [])
            self.assertIsNone(native.read_launches(journey.root, journey.invocation)["issuer"])

    def test_synchronous_image_tool_records_launch_before_delegating_to_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            native.durable_json(receipts / "engine", DOCKER_BINDING)

            def execute(program, command, environment):
                self.assertEqual(program, DOCKER_COMMAND[0])
                self.assertEqual(command[:5], [*DOCKER_COMMAND, "run", "--rm"])
                cidfile = Path(command[command.index("--cidfile") + 1])
                self.assertTrue(cidfile.parent.with_suffix(".intent").is_file())
                self.assertEqual(cidfile.parent.parent, receipts)
                self.assertEqual(command[-2:], ["synthetic-image", "check"])

            with patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})), \
                    patch.object(native.os, "execve", side_effect=execute):
                native.run_image_tool(receipts, journey.invocation, ["synthetic-image", "check"])
            with patch.object(native.subprocess, "run") as invoke:
                self.assertEqual(native.cleanup_containers(journey.root, journey.invocation, {}),
                                 ["Docker container creation is unconfirmed"])
            invoke.assert_not_called()

    def test_released_messaging_package_failure_checks_exact_absence_before_earlier_cleanup(self):
        session_spec = importlib.util.spec_from_file_location(
            "reviewed_notice_session", SCRIPTS.parent / "examples/reviewed-notice/session.py")
        session = importlib.util.module_from_spec(session_spec)
        session_spec.loader.exec_module(session)
        issues = (None, "occupied name", "timeout", "signalled", "unmatched", "multiple",
                  "replaced intent", "replaced launch", "changed receipt", "other engine", "changed binding",
                  "nested invocation", "earlier unconfirmed launch", "success without CID")
        for issue in issues:
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.bin = journey.root / "bin"
                journey.bin.mkdir()
                journey.rstack_install_root = journey.root / "rstack-install"
                journey.log_index = 0
                receipts = native.container_receipts(journey.root, journey.invocation)
                receipts.mkdir()
                native.durable_json(receipts / "engine", DOCKER_BINDING)
                database = "c" * 64
                native.container_launch(receipts, "database").write_text(database)
                issuer, issuer_receipt = self.rstack_run(journey, "b" * 32)
                if issue != "nested invocation":
                    self.record(journey, issuer=dict(issuer_receipt, kind="rstack", confirmed=True))
                earlier = receipts / "earlier"
                if issue == "earlier unconfirmed launch":
                    native.container_launch(receipts, earlier.name)

                with patch.object(journey, "pin_docker", return_value={}), patch.object(journey, "docker"):
                    session.messaging_image_tools(journey, "ghcr.io/registrystack/messaging@sha256:" + "a" * 64)
                wrapper = journey.bin / "messagingctl"
                wrapper_command = shlex.split(wrapper.read_text().splitlines()[-1])[1:-1]
                suffix = "f" * 32
                launch = receipts / ("messagingctl-" + suffix)
                name = native.container_name(journey.invocation, launch.name)
                name_filter = f"name=^/{name}$"
                absence = []
                stopped = []
                removed = []
                engine = DOCKER_BINDING["engine"]

                def package(command, env):
                    nonlocal engine
                    self.assertEqual(command[0], str(wrapper))
                    self.assertEqual(command[1:4], ["--format", "json", "package"])
                    self.assertEqual(wrapper_command[1:5], [str(SCRIPTS / "test-real-services.py"),
                                     "--run-image-tool", str(receipts), journey.invocation])
                    if issue == "unmatched":
                        native.container_launch(receipts, "messagingctl-" + "e" * 32)
                    else:
                        with patch.dict(native.os.environ, env, clear=True):
                            native.run_image_tool(receipts, journey.invocation, [*wrapper_command[5:], *command[1:]])
                    if issue == "multiple":
                        native.container_launch(receipts, "messagingctl-" + "e" * 32)
                    elif issue == "replaced intent":
                        launch.with_suffix(".intent").rename(journey.root / "original-intent")
                        native.durable_write(launch.with_suffix(".intent"), "")
                    elif issue == "replaced launch":
                        shutil.copytree(launch.rename(journey.root / "original-launch"), launch)
                    elif issue == "changed receipt":
                        prepared = launch / "before-exec"
                        native.durable_json(prepared, dict(native.read_owned_json(prepared), name="other-name"))
                    elif issue == "other engine":
                        engine = "other-engine"
                    elif issue == "changed binding":
                        native.durable_json(receipts / "engine", dict(DOCKER_BINDING, engine="other-engine"))

                def execute(program, command, environment):
                    self.assertEqual(program, DOCKER_COMMAND[0])
                    self.assertEqual(command[:9], [*DOCKER_COMMAND, "run", "--rm", "--name", name,
                                                   "--cidfile", str(launch / "id")])
                    self.assertTrue(launch.with_suffix(".intent").is_file())
                    self.assertNotIn(native.IMAGE_TOOL_LAUNCH, environment)
                    self.assertIn(f"{native.DOCKER_INVOCATION_LABEL}={journey.invocation}", command)
                    self.assertEqual(command[command.index("--format"):][:3], ["--format", "json", "package"])

                def invoke(command, *, env, **kwargs):
                    nested = command[-3:] == ["dev", "issuer", "issuer-project"]
                    if command[0] == str(wrapper) or nested:
                        self.assertEqual(kwargs, {"capture_output": True, "timeout": 240, "check": False})
                        self.assertEqual(env.get(native.IMAGE_TOOL_LAUNCH), None if nested else suffix)
                        tool = "rstack" if nested else "messagingctl"
                        self.assertEqual(native.read_launches(journey.root, journey.invocation)["tool"], tool)
                        package([str(wrapper), "--format", "json", "package", "issuer-project"]
                                if nested else command, env)
                        if issue == "timeout":
                            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                        status = {"signalled": -15, "success without CID": 0}.get(issue, 42)
                        return subprocess.CompletedProcess(command, status, b"{}", b"")
                    if command[0] == str(journey.bin / "rstack"):
                        self.assertEqual(command[-3:], ["dev", "stop", issuer.name])
                        self.assertEqual(absence, [name_filter])
                        stopped.append(issuer.name)
                        issuer.rename(journey.root / "stopped-issuer")
                        return subprocess.CompletedProcess(command, 0, b"", b"")
                    self.assertEqual(command[:3], DOCKER_COMMAND)
                    operation = command[3:]
                    if operation[:2] == ["container", "ls"]:
                        self.assertEqual(operation, ["container", "ls", "--all", "--no-trunc", "--filter",
                                                     name_filter, "--format", "{{.ID}}"])
                        absence.append(name_filter)
                        return subprocess.CompletedProcess(command, 0, "d" * 64 if issue else "", "")
                    if operation[:2] == ["container", "inspect"]:
                        self.assertTrue(absence)
                        self.assertEqual(operation[-1], database)
                        return subprocess.CompletedProcess(command, 0, f"{database} {journey.invocation}", "")
                    self.assertEqual(operation, ["rm", "--force", "--volumes", database])
                    self.assertEqual(absence, [name_filter, name_filter])
                    removed.append(database)
                    return subprocess.CompletedProcess(command, 0, "", "")

                with patch.object(native.uuid, "uuid4", return_value=SimpleNamespace(hex=suffix)), \
                        patch.object(native.os, "execve", side_effect=execute) as execve, \
                        patch.object(native, "delegated_docker_environment", return_value={}), \
                        patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                        patch.object(native, "docker_engine", side_effect=lambda *args: engine), \
                        patch.object(native.subprocess, "run", side_effect=invoke):
                    if issue == "nested invocation":
                        with self.assertRaisesRegex(RuntimeError, "rstack launch is unconfirmed"):
                            journey.ctl("rstack", "dev", "issuer", "issuer-project", track_run=True)
                    elif issue == "success without CID":
                        journey.ctl("messagingctl", "package", "project")
                    else:
                        with self.assertRaisesRegex(RuntimeError, "messagingctl"):
                            journey.messaging_service(None)
                    if issue == "unmatched":
                        execve.assert_not_called()
                    else:
                        execve.assert_called_once()
                    failed = launch / "create-failed"
                    if issue is None or issue in ("occupied name", "earlier unconfirmed launch"):
                        self.assertEqual(native.read_owned_json(failed), {
                            "name": name, "engine": DOCKER_BINDING,
                            "launch": native.container_launch_identity(launch),
                        })
                        self.assertEqual(set(launch.iterdir()), {failed})
                        self.assertFalse((earlier / "create-failed").exists())
                    else:
                        self.assertFalse(failed.exists())
                    if issue is None:
                        journey.cleanup(False)
                        self.assertEqual(stopped, [issuer.name])
                        self.assertEqual(removed, [database])
                    else:
                        with self.assertRaisesRegex(RuntimeError, "unconfirmed|owned cleanup failed"):
                            journey.cleanup(False)
                        self.assertEqual(stopped, [])
                        self.assertEqual(removed, [])
                        self.assertEqual(absence, [name_filter] if issue == "occupied name" else [])

    def test_exited_docker_attachment_still_requires_container_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.bin = journey.root / "bin"
            journey.messaging_image = "synthetic-image"
            (journey.root / "logs").mkdir()
            receipts = native.container_receipts(journey.root, journey.invocation)
            receipts.mkdir()
            native.durable_json(receipts / "engine", DOCKER_BINDING)
            container = "c" * 64
            child = Mock()
            child.poll.return_value = 0

            def create(name, *options):
                self.assertEqual(name, "messaging-service")
                self.assertEqual(options[-3:], ("--runtime-config", "runtime.yaml", "serve"))
                native.container_launch(receipts, name).write_text(container)
                return container

            with patch.object(journey, "create_container", side_effect=create), \
                    patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})), \
                    patch.object(native.subprocess, "Popen", return_value=child) as popen, \
                    patch.object(native.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=0, stdout=f"{container} {journey.invocation}"),
                        SimpleNamespace(returncode=0, stdout=f"{container} {journey.invocation}"),
                        SimpleNamespace(returncode=0),
                    ]) as run:
                journey.spawn("messaging", "runtime.yaml", "messaging")
                journey.cleanup(True)
            self.assertEqual(popen.call_args.args[0], [*DOCKER_COMMAND, "start", "--attach", container])
            self.assertEqual(run.call_args.args[0], [*DOCKER_COMMAND, "rm", "--force", "--volumes", container])
            child.terminate.assert_not_called()

    def test_cleanup_only_removes_full_ids_with_exact_invocation_and_engine(self):
        invocation, stale = "a" * 32, "b" * 32
        owned, foreign, reused, absent = (letter * 64 for letter in "cdef")
        for issue in ("none", "label mismatch", "id mismatch", "engine mismatch"):
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                receipts = native.container_receipts(root, invocation)
                receipts.mkdir()
                native.container_launch(receipts, "owned").write_text(owned)
                native.container_launch(receipts, "absent").write_text(absent)
                if issue == "label mismatch":
                    native.container_launch(receipts, "foreign").write_text(foreign)
                if issue == "id mismatch":
                    native.container_launch(receipts, "unconfirmed").write_text(reused)
                native.durable_json(receipts / "engine", DOCKER_BINDING)
                engine = "other-engine" if issue == "engine mismatch" else "engine-a"

                def docker(args, **kwargs):
                    target = args[-1]
                    if "inspect" in args:
                        if target == absent:
                            return subprocess.CompletedProcess(args, 1, "", "")
                        identity = owned if target == reused else target
                        label = stale if target == foreign else invocation
                        return subprocess.CompletedProcess(args, 0, f"{identity} {label}\n", "")
                    return subprocess.CompletedProcess(args, 0, "", "")

                with patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                        patch.object(native, "docker_engine", return_value=engine), \
                        patch.object(native.subprocess, "run", side_effect=docker) as run:
                    failures = native.cleanup_containers(root, invocation, {})
                removals = [item.args[0] for item in run.call_args_list if "rm" in item.args[0]]
                if issue == "none":
                    self.assertEqual(removals, [[*DOCKER_COMMAND, "rm", "--force", "--volumes", owned]])
                    self.assertEqual(failures, [])
                    self.assertTrue(any(f"id={absent}" in item.args[0] for item in run.call_args_list))
                else:
                    self.assertEqual(removals, [])
                    self.assertTrue(failures)
                    if issue == "engine mismatch":
                        run.assert_not_called()

    def test_interrupted_container_creation_keeps_cleanup_incomplete(self):
        invocation = "a" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            receipts.mkdir()
            native.container_launch(receipts, "mailpit")
            with patch.object(native.subprocess, "run") as run:
                self.assertTrue(native.cleanup_containers(root, invocation, {}))
            run.assert_not_called()

    def test_settled_create_requires_exact_absence_before_earlier_cleanup(self):
        issues = (None, "occupied name", "listing failure", "engine mismatch", "engine changed during create",
                  "engine changed during listing", "binding changed", "replaced intent", "replaced launch",
                  "CID appeared", "success without CID", "signalled")
        for issue in issues:
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                journey.log_index = 0
                receipts = native.container_receipts(journey.root, journey.invocation)
                receipts.mkdir()
                native.durable_json(receipts / "engine", DOCKER_BINDING)
                owned = "c" * 64
                native.container_launch(receipts, "database").write_text(owned)
                name = f"coordinator-{journey.invocation}-mailpit"
                name_filter = f"name=^/{name}$"
                listing_issue = issue
                engine = "engine-a"
                removed = False

                def docker(args, **kwargs):
                    nonlocal engine, removed
                    self.assertEqual(args[:3], DOCKER_COMMAND)
                    operation = args[3:]
                    if operation[0] == "create":
                        self.assertEqual(operation[:3], ["create", "--name", name])
                        self.assertIn(f"{native.DOCKER_INVOCATION_LABEL}={journey.invocation}", operation)
                        self.assertEqual(native.read_launches(journey.root, journey.invocation)["tool"], "docker")
                        if issue == "engine changed during create":
                            engine = "other-engine"
                        status = {"success without CID": 0, "signalled": -15}.get(issue, 1)
                        return subprocess.CompletedProcess(args, status, b"", b"")
                    if operation[:2] == ["container", "ls"]:
                        exact_filter = operation[5]
                        self.assertEqual(operation, ["container", "ls", "--all", "--no-trunc", "--filter",
                                                     exact_filter, "--format", "{{.ID}}"])
                        self.assertIn(exact_filter, (name_filter, f"id={owned}"))
                        if exact_filter == name_filter:
                            if listing_issue == "engine changed during listing":
                                engine = "other-engine"
                            status = int(listing_issue == "listing failure")
                            output = "d" * 64 if listing_issue == "occupied name" else ""
                            return subprocess.CompletedProcess(args, status, output, "")
                        self.assertTrue(removed)
                        return subprocess.CompletedProcess(args, 0, "", "")
                    if operation[:2] == ["container", "inspect"]:
                        self.assertEqual(operation[-1], owned)
                        return subprocess.CompletedProcess(args, int(removed),
                                                           f"{owned} {journey.invocation}", "")
                    self.assertEqual(operation, ["rm", "--force", "--volumes", owned])
                    self.assertFalse(removed)
                    removed = True
                    return subprocess.CompletedProcess(args, 0, "", "")

                with patch.object(journey, "pin_docker"), \
                        patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                        patch.object(native, "docker_engine", side_effect=lambda *args: engine), \
                        patch.object(native.subprocess, "run", side_effect=docker) as run:
                    launch_error = (OSError, RuntimeError) if issue == "success without CID" else RuntimeError
                    with self.assertRaises(launch_error):
                        journey.create_container("mailpit", "synthetic-image")
                    failed_launch = receipts / "mailpit"
                    intent = failed_launch.with_suffix(".intent")
                    if issue == "engine mismatch":
                        engine = "other-engine"
                    elif issue == "engine changed during create":
                        engine = "engine-a"
                    elif issue == "binding changed":
                        engine = "other-engine"
                        native.durable_json(receipts / "engine", dict(DOCKER_BINDING, engine=engine))
                    elif issue == "replaced intent":
                        intent.rename(journey.root / "original-intent")
                        native.durable_write(intent, "")
                    elif issue == "replaced launch":
                        replacement = failed_launch.rename(journey.root / "original-launch")
                        shutil.copytree(replacement, failed_launch)
                    elif issue == "CID appeared":
                        (failed_launch / "id").write_text("d" * 64)
                    run.reset_mock()
                    if issue is not None:
                        with self.assertRaisesRegex(RuntimeError, "cleanup failed|completion is unconfirmed"):
                            journey.cleanup(False)
                        self.assertFalse(removed)
                    if issue in (None, "occupied name", "listing failure", "engine changed during listing"):
                        listing_issue = None
                        engine = "engine-a"
                        run.reset_mock()
                        journey.cleanup(False)
                        self.assertTrue(removed)
                        self.assertEqual(sum(name_filter in attempt.args[0] for attempt in run.call_args_list), 2)
                        journey.cleanup(False)
                    elif issue != "CID appeared":
                        run.assert_not_called()
                    self.assertTrue(intent.is_file())
                    self.assertTrue((receipts / "database" / "id").is_file())

    def test_restart_reaps_the_exact_child_and_records_the_next_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.bin = journey.root / "bin"
            (journey.root / "logs").mkdir()
            first, second = Mock(), Mock()
            first.poll.return_value = None

            def launch(*args, **kwargs):
                attempts = native.read_launches(journey.root, journey.invocation)["workers"]
                self.assertEqual(len(attempts), len(journey.children) + 1)
                return first if len(attempts) == 1 else second

            with patch.object(native.subprocess, "Popen", side_effect=launch):
                self.assertIs(journey.spawn("coordinator", "runtime.yaml", "coordinator"), first)
                journey.stop(first)
                self.assertIs(journey.spawn("coordinator", "runtime.yaml", "restarted"), second)
            first.terminate.assert_called_once_with()
            first.wait.assert_called_once_with(timeout=25)
            second.terminate.assert_not_called()

    def test_native_wait_failure_preserves_launch_intent_and_refuses_other_teardown(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            child = Mock()
            child.poll.return_value = None
            child.wait.side_effect = subprocess.TimeoutExpired("synthetic-worker", 1)
            intent = "b" * 32
            self.record(journey, workers=[intent])
            journey.children = {child: intent}
            with patch.object(native, "cleanup_containers", return_value=[]) as docker, \
                    self.assertRaisesRegex(RuntimeError, "worker exit is unconfirmed"):
                journey.cleanup(False)
            docker.assert_called_once_with(journey.root, journey.invocation, {}, verify_only=True)
            self.assertEqual(native.read_launches(journey.root, journey.invocation)["workers"], [intent])

    def test_failed_journey_recovers_then_cleans_its_managed_run(self):
        owned_run = "b" * 32
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            run_dir, receipt = self.rstack_run(journey, owned_run)
            self.record(journey, runs=[receipt])

            def stop(*args, **kwargs):
                calls.append(args)
                if args[-1] == "--recover":
                    run_dir.rename(run_dir.with_name("stopped"))
                return int(len(calls) == 1)

            journey.ctl = stop
            with patch.object(native, "cleanup_containers", return_value=[]):
                journey.cleanup(False)
        self.assertEqual(calls, [
            ("rstack", "dev", "stop", owned_run, "--clean"),
            ("rstack", "dev", "stop", owned_run, "--recover"),
            ("rstack", "dev", "stop", owned_run, "--clean"),
        ])

    def test_dev_issuer_run_stops_without_clean_flag(self):
        run = "b" * 32
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            run_dir, receipt = self.rstack_run(journey, run)
            self.record(journey, issuer={"kind": "rstack", "confirmed": True, **receipt})
            calls = []

            def ctl(*args, **kwargs):
                calls.append(args)
                if len(calls) == 1:
                    return 1
                run_dir.rename(run_dir.with_name("stopped"))
                return 0

            journey.ctl = ctl
            with patch.object(native, "cleanup_containers", return_value=[]):
                journey.cleanup(True)
                journey.cleanup(True)
            self.assertEqual(calls, [
                ("rstack", "dev", "stop", run),
                ("rstack", "dev", "stop", run, "--recover"),
            ])

    def test_an_auto_removed_owned_image_container_is_already_clean(self):
        self.assertEqual(self.cleanup_image_receipt(listing_status=0), [])

    def test_an_unavailable_container_listing_does_not_hide_cleanup_failure(self):
        self.assertTrue(self.cleanup_image_receipt(listing_status=1))

    def test_signalled_cleanup_inspection_cannot_count_as_container_absence(self):
        self.assertTrue(self.cleanup_image_receipt(listing_status=0, inspect_status=-15))

    def cleanup_image_receipt(self, listing_status, inspect_status=1):
        invocation = "a" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            receipts.mkdir()
            native.container_launch(receipts, "messagingctl").write_text("1" * 64)
            native.durable_json(receipts / "engine", DOCKER_BINDING)
            with patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                    patch.object(native, "docker_engine", return_value="engine-a"), \
                    patch.object(native.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=inspect_status), SimpleNamespace(returncode=listing_status, stdout=""),
                    ]) as run:
                failures = native.cleanup_containers(root, invocation, {})
            self.assertTrue(all("rm" not in item.args[0] for item in run.call_args_list))
            return failures

    def test_docker_redacts_multiple_role_passwords_from_command_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.log_index = 0
            fake = SimpleNamespace(
                returncode=1,
                stdout=b"migration=mig-secret-1\n",
                stderr=b"ERROR near PASSWORD 'run-secret-2'\n",
            )
            with patch.object(native.subprocess, "run", return_value=fake), \
                    patch.object(native, "docker_binding", return_value=DOCKER_BINDING), \
                    patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})):
                with self.assertRaises(RuntimeError):
                    journey.docker(
                        "exec", "-i", "db", "psql",
                        stdin=b"CREATE ROLE ...",
                        redact=("mig-secret-1", "run-secret-2"),
                    )
            log = (journey.root / "logs" / "command-001.txt").read_text(encoding="utf-8")
            self.assertNotIn("mig-secret-1", log)
            self.assertNotIn("run-secret-2", log)
            self.assertEqual(log.count("<redacted>"), 2)

    def test_tls_setup_uses_protected_psql_and_a_bounded_tls_check(self):
        for tls_ready in (True, False):
            with self.subTest(tls_ready=tls_ready), tempfile.TemporaryDirectory() as directory:
                journey = self.journey(directory)
                container = "c" * 64

                def tool(command, **kwargs):
                    if command[:2] == ["openssl", "req"] and "-x509" in command:
                        Path(command[command.index("-out") + 1]).write_text("synthetic certificate")
                    return subprocess.CompletedProcess(command, 0)

                def docker(*args, **kwargs):
                    if args[-1] == "SHOW ssl":
                        return b"on\n" if tls_ready else b"off\n"
                    if kwargs.get("stdin"):
                        self.assertIn(f"PGOPTIONS={PASSWORD_SETUP_OPTIONS}", args)
                        self.assertLess(args.index("--env"), args.index(container))
                        self.assertTrue(
                            b"CREATE ROLE casework_review" in kwargs["stdin"],
                            "TLS database setup did not create the Casework review role",
                        )
                    return b""

                with patch.object(journey, "run_tool", side_effect=tool), \
                        patch.object(journey, "docker", side_effect=docker) as invoke, \
                        patch.object(journey, "create_container", return_value=container), \
                        patch.object(native, "free_ports", return_value=(5432,)), \
                        patch.object(native, "docker_binding", return_value=DOCKER_BINDING), \
                        patch.object(native, "verified_docker", return_value=(DOCKER_COMMAND, {})), \
                        patch.object(native.time, "monotonic", side_effect=[0, 0, 30]), \
                        patch.object(native.time, "sleep", side_effect=RuntimeError("unexpected retry")):
                    if tls_ready:
                        url, certificate, identity = journey.tls_database("fixture")
                        self.assertEqual(native.urllib.parse.urlsplit(url).hostname, "127.0.0.1")
                        self.assertEqual((certificate, identity), ("synthetic certificate", container))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "journey database did not enable TLS"):
                            journey.tls_database("fixture")
                self.assertEqual(sum(bool(item.kwargs.get("stdin")) for item in invoke.call_args_list), 1)

    def test_mailpit_readiness_failure_is_bounded(self):
        journey = native.Journey.__new__(native.Journey)
        with patch.object(journey, "create_container", return_value="c" * 64), \
                patch.object(journey, "docker"), patch.object(native, "free_ports", return_value=(2525, 8080)), \
                patch.object(native.urllib.request, "urlopen", side_effect=OSError), \
                patch.object(native.time, "monotonic", side_effect=[0, 60]), \
                patch.object(native.time, "sleep", side_effect=RuntimeError("unexpected retry")), \
                self.assertRaisesRegex(RuntimeError, "Mailpit did not become ready"):
            journey.mailpit()

    def test_split_role_psql_sets_server_statement_log_options(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.env = {"PGOPTIONS": "inherited options", "PGSERVICE": "inherited service"}
            with patch.dict(os.environ, {"COORDINATOR_TEST_DATABASE_URL": "postgres://localhost/coordinator"}, clear=True), \
                    patch.object(journey, "ctl", return_value={"packageDigest": "test"}), \
                    patch.object(journey, "run_tool", return_value=subprocess.CompletedProcess([], 1)) as psql, \
                    self.assertRaisesRegex(RuntimeError, "owned split Coordinator role creation failed"):
                journey.coordinator_service(None, "deferred-appointment", journey.root, {}, 8080, "fixture")
            self.assertEqual(psql.call_args.args[0], ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-q"])
            environment = psql.call_args.kwargs["env"]
            self.assertEqual(environment.get("PGOPTIONS"), PASSWORD_SETUP_OPTIONS)
            self.assertNotIn("PGSERVICE", environment)
            self.assertTrue(psql.call_args.kwargs["input"].startswith(b"CREATE ROLE"))

    def test_coordinator_service_packages_projects_positionally(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = self.journey(directory)
            journey.review_policy_binding = {
                "id": "application-review",
                "version": "1",
                "digest": "sha256:" + "a" * 64,
            }
            reviewed_notice = native.REPO / "products/coordinator/examples/reviewed-notice"
            with patch.dict(os.environ, {"COORDINATOR_TEST_DATABASE_URL": "postgres://localhost/coordinator"}, clear=True), \
                    patch.object(journey, "ctl", return_value={"packageDigest": "test"}) as ctl, \
                    patch.object(journey, "run_tool", return_value=subprocess.CompletedProcess([], 1)), \
                    self.assertRaisesRegex(RuntimeError, "owned split Coordinator role creation failed"):
                journey.coordinator_service(
                    None,
                    "deferred-appointment",
                    journey.root,
                    {},
                    8080,
                    "fixture",
                    additional_projects=[("reviewed-notice", reviewed_notice)],
                )
            self.assertEqual(ctl.call_args_list, [
                call(
                    "coordinatorctl",
                    "package",
                    native.REPO / "products/coordinator/examples/deferred-appointment",
                    "--output",
                    journey.root / "coordinator-deferred-appointment-package",
                ),
                call(
                    "coordinatorctl",
                    "package",
                    journey.root / "bound-reviewed-notice",
                    "--output",
                    journey.root / "coordinator-reviewed-notice-package",
                ),
            ])

    def test_database_environment_refuses_url_options_instead_of_setting_them(self):
        with self.assertRaisesRegex(RuntimeError, "unsupported query settings"):
            native.database_environment("postgres://localhost/coordinator?options=-csearch_path=foreign", {})

    def test_native_cli_rejects_unsafe_arguments_before_running_tools(self):
        coordinator = "COORDINATOR_TEST_DATABASE_URL"
        messaging = "COORDINATOR_MESSAGING_TEST_DATABASE_URL"
        valid = {coordinator: "postgres://localhost/coordinator", messaging: "postgres://127.0.0.1/messaging"}
        for options, environment, message in (
            (["--wait-seconds", "0"], valid, "--wait-seconds must be between 1 and 1800"),
            ([], {}, f"set {coordinator} to a disposable local database"),
            ([], valid | {messaging: "postgres://example.invalid/messaging"}, f"{messaging} must identify"),
            ([], valid | {messaging: valid[coordinator]}, "use distinct disposable database URLs"),
        ):
            with self.subTest(message=message):
                self.assert_cli_refuses(options, environment, message)

    def assert_cli_refuses(self, options, environment, message):
        previous_umask = os.umask(0o077)
        try:
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(sys, "argv", ["test-real-services.py", *options]), \
                    patch.object(native, "cargo_metadata") as cargo, patch.object(native, "Journey") as launch, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                native.main()
            self.assertEqual(error.exception.code, 2)
            self.assertIn(message, stderr.getvalue())
            cargo.assert_not_called()
            launch.assert_not_called()
        finally:
            os.umask(previous_umask)


class SessionImageTests(unittest.TestCase):
    """Run the reviewed-notice start against a fake Docker command."""
    SESSION = SCRIPTS.parent / "examples/reviewed-notice/session.py"
    MESSAGING = "ghcr.io/registrystack/messaging@sha256:" + "a" * 64
    IMAGES = (native.POSTGRES_IMAGE, native.MAILPIT_IMAGE, MESSAGING)
    PULLS = [f"pull {native.POSTGRES_IMAGE}", f"pull {native.MAILPIT_IMAGE}",
             f"pull --platform linux/amd64 {MESSAGING}"]
    INTERRUPT = "kill -INT $PPID; kill -INT $$; exit 1"

    @contextlib.contextmanager
    def docker(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as daemon:
            root = Path(directory).resolve()
            daemon.bind(str(root / "engine.sock"))
            (root / "launchers").mkdir()
            (root / "tools").mkdir()
            native.durable_write(root / "launchers/docker",
                '#!/bin/sh\n'
                '[ "$1" = --host ] && shift 2\n'
                'for image; do :; done\n'
                f'cd {shlex.quote(str(root))} || exit 2\n'
                'printf "%s\\n" "$*" >> calls\n'
                'case "$*" in\n'
                '  "info --format {{.ID}}") echo engine-a ;;\n'
                '  "image inspect "*) grep -qxF "$image" held ;;\n'
                '  "pull "*)\n'
                '    ls -A session >> present-at-pull\n'
                '    echo "layer progress on stdout"\n'
                '    . ./on-pull\n'
                '    echo "$image" >> held ;;\n'
                '  *) exit 2 ;;\n'
                'esac\n', mode=0o700)
            (root / "held").touch()
            (root / "on-pull").touch()
            yield root

    def session(self, root, command, *options):
        environment = {**os.environ, "DOCKER_HOST": f"unix://{root / 'engine.sock'}",
                       "PATH": str(root / "launchers") + os.pathsep + os.environ["PATH"]}
        return subprocess.run([sys.executable, str(self.SESSION), command, "--session-dir", str(root / "session"),
                               *options], env=environment, capture_output=True, text=True, timeout=60, check=False)

    def start(self, root):
        # The directory of tools is empty, so a start that passes the images
        # ends at the first missing tool, before it launches anything.
        return self.session(root, "start", "--bin-dir", str(root / "tools"), "--messaging-image", self.MESSAGING)

    def calls(self, root, operation):
        return [line for line in (root / "calls").read_text().splitlines() if line.startswith(operation)]

    def assert_reached_the_supervisor(self, root, result):
        self.assertIn("reviewed-notice session failed. Cleanup completed.", result.stderr)
        self.assertIn("build rstack before running", (root / "session/session.json").read_text())
        # The supervisor holds its lock until it exits. Wait before the directory goes away.
        supervisor, = (root / "session").glob("supervisor-*.lock")
        with supervisor.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)

    def test_start_pulls_only_missing_images_before_it_writes_or_launches_anything(self):
        for held in ((), (native.POSTGRES_IMAGE,), self.IMAGES):
            with self.subTest(held=held), self.docker() as root:
                (root / "held").write_text("".join(image + "\n" for image in held))
                result = self.start(root)
                self.assert_reached_the_supervisor(root, result)
                self.assertEqual(self.calls(root, "pull"),
                                 [pull for pull in self.PULLS if not pull.endswith(tuple(held))])
                self.assertEqual(result.stdout, "")
                for image in self.IMAGES:
                    self.assertEqual(f"Downloading the container image {image}." in result.stderr, image not in held)
                self.assertEqual("layer progress on stdout" in result.stderr, held != self.IMAGES)
                if held != self.IMAGES:
                    self.assertEqual((root / "present-at-pull").read_text(), "")
                self.assertEqual({line.split()[0] for line in self.calls(root, "")}, {"info", "image", "pull"}
                                 if held != self.IMAGES else {"info", "image"})

    def test_start_pulls_held_images_too_when_the_reader_chose_a_platform(self):
        # Docker can hold an image for one platform only, and its inspect does not say so.
        with self.docker() as root, patch.dict(os.environ, {"DOCKER_DEFAULT_PLATFORM": "linux/amd64"}):
            (root / "held").write_text("".join(image + "\n" for image in self.IMAGES))
            self.assert_reached_the_supervisor(root, self.start(root))
            self.assertEqual(self.calls(root, "pull"), self.PULLS)

    def test_failed_or_cut_off_pull_names_the_image_and_leaves_nothing_to_settle(self):
        for reason, on_pull in (("failed", "exit 1"), ("signalled", "kill -TERM $$"),
                                ("interrupted with Ctrl-C", self.INTERRUPT)):
            with self.subTest(reason=reason), self.docker() as root:
                (root / "held").write_text(native.POSTGRES_IMAGE + "\n")
                (root / "on-pull").write_text(on_pull + "\n")
                result = self.start(root)
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertIn(f"cannot download the container image {native.MAILPIT_IMAGE}.", result.stderr)
                self.assertIn("Nothing was started", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(self.calls(root, "pull"), [self.PULLS[1]])
                self.assertEqual(list((root / "session").iterdir()), [])

                stopped = self.session(root, "stop")
                self.assertIn("no reviewed-notice session at", stopped.stderr)
                (root / "on-pull").write_text("")
                self.assert_reached_the_supervisor(root, self.start(root))
                self.assertEqual(self.calls(root, "pull"), [self.PULLS[1], *self.PULLS[1:]])

    def test_unavailable_docker_stops_the_start_before_it_writes_anything(self):
        with self.docker() as root:
            (root / "launchers/docker").write_text("#!/bin/sh\nexit 1\n")
            result = self.start(root)
            self.assertEqual((result.returncode, result.stdout), (1, ""))
            self.assertIn("Docker engine identity is unavailable. Nothing was started", result.stderr)
            self.assertEqual(list((root / "session").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
