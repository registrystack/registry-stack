# SPDX-License-Identifier: Apache-2.0
"""Focused contract boundaries for the maintained native service journey."""
import fcntl
import importlib.util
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

import yaml
from unittest.mock import Mock, call, patch
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
DOCKER_COMMAND = ["/synthetic/docker", "--host", "unix:///synthetic/docker.sock"]
DOCKER_BINDING = {"program": DOCKER_COMMAND[0], "host": DOCKER_COMMAND[-1], "engine": "engine-a"}
spec = importlib.util.spec_from_file_location("coordinator_native_journey", SCRIPTS / "test-real-services.py")
native = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(SCRIPTS))
try:
    spec.loader.exec_module(native)
finally:
    sys.path.pop(0)


class NativeFixtureContracts(unittest.TestCase):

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
                self.assertEqual((coordinator / "workflow.yaml").read_bytes(), workflow.read_bytes())
                runtime = json.loads((coordinator / "runtime.yaml").read_text())
                profile = runtime["deployment"]["authentication"]["accessProfiles"]["coordinator-producer"]
                self.assertEqual(profile["workflows"], ["reviewed-notice"])
                self.assertEqual(ctl.call_args_list, [
                    call("coordinatorctl", "explain", "--project", project),
                    call("rstack", "dev", "issuer", issuer_dir, track_run=True),
                ])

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

    def test_cli_consumer_keeps_flat_casework_and_nested_coordinator_reports(self):
        journey = native.Journey.__new__(native.Journey)
        journey.bin = Path("/synthetic/bin")
        journey.env = {}
        journey.log_index = 0
        with tempfile.TemporaryDirectory() as directory:
            journey.root = Path(directory)
            casework = {
                "ok": True,
                "command": "dev-token",
                "status": "complete",
                "apiVersion": "id.registrystack.org/formats/casework/report/v1alpha2",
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
        audience = facts["issuer"]["clientResources"][producer["id"]]
        resource = next(resource for resource in facts["issuer"]["resources"] if resource["audience"] == audience)
        self.assertEqual(audience, native.COORDINATOR_RESOURCE)
        self.assertEqual(set(producer["scopes"]), {"coordinator:start", "coordinator:operate"})
        self.assertEqual(set(producer["scopes"]), set(resource["scopes"]))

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
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "functions.rhai").write_text(source)
            native.bind_review_policy(project, binding)
            bound = (project / "functions.rhai").read_text()
        self.assertIn(binding["digest"], bound)
        self.assertEqual(source, bound.replace(binding["digest"], "sha256:" + "b" * 64))
        self.assertEqual((native.REPO / "products/coordinator/examples/reviewed-notice/functions.rhai").read_text(), source)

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
    def test_worker_launch_remains_unconfirmed_when_its_receipt_is_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            invocation, worker = "a" * 32, "b" * 32
            native.initialize_launches(root, invocation)
            self.assertTrue(native.workers_exited(root, invocation))
            native.write_launches(root, invocation, {"workers": [worker], "runs": [], "issuer": None})
            self.assertFalse(native.workers_exited(root, invocation))
            done = native.worker_receipts(root, invocation) / (worker + ".done")
            done.touch()
            self.assertTrue(native.workers_exited(root, invocation))

    def test_lost_worker_proof_refuses_before_stopping_other_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = native.Journey.__new__(native.Journey)
            journey.root, journey.invocation = Path(directory), "a" * 32
            native.initialize_launches(journey.root, journey.invocation)
            lost, live = "b" * 32, "c" * 32
            receipts = native.worker_receipts(journey.root, journey.invocation)
            (receipts / (live + ".pending")).touch()
            native.write_launches(journey.root, journey.invocation, {
                "workers": [lost, live], "runs": [], "issuer": None,
            })
            guard = Mock()
            guard.poll.return_value = None
            journey.children = {guard: receipts / (live + ".done")}
            journey.stop = Mock()
            with self.assertRaisesRegex(RuntimeError, "native worker exit is unconfirmed"):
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
                with self.assertRaises(subprocess.TimeoutExpired):
                    journey.ctl("rstack", "dev", "issuer", journey.root / "project", track_run=True)
            with self.assertRaisesRegex(RuntimeError, "issuer launch is unconfirmed"):
                native.confirmed_issuer(native.read_launches(journey.root, journey.invocation))

    def test_absent_rstack_run_needs_a_released_issuer_lock_before_other_teardown(self):
        with tempfile.TemporaryDirectory() as directory:
            journey = native.Journey.__new__(native.Journey)
            journey.root, journey.invocation = Path(directory), "a" * 32
            journey.env, journey.proxies, journey.children = {}, [], {}
            journey.ctl = Mock()
            native.initialize_launches(journey.root, journey.invocation)
            (journey.root / "rstack-runs").mkdir()
            lock_path = native.worker_receipts(journey.root, journey.invocation) / "issuer.lock"
            lock_path.touch()
            native.write_launches(journey.root, journey.invocation, {"workers": [], "runs": [], "issuer": {
                "kind": "rstack", "id": "b" * 32, "confirmed": True,
                "lock": native.issuer_lock_identity(lock_path.stat()),
            }})
            with patch.object(native, "cleanup_containers", return_value=[]) as docker, lock_path.open("r+") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.object(native.time, "monotonic", side_effect=(0, 6)):
                    with self.assertRaisesRegex(RuntimeError, "issuer exit is unconfirmed"):
                        journey.cleanup(False)
                docker.assert_not_called()
                fcntl.flock(held, fcntl.LOCK_UN)
                journey.cleanup(False)
            docker.assert_called_once()
            journey.ctl.assert_not_called()

    def test_reaped_guard_with_no_exit_receipt_still_fails_stop(self):
        journey = native.Journey.__new__(native.Journey)
        child = Mock()
        with tempfile.TemporaryDirectory() as directory:
            journey.children = {child: Path(directory) / ("a" * 32 + ".done")}
            with self.assertRaisesRegex(RuntimeError, "native worker exit is unconfirmed"):
                journey.stop(child)
        child.wait.assert_called_once_with(timeout=25)

    def test_unconfirmed_worker_or_issuer_prevents_other_teardown(self):
        for issue in ("worker", "issuer launch", "issuer receipt", "issuer stop"):
            with self.subTest(issue=issue), tempfile.TemporaryDirectory() as directory:
                journey = native.Journey.__new__(native.Journey)
                journey.root = Path(directory)
                journey.invocation, journey.env = "a" * 32, {}
                journey.proxies, journey.children = [Mock()], {}
                journey.issuer_root = journey.root / "thunderid"
                journey.issuer_command, journey.ctl = Mock(), Mock()
                native.initialize_launches(journey.root, journey.invocation)
                issuer_id = "00000000-0000-4000-8000-000000000001"
                issuer = {"kind": "thunderid", "id": issuer_id, "confirmed": issue != "issuer launch"}
                if issue == "issuer stop":
                    native.private(journey.issuer_root / "fixture.json", {"id": issuer_id})
                    journey.issuer_command.side_effect = RuntimeError("synthetic stop failure")
                workers = ["b" * 32] if issue == "worker" else []
                native.write_launches(journey.root, journey.invocation, {
                    "workers": workers, "runs": ["c" * 32], "issuer": issuer,
                })
                with patch.object(native, "cleanup_containers") as containers:
                    with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
                        journey.cleanup(False)
                containers.assert_not_called()
                journey.ctl.assert_not_called()
                journey.proxies[0].close.assert_not_called()
                if issue != "issuer stop":
                    journey.issuer_command.assert_not_called()
                self.assertEqual(native.read_launches(journey.root, journey.invocation)["issuer"], issuer)
                if issue == "issuer stop":
                    journey.issuer_command.side_effect = None
                    journey.ctl.return_value = 0
                    with patch.object(native, "cleanup_containers", return_value=[]) as containers:
                        journey.cleanup(False)
                    containers.assert_called_once()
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
                    environment["DOCKER_HOST"] = "ssh://synthetic.invalid"
                replies = [subprocess.CompletedProcess([], 0, f"unix://{alias}\n", ""),
                           subprocess.CompletedProcess([], 0, "engine-a\n", "")]
                with patch.object(native.shutil, "which", return_value=DOCKER_COMMAND[0]), \
                        patch.object(native.subprocess, "run", side_effect=replies) as run:
                    self.assertEqual(native.discover_docker(environment), dict(DOCKER_BINDING, host=host))
                discovery, probe = run.call_args_list
                self.assertEqual(discovery.args[0][:3], [DOCKER_COMMAND[0], "context", "inspect"])
                if context:
                    self.assertEqual(discovery.args[0][-2:], ["--", context])
                self.assertEqual(probe.args[0], [DOCKER_COMMAND[0], "--host", host, "info", "--format", "{{.ID}}"])
                self.assertEqual(probe.kwargs["env"], {"DOCKER_CONFIG": "/synthetic/config"})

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
                native.run_owned_docker(receipts, ["start", "a" * 64])
            execute.assert_called_once_with(DOCKER_COMMAND[0],
                [DOCKER_COMMAND[0], "--host", host, "start", "a" * 64], {})
            self.assertEqual(environment["DOCKER_CONTEXT"], "other")

    def test_cleanup_rechecks_the_engine_between_inspection_and_remove(self):
        invocation, container = "a" * 32, "b" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            (receipts / "mailpit").mkdir(parents=True)
            (receipts / "mailpit/id").write_text(container)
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

            def docker(operation, *options):
                self.assertEqual(operation, "create")
                self.assertIn(f"org.registrystack.invocation={invocation}", options)
                self.assertIn(f"coordinator-{invocation}-mailpit", options)
                receipt = Path(options[options.index("--cidfile") + 1])
                self.assertEqual(receipt.parent.parent, native.container_receipts(journey.root, invocation))
                receipt.write_text(container)
                return (container + "\n").encode()

            native.container_receipts(journey.root, invocation).mkdir()
            with patch.object(journey, "docker", side_effect=docker), patch.object(journey, "pin_docker"):
                self.assertEqual(journey.create_container("mailpit", "synthetic-image"), container)

    def test_cleanup_only_removes_full_ids_with_exact_invocation_and_engine(self):
        invocation, stale = "a" * 32, "b" * 32
        owned, foreign, reused, absent = (letter * 64 for letter in "cdef")
        for engine in ("engine-a", "other-engine"):
            with self.subTest(engine=engine), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                receipts = native.container_receipts(root, invocation)
                for label, container in zip(("owned", "foreign", "reused", "absent"),
                                            (owned, foreign, reused, absent), strict=True):
                    (receipts / label).mkdir(parents=True)
                    (receipts / label / "id").write_text(container)
                native.durable_json(receipts / "engine", DOCKER_BINDING)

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
                if engine == "engine-a":
                    self.assertEqual(removals, [[*DOCKER_COMMAND, "rm", "--force", "--volumes", owned]])
                    self.assertEqual(len(failures), 2)
                    self.assertTrue(any(f"id={absent}" in item.args[0] for item in run.call_args_list))
                else:
                    run.assert_not_called()
                    self.assertTrue(failures)

    def test_interrupted_container_creation_keeps_cleanup_incomplete(self):
        invocation = "a" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            (receipts / "mailpit").mkdir(parents=True)
            with patch.object(native.subprocess, "run") as run:
                self.assertTrue(native.cleanup_containers(root, invocation, {}))
            run.assert_not_called()

    def test_guard_records_exit_only_after_its_own_child_is_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            pending = Path(directory) / ("1" * 32 + ".pending")
            pending.touch()
            child = Mock()
            child.poll.return_value = None
            def wait(**kwargs):
                self.assertTrue(pending.exists())
                child.returncode = 0
                return 0
            child.wait.side_effect = wait
            with patch.object(native.subprocess, "Popen", return_value=child), \
                    patch.object(native.select, "select", return_value=([0], [], [])):
                native.watch_worker(pending, ["synthetic-worker"])
            child.terminate.assert_called_once_with()
            child.wait.assert_called_once_with(timeout=15)
            self.assertFalse(pending.exists())
            self.assertTrue(pending.with_suffix(".done").is_file())

    def test_lost_guard_preserves_pending_receipt_when_wait_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            pending = Path(directory) / ("1" * 32 + ".pending")
            pending.touch()
            child = Mock()
            child.poll.return_value = None
            child.wait.side_effect = subprocess.TimeoutExpired("synthetic-worker", 1)
            with patch.object(native.subprocess, "Popen", return_value=child), \
                    patch.object(native.select, "select", return_value=([0], [], [])):
                with self.assertRaises(subprocess.TimeoutExpired):
                    native.watch_worker(pending, ["synthetic-worker"])
            self.assertTrue(pending.is_file())
            self.assertFalse(pending.with_suffix(".done").exists())

    def test_failed_journey_recovers_then_cleans_its_managed_run(self):
        journey = native.Journey.__new__(native.Journey)
        journey.proxies, journey.children = [], {}
        journey.invocation, journey.env = "a" * 32, {}
        owned_run = "b" * 32
        calls = []

        def ctl(*args, **kwargs):
            calls.append(args)
            return int(len(calls) == 1)

        journey.ctl = ctl
        with tempfile.TemporaryDirectory() as directory:
            journey.issuer_root = journey.root = Path(directory)
            native.initialize_launches(journey.root, journey.invocation)
            native.write_launches(journey.root, journey.invocation, {"workers": [], "runs": [owned_run], "issuer": None})
            with patch.object(native, "cleanup_containers", return_value=[]):
                journey.cleanup(False)
        self.assertEqual(calls, [
            ("rstack", "dev", "stop", owned_run, "--clean"),
            ("rstack", "dev", "stop", owned_run, "--recover"),
            ("rstack", "dev", "stop", owned_run, "--clean"),
        ])

    def test_dev_issuer_run_stops_without_clean_flag(self):
        journey = native.Journey.__new__(native.Journey)
        journey.proxies, journey.children = [], {}
        journey.invocation, journey.env = "a" * 32, {}
        run = "b" * 32
        with tempfile.TemporaryDirectory() as directory:
            journey.issuer_root = journey.root = Path(directory)
            native.initialize_launches(journey.root, journey.invocation)
            run_dir = journey.root / "rstack-runs" / run
            native.private(run_dir / "worker.lock", "")
            lock = native.worker_receipts(journey.root, journey.invocation) / "issuer.lock"
            os.link(run_dir / "worker.lock", lock)
            native.write_launches(journey.root, journey.invocation, {"workers": [], "runs": [], "issuer": {
                "kind": "rstack", "confirmed": True, "id": run, "lock": native.issuer_lock_identity(lock.stat()),
            }})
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

    def cleanup_image_receipt(self, listing_status):
        invocation = "a" * 32
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipts = native.container_receipts(root, invocation)
            (receipts / "messagingctl").mkdir(parents=True)
            (receipts / "messagingctl/id").write_text("1" * 64)
            native.durable_json(receipts / "engine", DOCKER_BINDING)
            with patch.object(native, "docker_socket", return_value=(DOCKER_BINDING["host"], [1, 2])), \
                    patch.object(native, "docker_engine", return_value="engine-a"), \
                    patch.object(native.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=1), SimpleNamespace(returncode=listing_status, stdout=""),
                    ]) as run:
                failures = native.cleanup_containers(root, invocation, {})
            self.assertTrue(all("rm" not in item.args[0] for item in run.call_args_list))
            return failures

    def test_docker_redacts_multiple_role_passwords_from_command_logs(self):
        journey = native.Journey.__new__(native.Journey)
        journey.env = {}
        journey.invocation = "a" * 32
        journey.log_index = 0
        with tempfile.TemporaryDirectory() as directory:
            journey.root = Path(directory)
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


if __name__ == "__main__":
    unittest.main()
