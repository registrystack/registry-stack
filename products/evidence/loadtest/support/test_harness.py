from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("loadenv.py")
LOADTEST = MODULE_PATH.parent.parent
REPOSITORY = MODULE_PATH.parents[4]
SPEC = importlib.util.spec_from_file_location("loadtest_evidence", REPOSITORY / "scripts/loadtest/evidence.py")
assert SPEC and SPEC.loader
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)
LOADENV_SPEC = importlib.util.spec_from_file_location("loadtest_environment", MODULE_PATH)
assert LOADENV_SPEC and LOADENV_SPEC.loader
loadenv = importlib.util.module_from_spec(LOADENV_SPEC)
LOADENV_SPEC.loader.exec_module(loadenv)


RUN_ID = "0123456789abcdef0123456789abcdef"


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _token(expires_in: float, marker: str = "client") -> str:
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    claims = _b64url(json.dumps({"sub": f"synthetic-{marker}", "exp": int(time.time() + expires_in)}).encode())
    return f"{header}.{claims}.{_b64url(b'synthetic-signature-' + marker.encode())}"


def _owned_root(repository: Path, build_profile: str = "release") -> tuple[Path, Path]:
    root = repository / "products/evidence/loadtest/.run"
    (root / "project").mkdir(parents=True)
    (root / ".launcher-owned").write_text(f"{loadenv.MARKER}\n", encoding="ascii")
    evidencectl = repository / "target" / build_profile / "evidencectl"
    evidencectl.parent.mkdir(parents=True, exist_ok=True)
    (repository / "target" / build_profile / "rstack").write_text("", encoding="utf-8")
    return root, evidencectl


def _write_environment(root: Path, executable: Path, **overrides: object) -> dict[str, object]:
    environment: dict[str, object] = {
        "evidence_url": "http://127.0.0.1:1234",
        "evidencectl": str(executable),
        "rstack": str(executable.parent / "rstack"),
        "run_id": RUN_ID,
        "build_profile": "release",
        "project": str(root / "project"),
        "clients": 3,
        "runtime_library_path": "",
        "mock": {"pid": 4242, "port": 4711},
    }
    environment.update(overrides)
    (root / "env.json").write_text(json.dumps(environment), encoding="utf-8")
    return environment


class EvidenceStub:
    """A loopback stand-in for Evidence that records only what the tests assert on."""

    def __init__(
        self, limit_after: int | None = None, limited_code: str = "evidence.rate-limited", retry_after: str = "1"
    ) -> None:
        self.requests: list[dict[str, object]] = []
        self.lock = threading.Lock()
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                with stub.lock:
                    stub.requests.append(
                        {"authorization": self.headers.get("Authorization"), "accept": self.headers.get("Accept"), "body": body}
                    )
                    count = len(stub.requests)
                subject = body["subjects"][0]["selector"]["values"]["record-id"]
                if limit_after is not None and count > limit_after:
                    self._reply(429, "application/problem+json", {"code": limited_code}, {"Retry-After": retry_after})
                elif subject.startswith("lt-absent-"):
                    self._reply(503, "application/problem+json", {"code": "source.unavailable"})
                else:
                    self._reply(
                        200,
                        "application/jose+json",
                        {
                            "protected": _b64url(b'{"alg":"ES256","typ":"evidence+jws"}'),
                            "payload": _b64url(json.dumps({"requirement": body["requirement"]}).encode()),
                            "signature": _b64url(b"synthetic-signature"),
                        },
                    )

            def _reply(self, status: int, content_type: str, value: object, headers: dict[str, str] | None = None) -> None:
                payload = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                for name, header in (headers or {}).items():
                    self.send_header(name, header)
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, _format: str, *args: object) -> None:
                _ = args

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        except PermissionError as error:
            raise unittest.SkipTest("loopback sockets are unavailable in this sandbox") from error
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "EvidenceStub":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}"


class EvidenceHarnessTests(unittest.TestCase):
    def test_profiles_pin_arrival_rates_recovery_and_expected_refusals(self) -> None:
        workload = (LOADTEST / "lib/workload.js").read_text(encoding="utf-8")
        steady = (LOADTEST / "profiles/steady.js").read_text(encoding="utf-8")
        burst = (LOADTEST / "profiles/burst.js").read_text(encoding="utf-8")
        limiter = (LOADTEST / "profiles/limiter.js").read_text(encoding="utf-8")
        runner = (LOADTEST / "run.sh").read_text(encoding="utf-8")
        self.assertIn("exec.scenario.iterationInTest % authorizations.length", workload)
        self.assertIn("new Uint8Array(32)", workload)
        self.assertIn("http.expectedStatuses(...expected)", workload)
        self.assertIn("'evidence_absent', [503]", workload)
        self.assertIn("problemCode(r) === 'source.unavailable'", workload)
        self.assertIn("executor: 'constant-arrival-rate'", steady)
        self.assertIn("http_req_failed: ['rate==0']", steady)
        self.assertIn("dropped_iterations: ['count==0']", steady)
        self.assertIn("'http_reqs{status:429}': ['count==0']", steady)
        self.assertIn("recovery:", burst)
        self.assertIn("'http_req_failed{scenario:recovery}'", burst)
        self.assertIn("checks: ['rate>0.99']", burst)
        self.assertIn("'checks{scenario:recovery}': ['rate==1']", burst)
        self.assertIn("'http_reqs{status:429}': ['count>0']", limiter)
        self.assertIn("--http-debug | --http-debug=* | --system-tags | --system-tags=*", runner)
        self.assertIn("K6_HTTP_DEBUG", runner)
        self.assertIn("<= 240", runner)
        self.assertIn("0.9*int(sys.argv[2])", runner)
        for profile in ("smoke", "steady", "burst", "limiter"):
            source = (LOADTEST / f"profiles/{profile}.js").read_text(encoding="utf-8")
            self.assertIn("'../../../../scripts/loadtest/k6/config.js'", source)
            self.assertIn("systemTags: SAFE_SYSTEM_TAGS", source)
            self.assertNotIn("sleep(", source)

    def _run_profile(self, profile: str, origin: str, root: Path, clients: int = 3) -> tuple[Path, list[Path]]:
        artifacts = root / "artifacts"
        artifacts.mkdir()
        subjects = root / "subjects.txt"
        absent = root / "absent.txt"
        subjects.write_text("".join(f"{loadenv.subject_id(i)}\n" for i in range(1, 6)), encoding="utf-8")
        absent.write_text("".join(f"{loadenv.absent_id(i)}\n" for i in range(1, 3)), encoding="utf-8")
        headers = []
        for index in range(clients):
            header = root / f"loadtest-{index:03d}.header"
            header.write_text(f"Authorization: Bearer {_token(300, f'client{index}')}\n", encoding="ascii")
            header.chmod(0o600)
            headers.append(header)
        listing = root / "header-files.txt"
        listing.write_text("".join(f"{path}\n" for path in headers), encoding="utf-8")
        samples = artifacts / "k6-samples.json"
        command = ["k6", "run", "--quiet", "--out", f"json={samples}"]
        for name, value in {
            "EVIDENCE_URL": origin,
            "HEADER_FILES_LIST": listing,
            "SUBJECTS_FILE": subjects,
            "ABSENT_FILE": absent,
            "REQUIREMENT": loadenv.REQUIREMENT,
            "SELECTOR_PROFILE": loadenv.SELECTOR_PROFILE,
            "PURPOSE": loadenv.PURPOSE,
            "K6_SUMMARY_PATH": artifacts / "k6-summary.json",
        }.items():
            command.extend(["-e", f"{name}={value}"])
        command.append(str(LOADTEST / f"profiles/{profile}.js"))
        result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        safety = artifacts / "safety.json"
        evidence.assert_safe(
            argparse.Namespace(
                artifact_dir=artifacts,
                samples=samples,
                secret_file=headers,
                seed_pool=[subjects, absent],
                out=safety,
            )
        )
        self.assertTrue(json.loads(safety.read_text(encoding="utf-8"))["safe"])
        self.assertIsNone(evidence._sample_summary(samples)["tagViolation"])
        return artifacts, headers

    @unittest.skipUnless(shutil.which("k6"), "k6 is not installed")
    def test_smoke_rotates_clients_with_fresh_nonces_and_leaves_no_identifiers(self) -> None:
        with EvidenceStub() as stub, tempfile.TemporaryDirectory() as directory:
            artifacts, headers = self._run_profile("smoke", stub.origin, Path(directory))
            samples = (artifacts / "k6-samples.json").read_text(encoding="utf-8")
            expected_authorizations = {path.read_text(encoding="ascii").strip()[len("Authorization: ") :] for path in headers}
        self.assertEqual(len(stub.requests), 12)
        self.assertEqual({request["authorization"] for request in stub.requests}, expected_authorizations)
        self.assertEqual({request["accept"] for request in stub.requests}, {"application/jose+json"})
        nonces = [request["body"]["requestNonce"] for request in stub.requests]  # type: ignore[index]
        self.assertEqual(len(set(nonces)), len(nonces))
        for nonce in nonces:
            self.assertEqual(len(nonce), 43)
            self.assertEqual(len(base64.urlsafe_b64decode(nonce + "=")), 32)
        bodies = [request["body"] for request in stub.requests]
        self.assertEqual({body["requirement"] for body in bodies}, {loadenv.REQUIREMENT})  # type: ignore[index]
        absent = [
            body
            for body in bodies
            if body["subjects"][0]["selector"]["values"]["record-id"].startswith("lt-absent-")  # type: ignore[index]
        ]
        self.assertEqual(len(absent), 2)
        for identifier in ("lt-subject-", "lt-absent-", "requestNonce", "Bearer"):
            self.assertNotIn(identifier, samples)

    @unittest.skipUnless(shutil.which("k6"), "k6 is not installed")
    def test_limiter_requires_a_rate_limited_response(self) -> None:
        with EvidenceStub(limit_after=10) as stub, tempfile.TemporaryDirectory() as directory:
            self._run_profile("limiter", stub.origin, Path(directory))
        self.assertEqual(len(stub.requests), 20)
        self.assertEqual(len({request["authorization"] for request in stub.requests}), 1)

    @unittest.skipUnless(shutil.which("k6"), "k6 is not installed")
    def test_limiter_fails_when_the_refusal_is_not_evidence_rate_limited(self) -> None:
        # A 429 with another problem code or retry delay does not prove the Evidence limiter.
        for name, stub_options in (
            ("problem code", {"limited_code": "service.unavailable"}),
            ("retry delay", {"retry_after": "5"}),
        ):
            with self.subTest(name):
                with EvidenceStub(limit_after=10, **stub_options) as stub, tempfile.TemporaryDirectory() as directory:
                    with self.assertRaises(AssertionError):
                        self._run_profile("limiter", stub.origin, Path(directory))

    @unittest.skipUnless(shutil.which("k6"), "k6 is not installed")
    def test_smoke_fails_when_an_unknown_subject_is_answered(self) -> None:
        # A stub that never refuses must fail the absent-subject check.
        with EvidenceStub() as stub, tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(AssertionError):
                with unittest.mock.patch.object(loadenv, "absent_id", loadenv.subject_id):
                    self._run_profile("smoke", stub.origin, Path(directory))

    def test_local_project_adds_a_bounded_synthetic_source_and_refuses_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            source_openapi = root / "source.openapi.yaml"
            loadenv.render_openapi(LOADTEST / "project/source.openapi.yaml", 4711, source_openapi)
            pool = root / "pool"
            canonical = REPOSITORY / "products/evidence/examples/standalone"
            loadenv.local_project(canonical, project, pool, source_openapi, 4711, 3)
            plan = (project / "mocks/source.yaml").read_text(encoding="utf-8")
            self.assertEqual(plan.count("      - name: lt-subject-"), loadenv.SUBJECTS)
            self.assertLessEqual(loadenv.SUBJECTS, 256, "evidencectl source mock allows 256 cases per operation")
            self.assertEqual(len(list((project / "mocks/cases").glob("*.json"))), loadenv.SUBJECTS)
            case = json.loads((project / "mocks/cases/lt-subject-0005.json").read_text(encoding="utf-8"))
            self.assertEqual(case["total"], 1)
            self.assertEqual(case["record"]["record_id"], "lt-subject-0005")
            self.assertTrue(case["record"]["birth_date"].startswith("201"))
            self.assertEqual(case["record"]["address_canary"], loadenv.PRIVATE_SOURCE_CANARY)
            facts = json.loads((pool / "pool-facts.json").read_text(encoding="utf-8"))
            self.assertEqual(facts, {"subjects": 200, "adultSubjects": 160, "minorSubjects": 40, "absentSubjects": 50})
            subjects = (pool / "subjects.txt").read_text(encoding="utf-8").split()
            absent = (pool / "absent.txt").read_text(encoding="utf-8").split()
            private_canaries = (pool / "private-canaries.txt").read_text(encoding="utf-8").split()
            self.assertEqual(len(subjects), 200)
            self.assertFalse(set(subjects) & set(absent))
            self.assertEqual(private_canaries, [loadenv.PRIVATE_SOURCE_CANARY])
            self.assertEqual(
                (project / "evidence.yaml").read_text(encoding="utf-8"),
                (canonical / "evidence.yaml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                "origin: http://127.0.0.1:4711",
                (project / "local-target.yaml").read_text(),
            )
            self.assertIn(
                "allowedClients:\n        - loadtest-001\n        - loadtest-002\n        - loadtest-003\n        maximum",
                (project / "local-target.yaml").read_text(),
            )
            self.assertFalse((project / "access").exists())
            # The local target names this file, so `check` needs it. The run compiles
            # its own authority from the plan.
            self.assertTrue((project / "dev-authority.yaml").is_file())
            for directory in ("fixtures", "functions", "projections", "schemas", "adapter-packs"):
                self.assertTrue((project / directory).is_dir(), directory)
            dev_plan = (project / "dev.yaml").read_text(encoding="utf-8")
            self.assertIn("kind: RStackDev", dev_plan)
            self.assertIn("issuer: run", dev_plan)
            self.assertNotIn("products:", dev_plan)
            self.assertIn(f'audiences:\n  evidence: "{loadenv.DEV_AUDIENCE}"\n', dev_plan)
            self.assertIn("journeyFile: dev-journeys.yaml", dev_plan)
            self.assertEqual(dev_plan.count("roles: [standalone-service]"), 3)
            self.assertEqual((project / "service.yaml").read_bytes(), (canonical / "service.yaml").read_bytes())
            for client in ("loadtest-001", "loadtest-002", "loadtest-003"):
                self.assertIn(f"  {client}:\n", dev_plan)
            self.assertNotIn("loadtest-004", dev_plan)
            scenario = (project / "dev-journeys.yaml").read_text(encoding="utf-8")
            self.assertIn("as: loadtest-001", scenario)
            self.assertIn("record-id: lt-subject-0001", scenario)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.local_project(canonical, project, root / "second-pool", source_openapi, 4711, 3)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.local_project(
                    root / "missing",
                    root / "second-project",
                    root / "third-pool",
                    source_openapi,
                    4711,
                    3,
                )

    def test_birth_dates_are_deterministic_and_minors_stay_minors_for_years(self) -> None:
        for index in range(1, loadenv.SUBJECTS + 1):
            year = int(loadenv.date_of_birth(index)[:4])
            if index % loadenv.MINOR_EVERY == 0:
                self.assertGreaterEqual(year, 2012)
            else:
                self.assertLessEqual(year, 1999)
        self.assertEqual(loadenv.date_of_birth(7), loadenv.date_of_birth(7))

    def test_openapi_template_names_the_mock_origin_once(self) -> None:
        template = LOADTEST / "project/source.openapi.yaml"
        self.assertEqual(template.read_text(encoding="utf-8").count(loadenv.OPENAPI_PLACEHOLDER), 1)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "source.openapi.yaml"
            loadenv.render_openapi(template, 4711, output)
            rendered = output.read_text(encoding="utf-8")
            self.assertIn("url: http://127.0.0.1:4711\n", rendered)
            self.assertNotIn("MOCK_PORT", rendered)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.render_openapi(output, 4711, Path(directory) / "again.yaml")

    def test_bundle_rate_limits_read_exactly_one_value_per_key(self) -> None:
        bundle = "rateLimits:\n  requestsPerPrincipalPerMinute: 60\n  burstPerPrincipal: 10\n  failedSelectorAttemptsPerPrincipalAuthorityPerMinute: 10\n"
        self.assertEqual(
            loadenv.bundle_rate_limits(bundle),
            {
                "requestsPerPrincipalPerMinute": 60,
                "burstPerPrincipal": 10,
                "failedSelectorAttemptsPerPrincipalAuthorityPerMinute": 10,
            },
        )
        self.assertEqual(loadenv.bundle_rate_limits(json.dumps({"rateLimits": loadenv.bundle_rate_limits(bundle)}))["burstPerPrincipal"], 10)
        with self.assertRaises(loadenv.LoadtestError):
            loadenv.bundle_rate_limits(bundle.replace("  burstPerPrincipal: 10\n", ""))

    def test_client_count_is_bounded(self) -> None:
        self.assertEqual(loadenv.client_ids(2), ["loadtest-001", "loadtest-002"])
        for count in (0, loadenv.MAXIMUM_CLIENTS + 1):
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.client_ids(count)

    def _fake_rstack(self, path: Path, header: Path, report: dict[str, object]) -> None:
        path.write_text(
            f"#!/bin/sh\nprintf '%s\\n' '{json.dumps(report)}'\n",
            encoding="utf-8",
        )
        path.chmod(0o700)

    def test_dev_header_must_be_the_owned_private_session_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            header = state / "runs" / RUN_ID / "tokens" / "loadtest-001.header"
            header.parent.mkdir(parents=True)
            header.write_text("Authorization: Bearer header.payload.signature\n", encoding="ascii")
            header.chmod(0o600)
            fake = Path(directory) / "rstack"
            good = {"alias": "loadtest-001", "credentials": [{"product": "evidence", "header_file": str(header)}]}
            self._fake_rstack(fake, header, good)
            self.assertEqual(loadenv.fresh_header(fake, RUN_ID, state, "loadtest-001"), header.resolve())
            for bad in (
                {"alias": "loadtest-001", "credentials": []},
                {"alias": "loadtest-001", "credentials": [good["credentials"][0], good["credentials"][0]]},
                {"alias": "loadtest-001"},
            ):
                self._fake_rstack(fake, header, bad)
                with self.assertRaises(loadenv.LoadtestError):
                    loadenv.fresh_header(fake, RUN_ID, state, "loadtest-001")
            self._fake_rstack(fake, header, good)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.fresh_header(fake, "not-a-run-id", state, "loadtest-001")
            header.chmod(0o644)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.fresh_header(fake, RUN_ID, state, "loadtest-001")

    def _fake_token_rstack(self, rstack: Path, expires_in: int) -> None:
        # Writes one owner-only header per requested person, then reports it
        # the way `rstack dev token` does.
        rstack.write_text(
            "#!/usr/bin/env python3\n"
            "import base64, json, os, sys, time\n"
            "args = sys.argv[1:]\n"
            "client = args[args.index('--as') + 1]\n"
            "run_id = args[args.index('token') + 1]\n"
            "b = lambda v: base64.urlsafe_b64encode(v).rstrip(b'=').decode()\n"
            f"claims = b(json.dumps({{'exp': int(time.time()) + {expires_in}}}).encode())\n"
            "path = os.path.join(os.environ['RSTACK_DEV_STATE_DIR'], 'runs', run_id, 'tokens', client + '.header')\n"
            "os.makedirs(os.path.dirname(path), exist_ok=True)\n"
            "fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n"
            "os.write(fd, ('Authorization: Bearer ' + b(b'{}') + '.' + claims + '.' + b(client.encode()) + '\\n').encode())\n"
            "os.close(fd)\n"
            "print(json.dumps({'alias': client, 'credentials': [{'product': 'evidence', 'header_file': path}]}))\n",
            encoding="utf-8",
        )
        rstack.chmod(0o700)

    def test_fresh_headers_fetch_every_client_and_refuse_short_lived_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory).resolve()
            root, evidencectl = _owned_root(repository)
            rstack = evidencectl.parent / "rstack"
            _write_environment(root, evidencectl)
            self._fake_token_rstack(rstack, 300)
            listing = loadenv.fresh_headers(root, repository)
            paths = listing.read_text(encoding="utf-8").split()
            self.assertEqual([Path(path).name for path in paths], [f"loadtest-00{i}.header" for i in (1, 2, 3)])
            self.assertEqual(listing.stat().st_mode & 0o077, 0)
            self.assertNotIn("Bearer", listing.read_text(encoding="utf-8"))
            self._fake_token_rstack(rstack, 120)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.fresh_headers(root, repository)

    def test_describe_accepts_only_the_recorded_build_of_this_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory).resolve()
            root, evidencectl = _owned_root(repository)
            evidencectl.write_text("", encoding="utf-8")
            library = repository / "fips"
            library.mkdir()
            environment = _write_environment(root, evidencectl, runtime_library_path=str(library))
            self.assertEqual(
                loadenv.describe(root, repository),
                (
                    "http://127.0.0.1:1234",
                    str(evidencectl.parent / "rstack"),
                    RUN_ID,
                    str(root / "state"),
                    "3",
                    str(library),
                ),
            )
            for override in ({"build_profile": "debug"}, {"clients": 0}, {"run_id": "short"}, {"evidence_url": "http://192.0.2.1:1234"}):
                _write_environment(root, evidencectl, **{**environment, **override})
                with self.assertRaises(loadenv.LoadtestError):
                    loadenv.describe(root, repository)
            (root / ".launcher-owned").write_text("registry-stack-breg-loadtest-v2\n", encoding="ascii")
            _write_environment(root, evidencectl, **environment)
            with self.assertRaises(loadenv.LoadtestError):
                loadenv.describe(root, repository)

    def test_mock_pid_is_returned_only_for_the_exact_launched_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory).resolve()
            root, evidencectl = _owned_root(repository)
            _write_environment(root, evidencectl)
            project = str((root / "project").resolve())
            expected = loadenv.mock_command(evidencectl, 4711)
            self.assertEqual(
                expected, f"{evidencectl} source mock serve --config mocks/source.yaml --http-addr 127.0.0.1:4711"
            )
            with (
                unittest.mock.patch.object(loadenv, "_process_command", return_value=expected),
                unittest.mock.patch.object(loadenv, "_process_cwd", return_value=project),
            ):
                self.assertEqual(loadenv.owned_mock_pid(root), 4242)
            with (
                unittest.mock.patch.object(loadenv, "_process_command", return_value=expected),
                unittest.mock.patch.object(loadenv, "_process_cwd", return_value="/tmp/another-project"),
            ):
                self.assertIsNone(loadenv.owned_mock_pid(root))
            with (
                unittest.mock.patch.object(loadenv, "_process_command", return_value="/usr/bin/unrelated"),
                unittest.mock.patch.object(loadenv, "_process_cwd", return_value=project),
            ):
                self.assertIsNone(loadenv.owned_mock_pid(root))
            with (
                unittest.mock.patch.object(loadenv, "_process_command", return_value=""),
                unittest.mock.patch.object(loadenv, "_process_cwd", return_value=""),
            ):
                self.assertIsNone(loadenv.owned_mock_pid(root))

    def test_process_cwd_reads_a_live_process_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            child = subprocess.Popen(["sleep", "30"], cwd=directory)
            try:
                self.assertEqual(loadenv._process_cwd(child.pid), str(Path(directory).resolve()))
            finally:
                child.kill()
                child.wait()
            self.assertEqual(loadenv._process_cwd(child.pid), "")

    def test_process_cwd_reads_proc_on_linux_without_lsof(self) -> None:
        with (
            unittest.mock.patch.object(loadenv.sys, "platform", "linux"),
            unittest.mock.patch.object(loadenv.os, "readlink", return_value="/tmp/project") as readlink,
            unittest.mock.patch.object(loadenv.subprocess, "run") as run,
        ):
            self.assertEqual(loadenv._process_cwd(4242), "/tmp/project")
        readlink.assert_called_once_with("/proc/4242/cwd")
        run.assert_not_called()
        with (
            unittest.mock.patch.object(loadenv.sys, "platform", "linux"),
            unittest.mock.patch.object(loadenv.os, "readlink", side_effect=FileNotFoundError()),
        ):
            self.assertEqual(loadenv._process_cwd(4242), "")

    def test_process_cwd_names_lsof_when_it_is_missing_elsewhere(self) -> None:
        with (
            unittest.mock.patch.object(loadenv.sys, "platform", "darwin"),
            unittest.mock.patch.object(loadenv.subprocess, "run", side_effect=FileNotFoundError(2, "missing", "lsof")),
        ):
            with self.assertRaisesRegex(loadenv.LoadtestError, "lsof is required"):
                loadenv._process_cwd(4242)

    def test_environment_records_only_non_secret_facts_and_integer_pool_summary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory).resolve()
            root, evidencectl = _owned_root(repository)
            evidencectl.write_text("", encoding="utf-8")
            rstack = evidencectl.parent / "rstack"
            project = root / "project"
            runtime = root / "state/runs" / RUN_ID / "evidence-candidate/runtime.yaml"
            (runtime.parent / "bundle").mkdir(parents=True)
            runtime.write_text("kind: EvidenceRuntimeConfig\n", encoding="utf-8")
            (runtime.parent / "bundle/evidence.yaml").write_text(
                "rateLimits:\n  burstPerPrincipal: 16\n"
                "  failedSelectorAttemptsPerPrincipalAuthorityPerMinute: 10\n"
                "  requestsPerPrincipalPerMinute: 60\n",
                encoding="utf-8",
            )
            (root / "pool").mkdir()
            (root / "pool/pool-facts.json").write_text(json.dumps({"subjects": 200}), encoding="utf-8")
            report = root / "dev-report.json"
            ready = {
                "run_id": RUN_ID,
                "products": {"evidence": "http://127.0.0.1:5555"},
                "runtimeConfigs": {"evidence": str(runtime)},
                "scenarios": [{"id": "ask-adult-status", "result": "passed"}],
            }
            expected = loadenv.mock_command(evidencectl, 4711)
            with (
                unittest.mock.patch.object(loadenv, "_process_command", return_value=expected),
                unittest.mock.patch.object(loadenv, "_process_cwd", return_value=str(project.resolve())),
            ):
                for stale in (
                    {key: value for key, value in ready.items() if key != "run_id"},
                    {**ready, "run_id": "short"},
                    {**ready, "products": {"evidence": "http://192.0.2.1:5555"}},
                    {key: value for key, value in ready.items() if key != "runtimeConfigs"},
                    {**ready, "runtimeConfigs": {"evidence": str(root / "missing.yaml")}},
                ):
                    report.write_text(json.dumps(stale), encoding="utf-8")
                    with self.assertRaises(loadenv.LoadtestError):
                        loadenv.write_environment(root, report, rstack, evidencectl, "release", "", 4242, 4711, 3)
                report.write_text(json.dumps(ready), encoding="utf-8")
                loadenv.write_environment(root, report, rstack, evidencectl, "release", "", 4242, 4711, 3)
            environment = json.loads((root / "env.json").read_text(encoding="utf-8"))
            self.assertEqual(environment["evidence_url"], "http://127.0.0.1:5555")
            self.assertEqual(environment["run_id"], RUN_ID)
            self.assertEqual(environment["mock"], {"pid": 4242, "port": 4711})
            self.assertEqual(environment["clients"], 3)
            summary = json.loads((root / "pool/pool-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["loadClients"], 3)
            self.assertEqual(summary["requestsPerPrincipalPerMinute"], 60)
            self.assertEqual(evidence._seed_counts(root / "pool/pool-summary.json"), summary)
            with unittest.mock.patch.object(loadenv, "_process_command", return_value="/usr/bin/unrelated"):
                (root / "env.json").unlink()
                with self.assertRaises(loadenv.LoadtestError):
                    loadenv.write_environment(root, report, rstack, evidencectl, "release", "", 4242, 4711, 3)

    def test_runner_refuses_to_disable_thresholds_or_replace_the_offered_load(self) -> None:
        runner = LOADTEST / "run.sh"
        environment = {name: value for name, value in os.environ.items() if not name.startswith("K6_")}
        load_changed = "without the manifest recording it"
        with tempfile.TemporaryDirectory() as directory:
            # Only dirname is on PATH, so an argument the runner fails to refuse
            # stops at the missing k6 instead of starting a run.
            os.symlink(shutil.which("dirname"), Path(directory) / "dirname")
            environment["PATH"] = directory
            for arguments, variables, message, reason in (
                (["--no-thresholds"], {}, "--no-thresholds is disabled", "a run without thresholds has no verdict"),
                (["--no-thresholds=true"], {}, "--no-thresholds=true is disabled", "a run without thresholds has no verdict"),
                ([], {"K6_NO_THRESHOLDS": "true"}, "K6_NO_THRESHOLDS is disabled", "a run without thresholds has no verdict"),
                (["-d", "30s"], {}, "-d is disabled", load_changed),
                (["-d30s"], {}, "-d30s is disabled", load_changed),
                (["-i", "5"], {}, "-i is disabled", load_changed),
                (["-i5"], {}, "-i5 is disabled", load_changed),
                (["--iterations=5"], {}, "--iterations=5 is disabled", load_changed),
                (["-u", "10"], {}, "-u is disabled", load_changed),
                (["--vus", "10"], {}, "--vus is disabled", load_changed),
                (["-s", "10s:5"], {}, "-s is disabled", load_changed),
                (["--stage=10s:5"], {}, "--stage=10s:5 is disabled", load_changed),
                (["--execution-segment", "0:1/2"], {}, "--execution-segment is disabled", load_changed),
                (["--config", "k6.json"], {}, "--config is disabled", load_changed),
                (["-ck6.json"], {}, "-ck6.json is disabled", load_changed),
                (["--execution-segment-sequence=0,1/2,1"], {}, "--execution-segment-sequence=0,1/2,1 is disabled", load_changed),
                (["--rps=10"], {}, "--rps=10 is disabled", load_changed),
                (["-e", "OPS=500"], {}, "-e is disabled", load_changed),
                (["-eDURATION=1h"], {}, "-eDURATION=1h is disabled", load_changed),
                (["--env", "OPS=500"], {}, "--env is disabled", load_changed),
                (["--env=DURATION=1h"], {}, "--env=DURATION=1h is disabled", load_changed),
                ([], {"K6_VUS": "10"}, "K6_VUS", load_changed),
                ([], {"K6_ITERATIONS": "5"}, "K6_ITERATIONS", load_changed),
                ([], {"K6_DURATION": "1h"}, "K6_DURATION", load_changed),
                ([], {"K6_STAGES": "10s:5"}, "K6_STAGES", load_changed),
                ([], {"K6_RPS": "10"}, "K6_RPS", load_changed),
                ([], {"K6_CONFIG": "k6.json"}, "K6_CONFIG", load_changed),
            ):
                with self.subTest(arguments=arguments, variables=variables):
                    result = subprocess.run(
                        [shutil.which("bash"), str(runner), "--profile", "smoke", *arguments],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                        env={**environment, **variables},
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertIn(reason, result.stderr)

    def test_runner_takes_ops_and_duration_in_either_form_and_keeps_them_from_k6(self) -> None:
        runner = (LOADTEST / "run.sh").read_text(encoding="utf-8")
        start = runner.index("pass_through=()\n")
        parse = runner[start : runner.index("\ndone\n", start) + 6]
        report = 'printf \'%s|%s|%s\\n\' "${OPS-unset}" "${DURATION-unset}" "${pass_through[*]-}"\n'
        for arguments in (
            ["--ops", "75", "--duration", "90s", "--quiet"],
            ["--ops=75", "--duration=90s", "--quiet"],
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    ["bash", "-c", f"set -euo pipefail\nusage() {{ exit 2; }}\n{parse}{report}", "_", *arguments],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    env={name: value for name, value in os.environ.items() if name not in ("OPS", "DURATION")},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "75|90s|--quiet\n")

    def test_shell_entrypoints_parse_and_keep_their_safety_contracts(self) -> None:
        for script in ("up.sh", "down.sh", "run.sh"):
            subprocess.run(["bash", "-n", str(LOADTEST / script)], check=True)
        up = (LOADTEST / "up.sh").read_text(encoding="utf-8")
        run = (LOADTEST / "run.sh").read_text(encoding="utf-8")
        down = (LOADTEST / "down.sh").read_text(encoding="utf-8")
        self.assertIn("trap cleanup_failed_start EXIT", up)
        self.assertIn("cargo-runtime-library-path.sh", up)
        self.assertIn("registry_cargo_build", up)
        self.assertIn("--runtime-library-path", up)
        self.assertIn('--format json dev "$@"', up)
        self.assertIn("rstack_dev start", up)
        self.assertIn("RSTACK_EVIDENCE_BIN", up)
        self.assertNotIn("docker", up)
        self.assertNotIn("access client", up)
        self.assertIn("DYLD_FALLBACK_LIBRARY_PATH", run)
        self.assertIn("DYLD_FALLBACK_LIBRARY_PATH", down)
        self.assertIn("--secret-file", run)
        self.assertEqual(run.count("--seed-pool"), 3)
        self.assertIn('private-canaries.txt"', run)
        self.assertIn("dev stop", down)
        self.assertNotIn("dev clean", down)
        self.assertIn("mock-pid", down)
        for source in (up, run, down):
            self.assertNotIn("rm -rf", source)


if __name__ == "__main__":
    unittest.main()
