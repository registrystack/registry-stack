#!/usr/bin/env python3
"""Exercise rstack dev with real BReg, Casework, Evidence, Messaging and a disposable TLS PostgreSQL.

Run with the repository's pinned YAML parser:

    uv run --no-project --with PyYAML==6.0.2 python3 products/platform/scripts/test-rstack-dev.py ...
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import yaml

STACK = Path(__file__).resolve().parents[3]
NATIVE_REVIEW = STACK / "products/breg/acceptance/reviewed-evidence-journey"
SPATIAL = STACK / "products/breg/acceptance/spatial-service-sites"
MINIMAL = STACK / "products/breg/examples/minimal"
HTTP = build_opener(ProxyHandler({}))


def command(*args, env=None, data=None, cwd=None, timeout=120):
    return subprocess.run(
        args,
        env=env,
        input=data,
        cwd=cwd,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def checked(*args, **kwargs):
    result = command(*args, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed with exit {result.returncode}")
    return result.stdout


def port():
    """A free port for a process that listens later. A run opens many sockets
    before that. The system takes their ports from its own range, so this port
    comes from below it."""
    for candidate in random.sample(range(20_000, 32_000), 200):
        with socket.socket() as listener:
            try:
                listener.bind(("127.0.0.1", candidate))
            except OSError:
                continue
            return candidate
    raise RuntimeError("no free port between 20000 and 32000")


def prepare_postgres(root, pg):
    password = secrets.token_urlsafe(32)
    cluster = root / "postgres"
    checked(
        pg / "initdb",
        "-D",
        cluster,
        "-U",
        "devadmin",
        "--pwfile=/dev/stdin",
        "--auth-local=trust",
        "--auth-host=scram-sha-256",
        "--no-locale",
        "-E",
        "UTF8",
        data=f"{password}\n".encode(),
    )
    ca = root / "ca.pem"
    checked(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=rstack-dev-test",
        "-days",
        "1",
        "-keyout",
        root / "ca.key",
        "-out",
        ca,
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    )
    checked(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
        "-keyout",
        cluster / "server.key",
        "-out",
        root / "server.csr",
    )
    (cluster / "server.key").chmod(0o600)
    extensions = root / "server.ext"
    extensions.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    checked(
        "openssl",
        "x509",
        "-req",
        "-in",
        root / "server.csr",
        "-CA",
        ca,
        "-CAkey",
        root / "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions,
        "-out",
        cluster / "server.crt",
    )
    db_port = port()
    with (cluster / "postgresql.conf").open("a") as config:
        config.write(
            f"\nlisten_addresses = '127.0.0.1'\nport = {db_port}\n"
            "unix_socket_directories = ''\nssl = on\nlog_min_error_statement = panic\n"
        )
    pg_env = {
        **os.environ,
        "PGHOST": "127.0.0.1",
        "PGPORT": str(db_port),
        "PGDATABASE": "postgres",
        "PGUSER": "devadmin",
        "PGPASSWORD": password,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(ca),
    }
    url = f"postgresql://devadmin:{password}@127.0.0.1:{db_port}/postgres"
    return cluster, ca, url, pg_env


def psql(pg, env, query, *, retry_drop=False):
    deadline = time.monotonic() + 30
    pause = 0.1
    while True:
        result = command(
            pg / "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
            env=env, data=query.encode(),
        )
        if result.returncode == 0:
            return result.stdout.decode()

        # Keep the primary server error and SQLSTATE. The SQL, context and
        # connection diagnostics can contain credentials.
        stderr = result.stderr.decode(errors="replace")
        match = re.search(r"^(?:ERROR|FATAL): +([A-Z0-9]{5}: .+)", stderr, re.MULTILINE)
        error = match[1] if match else ""
        if (
            retry_drop
            and result.returncode == 3
            and error == "42501: permission denied to terminate process"
            and time.monotonic() + pause < deadline
        ):
            time.sleep(pause)
            pause = min(pause * 2, 1)
            continue
        if (
            "password" in query.lower()
            or (env.get("PGPASSWORD") and env["PGPASSWORD"] in error)
            or re.search(
                r"://|\b(?:host|hostaddr|port|user|password|dbname|service)\s*=", error, re.I
            )
        ):
            error = error[:5]
        detail = f": {error}" if error else ""
        raise RuntimeError(f"psql failed with exit {result.returncode}{detail}")


def inventory(pg, env):
    databases = psql(
        pg, env, "SELECT datname FROM pg_database WHERE datname LIKE 'rstack%';"
    )
    roles = psql(
        pg,
        env,
        """SELECT rolname FROM pg_roles WHERE rolname LIKE 'rstack%'
        OR rolname LIKE 'breg_bbox_%' OR rolname LIKE 'breg_p_%';""",
    )
    return set(databases.splitlines()), set(roles.splitlines())


def administrator_locks(pg, env):
    locks = psql(
        pg,
        env,
        """SELECT classid::text || ':' || objid::text || ':' || objsubid::text
        FROM pg_locks
        WHERE locktype = 'advisory' AND granted
        AND database = (SELECT oid FROM pg_database WHERE datname = current_database());""",
    )
    return set(locks.splitlines())


def files(root):
    return {
        path.relative_to(root): hashlib.sha256(path.read_bytes()).digest()
        for path in root.rglob("*")
        if path.is_file()
    }


def dev(bin_dir, env, cwd, *args, expected=0):
    return dev_output(bin_dir, env, cwd, *args, expected=expected)[0]


def dev_output(bin_dir, env, cwd, *args, expected=0):
    """Run `rstack dev` and return its report with everything it printed."""
    install_root = Path(env["RSTACK_DEV_STATE_DIR"]).with_name("rstack-install")
    result = command(
        bin_dir / "rstack",
        "--install-root",
        install_root,
        "--format",
        "json",
        "dev",
        *args,
        env=env,
        cwd=cwd,
        timeout=390,
    )
    try:
        report = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError(
            f"rstack dev {args[0]} did not return JSON (exit {result.returncode})"
        ) from None
    if result.returncode != expected:
        raise RuntimeError(f"rstack dev {args[0]} exited {result.returncode}: {report}")
    if args[0] == "check":
        assert report["kind"] == "BRegCtlReport" and report["command"] == "dev-check"
    elif report["schema_version"] == "registry.rstack.error.v1":
        assert report["status"] == "refused", report
        assert report["error"]["class"] in ("domain", "usage", "operational"), report
        assert report["error"]["message"], report
    else:
        assert report["schema_version"] == "registry.rstack.dev.v1"
    return report, result.stdout + result.stderr


def credential(bin_dir, env, cwd, run, alias):
    before = time.time()
    report = dev(bin_dir, env, cwd, "token", run, "--as", alias)
    # The report gives the expiry the tokens carry, at most one hour away.
    assert before < report["expires_at"] <= time.time() + 3600, report
    [entry] = report["credentials"]
    header_file = Path(entry["header_file"])
    assert header_file.stat().st_mode & 0o077 == 0
    return dict(line.split(": ", 1) for line in header_file.read_text().splitlines())


def get(url, headers):
    try:
        with HTTP.open(Request(url, headers=headers), timeout=30) as response:
            return response.status
    except HTTPError as error:
        return error.code


def get_body(url, headers):
    with HTTP.open(Request(url, headers=headers), timeout=30) as response:
        return response.status, response.read().decode()


def kid(headers):
    jwt_header = headers["Authorization"].split()[1].split(".")[0]
    return json.loads(base64.urlsafe_b64decode(jwt_header + "==="))["kid"]


def run_is_gone(bin_dir, env, cwd, run):
    """A stopped, cleaned-up run is unknown: status refuses it as a usage error."""
    try:
        report = dev(bin_dir, env, cwd, "status", run, expected=2)
    except RuntimeError:
        return False
    assert report["error"]["class"] == "usage", report
    assert "no development run" in report["error"]["message"], report
    return True


def wait_for_stop(bin_dir, env, cwd, run):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if run_is_gone(bin_dir, env, cwd, run):
            return
        time.sleep(0.2)
    raise RuntimeError("the run did not finish its TTL cleanup")


def live_runs(state):
    """Runs that may still be alive; `failed/` only holds kept logs and a
    `.RUN_ID.removing` directory is a stopped run whose files are being deleted."""
    if not state.exists():
        return []
    return [
        path
        for path in state.iterdir()
        if re.fullmatch(r"[a-f0-9]{32}", path.name)
    ]


def nothing_left_behind(state):
    """Every stopped run's files are eventually deleted."""
    eventually(
        lambda: (
            not live_runs(state)
        ),
        "a stopped run's files were not deleted",
    )


def kept_logs(state, error):
    """The log directory a failed run's error names, after checking it."""
    marker = "logs kept at "
    assert marker in error, error
    logs = Path(error.rsplit(marker, 1)[1].strip())
    assert logs.name == "logs" and logs.parent.parent == state / "failed", logs
    assert logs.is_dir() and logs.stat().st_mode & 0o777 == 0o700, logs
    assert (logs / "supervisor.log").is_file(), logs
    return logs


@contextlib.contextmanager
def cleanup(release):
    """Run `release` after the block. When the block fails, its error is the
    result, and an error of `release` is only printed before it."""
    try:
        yield
    except BaseException:
        try:
            release()
        except Exception as error:
            print(f"The cleanup after the error below also failed: {error}", file=sys.stderr)
        raise
    release()


def eventually(check, message, timeout=60):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, message
        time.sleep(0.1)


def accepts_connections(url):
    parts = urlsplit(url)
    with socket.socket() as probe:
        probe.settimeout(2)
        return probe.connect_ex((parts.hostname, parts.port)) == 0


def product_pids(bin_dir):
    """Processes running this build's BReg or Casework (not their ctl tools)."""
    pattern = f"{re.escape(str(bin_dir))}/(breg|casework)( |$)"
    result = command("pgrep", "-f", pattern)
    assert result.returncode in (0, 1), "pgrep failed"
    return result.stdout.split()


def assert_nothing_listening(bin_dir, urls=()):
    """No product URL accepts a connection and no product process remains."""
    for url in urls:
        eventually(
            lambda url=url: not accepts_connections(url), f"{url} is still listening"
        )
    eventually(lambda: not product_pids(bin_dir), "a product process is still alive")


def verify_deployment_key(root, bin_dir, env, run_root, headers):
    """Start the real verifier with a separate trust pin and the same issuer."""
    key = root / "deployment-issuer.key"
    checked(
        "openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key
    )
    point = checked("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-65:]
    assert point[0] == 4

    def coordinate(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    jwks = run_root / "deployment-jwks"
    jwks.touch(mode=0o600)
    jwks.write_text(
        json.dumps(
            {
                "keys": [
                    {
                        "kty": "EC",
                        "alg": "ES256",
                        "crv": "P-256",
                        "kid": "deployment-key",
                        "x": coordinate(point[1:33]),
                        "y": coordinate(point[33:]),
                    }
                ]
            }
        )
    )
    config = yaml.safe_load((run_root / "breg-runtime.yaml").read_text())
    issuer = config["authentication"]["oidc"]["issuers"]["main"]
    issuer["jwksSource"]["type"] = "static"
    issuer["jwksSource"]["documentRef"] = "secret:file/deployment-jwks"
    config["audit"]["path"] = str(root / "deployment-audit" / "audit.jsonl")
    config["listener"]["bind"] = f"127.0.0.1:{port()}"
    runtime_file = root / "deployment-verifier.yaml"
    runtime_file.write_text(yaml.safe_dump(config, sort_keys=False))
    process = subprocess.Popen(
        [bin_dir / "breg", "--runtime-config", runtime_file],
        env={
            **{key: value for key, value in env.items() if key != "RSTACK_DEV_DATABASE_URL"},
            "REGISTRY_STACK_POSTURE": "development",
        },
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        origin = "http://" + config["listener"]["bind"]
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            assert process.poll() is None, "the independently pinned verifier exited"
            try:
                status = get(origin + "/ready", {})
            except OSError:
                # The verifier may still be opening its listener.
                status = None
            if status == 200:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("the independently pinned verifier did not become ready")
        assert (
            get(origin + "/v1/records/applications?accessProfile=applicant", headers)
            == 401
        )
    finally:
        process.terminate()
        process.wait(timeout=60)


def create_owner(pg, pg_env, url):
    """A least-privilege administrator: it can create roles and databases only."""
    password = secrets.token_urlsafe(32)
    psql(
        pg,
        pg_env,
        f"CREATE ROLE devowner LOGIN CREATEROLE CREATEDB PASSWORD '{password}';",
    )
    parts = urlsplit(url)
    owner_url = (
        f"postgresql://devowner:{password}@{parts.hostname}:{parts.port}/postgres"
    )
    return owner_url, {**pg_env, "PGUSER": "devowner", "PGPASSWORD": password}


ALONE_EXAMPLES = (
    # example, product, person, path read with the token, text the body holds,
    # the other product's binaries, which must never be reached
    ("products/breg/examples/minimal", "breg", "editor",
     "/v1/records/contacts", "Example contact", ("casework", "caseworkctl")),
    ("products/casework/examples/standalone-decision", "casework", "staff",
     "/v1/review-policies", "decision", ("breg", "bregctl")),
)


def verify_alone(root, bin_dir, env):
    """Each product's own example runs end to end with no other product present."""
    for example, product, person, path, text, absent in ALONE_EXAMPLES:
        checkout = root / f"alone-{product}"
        shutil.copytree(STACK / example, checkout)
        missing = str(root / "no-such-binary")
        alone_env = {
            **env,
            **{f"RSTACK_{name.upper()}_BIN": missing for name in absent},
        }
        report = dev(bin_dir, alone_env, checkout, "start", ".")
        run = report["run_id"]
        try:
            assert report["scenarios"][0]["result"] == "passed", report
            assert list(report["products"]) == [product], report
            headers = credential(bin_dir, alone_env, checkout, run, person)
            status, body = get_body(report["products"][product] + path, headers)
            assert status == 200 and text in body, (status, body)
        finally:
            stopped = dev(bin_dir, alone_env, checkout, "stop", run)
        assert stopped["status"] == "stopped", stopped
        assert not (Path(env["RSTACK_DEV_STATE_DIR"]) / run).exists()
        assert_nothing_listening(bin_dir, report["products"].values())
        print(f"{product} alone ran its example end to end and stopped cleanly")


EVIDENCE = STACK / "products/evidence/examples/standalone"


def verify_evidence_alone(root, bin_dir):
    """Evidence runs from its own example with no database, no Docker and none
    of the other products' binaries."""
    checkout = root / "alone-evidence"
    shutil.copytree(EVIDENCE, checkout)
    # This run uses the test fixture as its own register.
    plan_path = checkout / "dev.yaml"
    plan = yaml.safe_load(plan_path.read_text())
    del plan["sourceMocks"]
    plan_path.write_text(yaml.safe_dump(plan, sort_keys=False))
    source_port = port()
    target = checkout / "local-target.yaml"
    target.write_text(
        target.read_text().replace(
            "http://127.0.0.1:8081", f"http://127.0.0.1:{source_port}"
        )
    )
    # A Docker CLI that records any call: an Evidence-only run must not make one.
    shim = root / "evidence-shim"
    shim.mkdir()
    called = root / "docker-called"
    docker = shim / "docker"
    docker.write_text(f"#!/usr/bin/env bash\ntouch '{called}'\nexit 1\n")
    docker.chmod(0o755)
    state = root / "evidence-runs"
    missing = str(root / "no-such-binary")
    env = {
        **{
            key: value
            for key, value in os.environ.items()
            if key not in {"RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA"}
        },
        "PATH": f"{shim}{os.pathsep}{os.environ['PATH']}",
        "RSTACK_DEV_STATE_DIR": str(state),
        "RSTACK_EVIDENCECTL_BIN": str(bin_dir / "evidencectl"),
        "RSTACK_EVIDENCE_BIN": str(bin_dir / "evidence"),
        **{
            f"RSTACK_{name}_BIN": missing
            for name in ("BREGCTL", "BREG", "CASEWORKCTL", "CASEWORK")
        },
    }
    source = subprocess.Popen(
        [
            "python3",
            str(STACK / "products/evidence/tests/fixtures/serve-source.py"),
            "--port",
            str(source_port),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        eventually(
            lambda: accepts_connections(f"http://127.0.0.1:{source_port}"),
            "the synthetic source did not start",
        )
        report = dev(bin_dir, env, checkout, "start", ".")
        run = report["run_id"]
        try:
            assert report["scenarios"][0]["result"] == "passed", report
            assert "sourceMocks" not in report, report
            assert list(report["products"]) == ["evidence"], report
            assert report["database"] == {"mode": "none"}, report
            headers = credential(bin_dir, env, checkout, run, "caller")
            status, body = get_body(
                report["products"]["evidence"] + "/v1/evidence-definitions", headers
            )
            assert status == 200 and "adult-status" in body, (status, body)
        finally:
            stopped = dev(bin_dir, env, checkout, "stop", run)
        assert stopped["status"] == "stopped", stopped
        assert_nothing_listening(bin_dir, report["products"].values())
        nothing_left_behind(state)
        assert not called.exists(), "an Evidence-only run called Docker"
        print("evidence alone ran its example end to end with no database and no Docker")
    finally:
        source.terminate()
        source.wait(timeout=60)

    # Discovery uses the caller's authority without reaching the synthetic
    # data source. Run only the discovery journey after stopping the source.
    del plan["askOnStart"]
    plan["journeyFile"] = "dev-discovery-journeys.yaml"
    plan_path.write_text(yaml.safe_dump(plan, sort_keys=False))
    report = dev(bin_dir, env, checkout, "start", "--strict", ".")
    run = report["run_id"]
    try:
        [journey] = report["scenarios"]
        assert journey["id"] == "discover-definitions" and journey["result"] == "passed", journey
        [step] = journey["steps"]
        assert step["id"] == "list-definitions" and step["status"] == 200, step
        assert report["database"] == {"mode": "none"}, report
    finally:
        stopped = dev(bin_dir, env, checkout, "stop", run)
    assert stopped["status"] == "stopped", stopped
    assert_nothing_listening(bin_dir, report["products"].values())
    nothing_left_behind(state)
    assert not called.exists(), "Evidence discovery called Docker"
    print("evidence discovery returned the caller's definitions with the source stopped")


MESSAGING = STACK / "products/messaging/examples/starter"


def post_json(url, headers, body):
    """POST `body` as JSON and return the status with the decoded answer."""
    request = Request(
        url,
        data=json.dumps(body).encode(),
        headers={**headers, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with HTTP.open(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        return error.code, error.read().decode()


def get_json(url):
    with HTTP.open(url, timeout=30) as response:
        return json.loads(response.read())


def verify_messaging_alone(root, bin_dir):
    """Messaging runs from its own starter with no other product. The run's own
    PostgreSQL server and a Mailpit for the smtp provider run in Docker, the
    http provider sends to the run's in-process gateway, and every one of them
    goes with the run."""
    checkout = root / "alone-messaging"
    shutil.copytree(MESSAGING, checkout)
    state = root / "messaging-runs"
    missing = str(root / "no-such-binary")
    env = {
        **{
            key: value
            for key, value in os.environ.items()
            if key not in {"RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA"}
        },
        "RSTACK_DEV_STATE_DIR": str(state),
        "RSTACK_MESSAGINGCTL_BIN": str(bin_dir / "messagingctl"),
        "RSTACK_MESSAGING_BIN": str(bin_dir / "messaging"),
        **{
            f"RSTACK_{name}_BIN": missing
            for name in ("BREGCTL", "BREG", "CASEWORKCTL", "CASEWORK", "EVIDENCECTL")
        },
    }
    baseline = labelled_containers()
    run = None

    def release():
        if run is not None:
            dev(bin_dir, env, checkout, "stop", run)
        for container in labelled_containers() - baseline:
            checked("docker", "rm", "--force", "--volumes", container)
        remove_project_volume(checkout, state)

    with cleanup(release):
        report = dev(bin_dir, env, checkout, "start", ".")
        run = report["run_id"]
        assert report["scenarios"][-1]["result"] == "passed", report
        assert list(report["products"]) == ["messaging"], report
        config = Path(report["runtimeConfigs"]["messaging"])
        assert config.is_absolute() and config.is_file(), report
        sinks = report["sinks"]
        assert sorted(sinks) == ["mail-relay", "sms-gateway"], report

        # Two labelled containers: the run's PostgreSQL server and its Mailpit.
        containers = labelled_containers(run)
        assert len(containers) == 2, containers
        mailpit = sinks["mail-relay"]
        host, smtp_port = mailpit["smtp"].rsplit(":", 1)
        mailpit_url = mailpit["url"]
        assert host == "127.0.0.1" and mailpit_url.startswith("http://127.0.0.1:"), mailpit
        [mailpit_container] = [
            container
            for container in containers
            if "mailpit"
            in checked("docker", "inspect", "--format", "{{.Config.Image}}", container).decode()
        ]
        published = checked("docker", "port", mailpit_container).decode().splitlines()
        assert published and all(
            line.split(" -> ")[1].startswith("127.0.0.1:") for line in published
        ), published

        # The SMS journey reached the gateway.
        gateway = sinks["sms-gateway"]["url"]
        sent = get_json(gateway)["sent"]
        assert [entry["provider"] for entry in sent] == ["sms-gateway"], sent
        assert sent[0]["body"]["to"] == "+15555550100", sent

        # Use the native preview's local person id, independent of its subject.
        preview = STACK / "products/platform/examples/service-previews/medical-renewal/dev.yaml"
        actor = yaml.safe_load(preview.read_text())["preview"]["actor"]
        recipient = f"{actor}@example.invalid"
        headers = credential(bin_dir, env, checkout, run, "case-system")
        status, answer = post_json(
            report["products"]["messaging"] + "/v1/messages",
            {**headers, "Idempotency-Key": "harness-email"},
            {
                "senderProfile": "transactional",
                "to": {"email": recipient},
                "template": {"id": "appointment-reminder", "version": "1"},
                "locale": "en",
                "data": {
                    "name": "Ada Lovelace",
                    "day": "2026-10-01",
                    "office": "Central Registry Office",
                },
            },
        )
        assert status in (201, 202), (status, answer)
        eventually(
            lambda: get_json(mailpit_url + "/api/v1/messages")["total"] == 1,
            "Mailpit did not receive the email",
        )
        [message] = get_json(mailpit_url + "/api/v1/messages")["messages"]
        assert [entry["Address"] for entry in message["To"]] == [recipient], message

        stopped = dev(bin_dir, env, checkout, "stop", run, "--clean")
        assert stopped["status"] == "stopped" and stopped["cleaned"], stopped
        assert not project_volumes(checkout, state)
        assert labelled_containers(run) == set()
        assert labelled_containers() == baseline
        for address in (gateway, mailpit_url, report["products"]["messaging"]):
            eventually(
                lambda address=address: not accepts_connections(address),
                f"{address} is still listening",
            )
        nothing_left_behind(state)
        run = None
        print(
            "messaging alone sent an SMS to the run's gateway and an email to its Mailpit, "
            "then removed every container"
        )


def exercise(root, bin_dir, pg, project, ca, url, pg_env, spatial):
    checkout = root / "licensing"
    shutil.copytree(project, checkout)
    before = files(checkout)
    state = root / "runs"
    owner_url, owner_env = create_owner(pg, pg_env, url)
    env = {
        **os.environ,
        "RSTACK_DEV_STATE_DIR": str(state),
        "RSTACK_DEV_DATABASE_URL": owner_url,
        "RSTACK_DEV_DATABASE_CA": str(ca),
        "RSTACK_BREGCTL_BIN": str(bin_dir / "bregctl"),
        "RSTACK_BREG_BIN": str(bin_dir / "breg"),
        "RSTACK_CASEWORKCTL_BIN": str(bin_dir / "caseworkctl"),
        "RSTACK_CASEWORK_BIN": str(bin_dir / "casework"),
    }

    def release():
        for run_root in live_runs(state):
            dev(bin_dir, env, checkout, "stop", run_root.name)

    with cleanup(release):
        exercise_runs(root, bin_dir, pg, checkout, state, env, pg_env)
        verify_authored_journeys(root, bin_dir, checkout, state, env)
        baseline_alone = inventory(pg, pg_env)
        verify_alone(root, bin_dir, env)
        assert inventory(pg, pg_env) == baseline_alone
        verify_lost_supervisor(bin_dir, pg, checkout, state, env, pg_env, owner_env)
        verify_startup_loss(bin_dir, pg, checkout, state, env, pg_env)
        verify_provisioning_deadline(bin_dir, pg, checkout, state, env, pg_env)
        verify_spatial_refusal(root, bin_dir, pg, state, env, pg_env)
        verify_field_encryption(root, bin_dir, pg, state, env, pg_env)
        if spatial:
            verify_spatial(
                root, bin_dir, pg, {**env, "RSTACK_DEV_DATABASE_URL": url}, pg_env
            )
        assert files(checkout) == before
        nothing_left_behind(state)


def exercise_runs(root, bin_dir, pg, checkout, state, env, pg_env):
    baseline = inventory(pg, pg_env)
    baseline_locks = administrator_locks(pg, pg_env)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        runs = list(
            pool.map(lambda _: dev(bin_dir, env, checkout, "start", "."), range(2))
        )
    a, b = runs
    assert all(run["scenarios"][0]["result"] == "passed" for run in runs)
    assert a["run_id"] != b["run_id"]
    assert len(administrator_locks(pg, pg_env) - baseline_locks) == 2
    assert len({url for run in runs for url in run["products"].values()}) == 4
    databases, roles = inventory(pg, pg_env)
    assert all(sum(run["run_id"] in item for item in databases) == 3 for run in runs)
    assert all(sum(run["run_id"] in item for item in roles) == 6 for run in runs)
    for product in ("breg", "casework"):
        own_db = next(
            name
            for name in databases
            if a["run_id"] in name and name.endswith(f"_{product}")
        )
        other_db = next(
            name
            for name in databases
            if b["run_id"] in name and name.endswith(f"_{product}")
        )
        url = urlsplit((state / a["run_id"] / f"{product}-runtime-url").read_text())
        role_env = {
            **pg_env,
            "PGUSER": unquote(url.username),
            "PGPASSWORD": unquote(url.password),
            "PGDATABASE": own_db,
        }
        assert psql(pg, role_env, "SELECT current_database();").strip() == own_db
        refused = command(
            pg / "psql",
            "-XAtq",
            "-v",
            "ON_ERROR_STOP=1",
            env={**role_env, "PGDATABASE": other_db},
            data=b"SELECT 1;",
        )
        assert refused.returncode != 0
    for product, alias, path in [
        ("breg", "applicant", "/v1/records/applications?accessProfile=applicant"),
        ("casework", "intake", "/v1/review-policies/licensing-approval"),
    ]:
        first = credential(bin_dir, env, checkout, a["run_id"], alias)
        second = credential(bin_dir, env, checkout, b["run_id"], alias)
        assert kid(first) != kid(second)
        assert get(a["products"][product] + path, first) == 200
        assert get(b["products"][product] + path, second) == 200
        assert get(a["products"][product] + path, second) == 401
        assert get(b["products"][product] + path, first) == 401
    verify_deployment_key(
        root,
        bin_dir,
        env,
        state / a["run_id"],
        credential(bin_dir, env, checkout, a["run_id"], "applicant"),
    )
    print(
        "Concurrent licensing journeys passed with isolated product tokens, ports, databases and roles"
    )

    for run in runs:
        assert dev(bin_dir, env, checkout, "stop", run["run_id"])["status"] == "stopped"
        assert dev(bin_dir, env, checkout, "stop", run["run_id"])["status"] == "stopped"
        assert not (state / run["run_id"]).exists()
    assert inventory(pg, pg_env) == baseline
    assert_nothing_listening(
        bin_dir, [url for run in runs for url in run["products"].values()]
    )

    short = dev(bin_dir, env, checkout, "start", ".", "--ttl", "1s")
    wait_for_stop(bin_dir, env, checkout, short["run_id"])
    assert inventory(pg, pg_env) == baseline
    assert live_runs(state) == []
    assert_nothing_listening(bin_dir, short["products"].values())

    failing = root / "failing-casework"
    failing.write_text("#!/bin/sh\nprintf 'boom\\n' >&2\nexit 1\n")
    failing.chmod(0o700)
    failure_env = {**env, "RSTACK_CASEWORK_BIN": str(failing)}
    report = dev(bin_dir, failure_env, checkout, "start", ".", expected=1)
    assert "casework exited before readiness" in report["error"]["message"], report
    assert "boom" in report["error"]["message"], report
    logs = kept_logs(state, report["error"]["message"])
    assert any("boom" in log.read_text() for log in logs.glob("casework-*.log")), report
    assert inventory(pg, pg_env) == baseline, report
    assert live_runs(state) == [], report
    assert_nothing_listening(bin_dir)
    verify_failed_journey(root, bin_dir, checkout, state, env)
    verify_native_handoff(root, bin_dir, env)
    assert inventory(pg, pg_env) == baseline
    assert administrator_locks(pg, pg_env) == baseline_locks
    assert live_runs(state) == []
    print(
        "Stop, TTL expiry and failed startup cleaned up; authored product files stayed byte-identical"
    )


def fail_create_application_expectation(scenarios):
    document = yaml.safe_load(scenarios.read_text())
    journey = next(
        item for item in document["journeys"] if item["id"] == "licensing-approval"
    )
    step = next(item for item in journey["steps"] if item["id"] == "create-application")
    assert step["expect"]["status"] == 201, "create-application must expect HTTP 201"
    step["expect"]["status"] = 202
    scenarios.write_text(yaml.safe_dump(document, sort_keys=False))


def verify_authored_journeys(root, bin_dir, checkout, state, env):
    project = root / "authored-journeys"
    shutil.copytree(checkout, project)
    scenarios = project / "dev-journeys.yaml"
    scenario = scenarios.read_text().replace(
        "https://identity.licensing.example.test", "'{{run.issuer}}'"
    )
    scenario += (
        "  - id: observe-application\n"
        "    steps:\n"
        "      - id: list-created\n"
        "        product: breg\n"
        "        as: applicant\n"
        "        method: GET\n"
        "        path: /v1/records/applications\n"
        "        expect: {status: 200, json: {/items/0/domainData/reference: application-001}}\n"
    )
    scenarios.write_text(scenario)
    assert dev(bin_dir, env, project, "check", ".")["status"] == "complete"

    first_revision = "sha256:" + hashlib.sha256(scenarios.read_bytes()).hexdigest()
    first = dev(bin_dir, env, project, "start", ".")
    first_run = first["run_id"]
    try:
        assert [item["id"] for item in first["scenarios"]] == [
            "licensing-approval", "observe-application"
        ], first
        assert [item["result"] for item in first["scenarios"]] == ["passed", "passed"], first
        assert first["scenarioDigest"] == first_revision, first
        assert "scenario_revision" not in first, first
        fail_create_application_expectation(scenarios)
        status = dev(bin_dir, env, project, "status", first_run)
        assert status["scenarioDigest"] == first_revision, status
        assert "scenario_revision" not in status, status
        assert status["scenarios"] == first["scenarios"], status
    finally:
        assert dev(bin_dir, env, project, "stop", first_run)["status"] == "stopped"

    assert dev(bin_dir, env, project, "check", ".")["status"] == "complete"
    second_revision = "sha256:" + hashlib.sha256(scenarios.read_bytes()).hexdigest()
    assert second_revision != first_revision
    second = dev(bin_dir, env, project, "start", ".", expected=1)
    second_run = second["run_id"]
    try:
        assert second["status"] == "ready", second
        assert [item["result"] for item in second["scenarios"]] == ["failed", "passed"], second
        assert second["scenarioDigest"] == second_revision, second
        assert all(accepts_connections(url) for url in second["products"].values())
    finally:
        assert dev(bin_dir, env, project, "stop", second_run)["status"] == "stopped"
    nothing_left_behind(state)
    print("Authored Stack journeys passed, pinned their revision, and reported a failed expectation")


def verify_failed_journey(root, bin_dir, checkout, state, env):
    project = root / "failed-journey"
    shutil.copytree(checkout, project)
    scenarios = project / "dev-journeys.yaml"
    fail_create_application_expectation(scenarios)
    report = dev(bin_dir, env, project, "start", ".", expected=1)
    run = report["run_id"]
    try:
        assert report["schema_version"] == "registry.rstack.dev.v1", report
        assert report["status"] == "ready" and report["scenarios"][0]["result"] == "failed"
        status = dev(bin_dir, env, project, "status", run)
        assert status["status"] == "ready" and status["scenarios"] == report["scenarios"]
        assert all(accepts_connections(url) for url in report["products"].values())
    finally:
        assert dev(bin_dir, env, project, "stop", run)["status"] == "stopped"
    assert not (state / run).exists()
    print("A failed journey exited 1 with an inspectable run report and live products")


def verify_provisioning_deadline(bin_dir, pg, checkout, state, env, pg_env):
    baseline = inventory(pg, pg_env)
    baseline_locks = administrator_locks(pg, pg_env)
    lock = subprocess.Popen(
        [pg / "psql", "-XAtq", "-v", "ON_ERROR_STOP=1"],
        env={**pg_env, "PGAPPNAME": "rstack-dev-provisioning-lock"},
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    lock_query = """
        SELECT EXISTS (
            SELECT 1 FROM pg_locks locks JOIN pg_stat_activity sessions USING (pid)
            WHERE sessions.application_name = 'rstack-dev-provisioning-lock'
            AND locks.relation = 'pg_catalog.pg_database'::regclass
            AND locks.mode = 'ShareLock' AND locks.granted
        );
    """
    try:
        # A SHARE lock allows new connections and reads but blocks CREATE DATABASE.
        # The idle deadline releases the lock even if the runner stalls.
        lock.stdin.write(
            "SET lock_timeout = '5s';\n"
            "SET idle_in_transaction_session_timeout = '300s';\n"
            "BEGIN;\n"
            "LOCK TABLE pg_catalog.pg_database IN SHARE MODE;\n"
        )
        lock.stdin.flush()
        deadline = time.monotonic() + 60
        while psql(pg, pg_env, lock_query).strip() != "t":
            assert lock.poll() is None, "the PostgreSQL lock fixture exited"
            assert time.monotonic() < deadline, "the PostgreSQL lock was not acquired"
            time.sleep(0.1)

        report = dev(bin_dir, env, checkout, "start", ".", expected=3)
        assert report["error"]["class"] == "operational", report
        error = report["error"]["message"]
        message, logs_marker, _ = error.partition("; logs kept at ")
        assert message == (
            "PostgreSQL provisioning failed at database.create: "
            "step database.create failed on the server (SQLSTATE 57014)"
        ), report
        assert psql(pg, pg_env, lock_query).strip() == "t"
        assert inventory(pg, pg_env) == baseline
        assert administrator_locks(pg, pg_env) == baseline_locks
        assert live_runs(state) == []
        if logs_marker:
            kept_logs(state, error)
    finally:
        lock.stdin.close()
        try:
            lock.wait(timeout=30)
        except subprocess.TimeoutExpired:
            lock.kill()
            lock.wait(timeout=30)
            raise RuntimeError("the PostgreSQL lock fixture did not exit") from None
    print("A blocked PostgreSQL operation timed out and released earlier resources")


def listener_pids(url):
    result = command(
        "lsof", "-nP", "-Fp", f"-iTCP:{urlsplit(url).port}", "-sTCP:LISTEN"
    )
    return {line[1:] for line in result.stdout.decode().split() if line[0] == "p"}


def recover_lost_supervisor(pg, owner_env, recovery):
    """Release the PostgreSQL objects and directory from the recovery report."""
    objects = recovery["objects"]
    statements = [
        f'DROP DATABASE IF EXISTS "{item["database"]}" WITH (FORCE);'
        for item in objects
    ] + [f'DROP ROLE IF EXISTS "{role}";' for item in objects for role in item["roles"]]
    # A PostgreSQL worker can briefly outlive the products. Like --recover,
    # retry a refused termination. IF EXISTS makes partial cleanup replayable.
    psql(pg, owner_env, "\n".join(statements) + "\n", retry_drop=True)
    shutil.rmtree(recovery["run_directory"])


def verify_lost_supervisor(bin_dir, pg, checkout, state, env, pg_env, owner_env):
    baseline = inventory(pg, pg_env)
    baseline_locks = administrator_locks(pg, pg_env)
    report = dev(bin_dir, env, checkout, "start", ".")
    run = report["run_id"]
    recorded = json.loads((state / run / "processes.json").read_text())
    for process in recorded:
        assert os.getpgid(process["pid"]) == process["pgid"], process
        assert str(process["pid"]) in listener_pids(
            report["products"][process["product"]]
        )
    worker = command(
        "pgrep", "-f", f"rstack-dev supervisor {re.escape(str(state / run))}"
    )
    [supervisor] = worker.stdout.split()
    os.kill(int(supervisor), signal.SIGKILL)
    status = dev(bin_dir, env, checkout, "status", run, expected=3)
    stopped = dev(bin_dir, env, checkout, "stop", run, expected=3)
    for lost in (status, stopped):
        assert lost["error"]["class"] == "operational", lost
        assert lost["recovery"]["kind"] == "lost-supervisor", lost
        assert lost["run_id"] == run, lost
    recovery = stopped["recovery"]
    assert recovery["run_directory"] == str(state / run), recovery
    processes = recovery["processes"]
    assert processes == recorded
    assert sorted(p["product"] for p in processes) == ["breg", "casework"], recovery
    assert_nothing_listening(bin_dir, report["products"].values())
    databases, roles = inventory(pg, pg_env)
    assert {item["database"] for item in recovery["objects"]} == (
        databases - baseline[0]
    ), recovery
    assert {role for item in recovery["objects"] for role in item["roles"]} == (
        roles - baseline[1]
    ), recovery
    recover_lost_supervisor(pg, owner_env, recovery)
    assert_nothing_listening(bin_dir, report["products"].values())
    assert inventory(pg, pg_env) == baseline
    eventually(
        lambda: administrator_locks(pg, pg_env) == baseline_locks,
        "the lost supervisor's administrator lock was not released",
    )
    assert live_runs(state) == []
    assert run_is_gone(bin_dir, env, checkout, run)
    print("A lost supervisor was recovered by hand from the facts stop reported")
    verify_recover(bin_dir, pg, checkout, state, env, pg_env)


def lose_supervisor(bin_dir, checkout, state, env, *start_options):
    report = dev(bin_dir, env, checkout, "start", ".", *start_options)
    run = report["run_id"]
    worker = command(
        "pgrep", "-f", f"rstack-dev supervisor {re.escape(str(state / run))}"
    )
    [supervisor] = worker.stdout.split()
    os.kill(int(supervisor), signal.SIGKILL)
    return report, run


def verify_recover(bin_dir, pg, checkout, state, env, pg_env):
    baseline = inventory(pg, pg_env)
    baseline_locks = administrator_locks(pg, pg_env)

    report, run = lose_supervisor(bin_dir, checkout, state, env)
    recovered = dev(bin_dir, env, checkout, "stop", run, "--recover")
    assert recovered["status"] == "stopped", recovered
    assert len(recovered["recovered"]["stopped_process_groups"]) == 2, recovered
    assert_nothing_listening(bin_dir, report["products"].values())
    assert inventory(pg, pg_env) == baseline
    eventually(
        lambda: administrator_locks(pg, pg_env) == baseline_locks,
        "the recovery's administrator lock was not released",
    )
    assert live_runs(state) == []
    assert run_is_gone(bin_dir, env, checkout, run)
    assert dev(bin_dir, env, checkout, "stop", run, "--recover")["status"] == "stopped"
    print("stop --recover released a lost supervisor's processes, databases and roles")

    verify_unrelated_groups(bin_dir, checkout, state, env)
    verify_wrong_cluster(bin_dir, pg, checkout, state, env, pg_env)

    # Without an administrator URL nothing is signalled or dropped, and the
    # error carries the facts for a hand release.
    report, run = lose_supervisor(bin_dir, checkout, state, env)
    no_url = {k: v for k, v in env.items() if k != "RSTACK_DEV_DATABASE_URL"}
    refused = dev(bin_dir, no_url, checkout, "stop", run, "--recover", expected=3)
    assert "no PostgreSQL administrator URL" in refused["error"]["message"], refused
    assert refused["run_id"] == run, refused
    assert len(refused["recovery"]["processes"]) == 2, refused
    assert (state / run).is_dir() and inventory(pg, pg_env) != baseline
    dev(bin_dir, env, checkout, "stop", run, "--recover")
    assert_nothing_listening(bin_dir, report["products"].values())
    assert inventory(pg, pg_env) == baseline
    assert live_runs(state) == []
    print("stop --recover preserves the run when no administrator URL is available")


def verify_unrelated_groups(bin_dir, checkout, state, env):
    # Recovery must never signal based on a persisted numeric PID, even when
    # the current process table appears to confirm it. The test owns both
    # unrelated groups and leaves one unreaped until recovery has finished.
    with (
        subprocess.Popen(["/bin/sleep", "90"], start_new_session=True) as live,
        subprocess.Popen(["/usr/bin/true"], start_new_session=True) as zombie,
    ):
        try:

            def process_field(pid, field):
                return (
                    checked(
                        "ps",
                        "-p",
                        str(pid),
                        "-o",
                        f"{field}=",
                        env={**env, "LC_ALL": "C", "TZ": "UTC"},
                    )
                    .decode()
                    .strip()
                )

            eventually(
                lambda: process_field(zombie.pid, "stat").startswith("Z"),
                "the unreaped child did not become a zombie",
            )
            report, run = lose_supervisor(bin_dir, checkout, state, env)
            processes_file = state / run / "processes.json"
            processes = json.loads(processes_file.read_text())
            for child in (live, zombie):
                processes.append(
                    {
                        "product": "breg",
                        "pid": child.pid,
                        "pgid": child.pid,
                        "started": " ".join(process_field(child.pid, "lstart").split()),
                    }
                )
            processes_file.write_text(json.dumps(processes))
            # Hold a guard long enough to observe what status reports while
            # recovery holds worker.lock and the old ready report is stale.
            guard_path = state / run / "guards" / "test.lock"
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                with guard_path.open("wb") as guard:
                    fcntl.flock(guard, fcntl.LOCK_EX)
                    recovering = pool.submit(
                        dev, bin_dir, env, checkout, "stop", run, "--recover"
                    )
                    report_path = state / run / "report.json"
                    eventually(
                        lambda: json.loads(report_path.read_text())["status"] == "stopping",
                        "recovery did not mark the run as stopping",
                    )
                    assert dev(bin_dir, env, checkout, "status", run)["status"] == "stopping"
                recovered = recovering.result(timeout=120)
            assert recovered["status"] == "stopped", recovered
            assert live.poll() is None, "recovery signaled an unrelated process group"
            assert process_field(zombie.pid, "stat").startswith("Z")
            assert_nothing_listening(bin_dir, report["products"].values())
        finally:
            if live.poll() is None:
                live.terminate()
    print("Recovery completed with unrelated live and unreaped process groups present")


def verify_wrong_cluster(bin_dir, pg, checkout, state, env, pg_env):
    other = state.parent / "other-postgres"
    other.mkdir()
    cluster, ca, url, other_env = prepare_postgres(other, pg)
    checked(pg / "pg_ctl", "-D", cluster, "-l", other / "postgres.log", "-w", "start")
    try:
        wrong_url, _ = create_owner(pg, other_env, url)
        other_baseline = inventory(pg, other_env)
        baseline = inventory(pg, pg_env)
        report, run = lose_supervisor(bin_dir, checkout, state, env)
        original_objects = inventory(pg, pg_env)
        assert original_objects != baseline
        try:
            refused = dev(
                bin_dir,
                {
                    **env,
                    "RSTACK_DEV_DATABASE_URL": wrong_url,
                    "RSTACK_DEV_DATABASE_CA": str(ca),
                },
                checkout,
                "stop",
                run,
                "--recover",
                expected=3,
            )
            assert (
                refused["run_id"] == run and refused["error"]["class"] == "operational"
            )
            assert "cluster" in refused["error"]["message"], refused
            assert (state / run).is_dir()
            assert inventory(pg, pg_env) == original_objects
            assert inventory(pg, other_env) == other_baseline

            # PostgreSQL advisory locks are scoped to the maintenance database,
            # so even the same cluster must use the database held by startup.
            alternate = "devowner_alternate_admin"
            psql(pg, pg_env, f"CREATE DATABASE {alternate};")
            try:
                owner_url = env["RSTACK_DEV_DATABASE_URL"]
                wrong_database_url = f"{owner_url.rsplit('/', 1)[0]}/{alternate}"
                refused = dev(
                    bin_dir,
                    {**env, "RSTACK_DEV_DATABASE_URL": wrong_database_url},
                    checkout,
                    "stop",
                    run,
                    "--recover",
                    expected=3,
                )
                assert "maintenance database" in refused["error"]["message"], refused
                assert (state / run).is_dir() and inventory(
                    pg, pg_env
                ) == original_objects
            finally:
                psql(pg, pg_env, f"DROP DATABASE {alternate};")
        finally:
            if (state / run).is_dir():
                assert (
                    dev(bin_dir, env, checkout, "stop", run, "--recover")["status"]
                    == "stopped"
                )
        assert inventory(pg, pg_env) == baseline
        assert_nothing_listening(bin_dir, report["products"].values())
    finally:
        checked(pg / "pg_ctl", "-D", cluster, "-m", "fast", "-w", "stop")
    print(
        "Recovery refused a different TLS PostgreSQL cluster and retried on the original"
    )


def verify_startup_loss(bin_dir, pg, checkout, state, env, pg_env):
    baseline = inventory(pg, pg_env)
    shim = state.parent / "slow-bregctl"
    ready = state.parent / "slow-bregctl-ready"
    shim.write_text("""#!/usr/bin/env python3
import os
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if sys.argv[1] == "test":
    Path(os.environ["RSTACK_TEST_MARKER"]).touch()
    time.sleep(90)
    raise SystemExit(1)
runtime_library_path = os.environ.get("REGISTRY_CARGO_RUNTIME_LIBRARY_PATH")
if runtime_library_path:
    os.environ["DYLD_FALLBACK_LIBRARY_PATH"] = runtime_library_path
os.execv(os.environ["RSTACK_TEST_BREGCTL"], sys.argv)
""")
    shim.chmod(0o700)
    slow_env = {
        **env,
        "RSTACK_BREGCTL_BIN": str(shim),
        "RSTACK_TEST_MARKER": str(ready),
        "RSTACK_TEST_BREGCTL": str(bin_dir / "bregctl"),
    }
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        starting = pool.submit(
            dev, bin_dir, slow_env, checkout, "start", ".", expected=3
        )
        eventually(ready.is_file, "the provisioning tool did not start", timeout=60)
        [run_root] = live_runs(state)
        assert not (run_root / "processes.json").exists()
        assert inventory(pg, pg_env) != baseline
        worker = command(
            "pgrep", "-f", f"rstack-dev supervisor {re.escape(str(run_root))}"
        )
        [supervisor] = worker.stdout.split()
        os.kill(int(supervisor), signal.SIGKILL)
        assert starting.result(timeout=120)["run_id"] == run_root.name
        assert (
            dev(bin_dir, env, checkout, "stop", run_root.name, "--recover")["status"]
            == "stopped"
        )
        eventually(
            lambda: (
                command("pgrep", "-f", f"{re.escape(str(shim))} test").returncode == 1
            ),
            "the worker left an unrecorded provisioning tool running",
        )
    assert live_runs(state) == []
    assert inventory(pg, pg_env) == baseline
    print(
        "Recovery drained a guarded provisioning tool before any runtime PID was recorded"
    )


def verify_native_handoff(root, bin_dir, env):
    checkout = root / "native-review"
    checkout.mkdir()
    for product in ("registry", "casework"):
        shutil.copytree(NATIVE_REVIEW / product, checkout / product)
    for name in ("dev.yaml", "service.yaml"):
        shutil.copyfile(NATIVE_REVIEW / name, checkout / name)
    shutil.copyfile(
        NATIVE_REVIEW / "dev-journeys.yaml", checkout / "dev-journeys.yaml"
    )
    for form in ("explicit", "abbreviated"):
        if form == "abbreviated":
            service_path = checkout / "service.yaml"
            dev_path = checkout / "dev.yaml"
            casework_path = checkout / "casework" / "casework.yaml"
            service = yaml.safe_load(service_path.read_text())
            plan = yaml.safe_load(dev_path.read_text())
            casework = yaml.safe_load(casework_path.read_text())
            service["products"] = plan.pop("products")
            plan["bindings"]["bregReviewAuthority"].pop("id")
            selected = plan["bindings"]["caseworkContextProvider"]
            provider_id = selected.pop("id")
            selected.pop("action")
            casework["contextProviders"][provider_id]["deploymentRef"] = "review-runtime"
            for path, contents in (
                (service_path, service), (dev_path, plan), (casework_path, casework),
            ):
                path.write_text(yaml.safe_dump(contents, sort_keys=False))

        before = files(checkout)
        report = dev(bin_dir, env, checkout, "start", ".")
        try:
            [scenario] = report["scenarios"]
            assert scenario["id"] == "native-review-ask-answer-handoff"
            assert scenario["result"] == "passed"
            if form == "abbreviated":
                run_root = Path(env["RSTACK_DEV_STATE_DIR"]) / report["run_id"]
                runtime = run_root / "casework-runtime.yaml"
                providers = yaml.safe_load(runtime.read_text())["contextProviders"]
                assert set(providers) == {"review-runtime"}
            assert files(checkout) == before
            print(f"Native review handoff passed with {form} bindings")
        finally:
            assert dev(bin_dir, env, checkout, "stop", report["run_id"])["status"] == "stopped"


def spatial_project(root, name):
    """Copy the spatial registry and write a plan that creates and reads a site."""
    checkout = root / name
    registry = checkout / "registry"
    shutil.copytree(SPATIAL, registry)
    fixture = yaml.safe_load((registry / "tests/journeys.yaml").read_text())
    people = {}
    roles = {}
    for journey in fixture["journeys"]:
        for step in journey["steps"]:
            profile = step["accessProfile"]
            claims = step["claims"]
            direct_claims = claims.get("directClaims", {})
            roles[profile] = {
                "actorKind": claims.get("actorKind", "human"),
                "claims": sorted(direct_claims),
                "accessProfiles": {"breg": [profile]},
            }
            people[step["actor"]] = {
                "subject": claims["principal"],
                "client": "spatial-smoke",
                "roles": [profile],
                "claims": {"breg": direct_claims},
                "purposes": {"breg": claims["purpose"]},
            }
    with (registry / "fixtures/seed-service-sites.jsonl").open() as records:
        site = json.loads(next(records))["data"]
    longitude, latitude = site["location"]["coordinates"]
    bbox = (
        f"{longitude - 0.01:.6f},{latitude - 0.01:.6f},"
        f"{longitude + 0.01:.6f},{latitude + 0.01:.6f}"
    )
    plan = {
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "issuer": "https://spatial-smoke.example.invalid",
        "products": {"breg": {"projects": {"breg": {"path": "registry"}}}},
        "audiences": {"breg": "breg"},
        "people": people,
        "journey": {
            "id": "spatial-smoke",
            "steps": [
                {
                    "id": "create-site",
                    "product": "breg",
                    "as": "operator",
                    "method": "POST",
                    "path": "/v1/records/service-sites",
                    "headers": {"Idempotency-Key": "spatial-smoke"},
                    "body": {"data": site},
                    "expect": {"status": 201},
                },
                {
                    "id": "read-bbox",
                    "product": "breg",
                    "as": "public-map-reader",
                    "method": "GET",
                    "path": f"/v1/records/service-sites?bbox={bbox}",
                    "expect": {
                        "status": 200,
                        "checks": [{"pointer": "/items", "length": 1}],
                    },
                },
            ],
        },
    }
    write_plan(checkout, plan, roles)
    return checkout, registry, bbox


def write_plan(checkout, plan, roles):
    """Keep the product inventory and roles together, separate from local settings."""
    (checkout / "service.yaml").write_text(json.dumps({
        "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind": "RStackService",
        "products": plan.pop("products"),
        "roles": roles,
    }))
    journey = plan.pop("journey")
    (checkout / "dev-journeys.yaml").write_text(
        json.dumps(
            {
                "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
                "kind": "RStackJourneys",
                "journeys": [journey],
            }
        )
    )
    (checkout / "dev.yaml").write_text(
        json.dumps({**plan, "journeyFile": "dev-journeys.yaml"})
    )


def verify_spatial_refusal(root, bin_dir, pg, state, env, pg_env):
    """A spatial start is refused cleanly when the administrator cannot offer PostGIS."""
    checkout, _, _ = spatial_project(root, "spatial-refusal")
    baseline = inventory(pg, pg_env)
    offered = psql(
        pg,
        pg_env,
        "SELECT default_version FROM pg_available_extensions WHERE name = 'postgis';",
    ).strip()
    supported = bool(offered) and tuple(map(int, offered.split(".")[:2])) >= (3, 5)
    report = dev(bin_dir, env, checkout, "start", ".", expected=3)
    assert report["error"]["class"] == "operational", report
    error = report["error"]["message"]
    if supported:
        message, logs_marker, _ = error.partition("; logs kept at ")
        assert re.fullmatch(
            r'PostgreSQL provisioning failed at extension\.postgis: '
            r'the administrator role cannot run CREATE EXTENSION postgis in database '
            r'"rstack_[0-9a-f]{32}_breg"; it needs a superuser',
            message,
        ), report
        if logs_marker:
            kept_logs(state, error)
    else:
        assert "PostGIS 3.5 or later installed" in error, report
    assert inventory(pg, pg_env) == baseline, report
    assert live_runs(state) == [], report
    print("A spatial start without PostGIS rights was refused and left nothing behind")


def encrypted_project(root, name):
    """Copy the minimal registry with a note Record type whose body is
    encrypted, and write a plan that creates a note and reads it back.

    The fixture journeys leave notes alone: `bregctl test` runs them without
    field-encryption key state, so a fixture step that wrote an encrypted
    field would be refused there before the run reached its own key."""
    checkout = root / name
    registry = checkout / "registry"
    shutil.copytree(MINIMAL, registry)
    source = (registry / "registry.yaml").read_text()
    for anchor, addition in [
        (
            "\nactions:\n",
            "  note:\n"
            "    route: notes\n"
            "    primaryDataset: directory\n"
            "    mutationMode: mutable\n"
            "    classification: restricted\n"
            "    label: Note\n"
            "    description: A note whose body is encrypted.\n"
            "    fields:\n"
            "      - {id: title, type: string, required: true, minimumLength: 1,"
            " maximumLength: 160, classification: internal}\n"
            "      - {id: body, type: string, required: true, minimumLength: 1,"
            " maximumLength: 2000, classification: restricted, encrypted: true}\n"
            "      - {id: jurisdiction, type: string, required: true, minimumLength: 1,"
            " maximumLength: 40, classification: internal}\n",
        ),
        (
            "      actions:\n        - action: update-contact-email\n",
            "        - recordType: note\n"
            "          operations: [create, get]\n"
            "          readableFields: [title, body, jurisdiction]\n"
            "          writableFields: [title, body, jurisdiction]\n"
            "          rowBoundaries:\n"
            "            - {field: jurisdiction, claim: jurisdiction, operator: equals}\n",
        ),
    ]:
        # Each addition goes in front of its anchor: the note after the
        # contact Record type, and its grant after the contact grant.
        assert source.count(anchor) == 1, anchor
        source = source.replace(anchor, addition + anchor)
    (registry / "registry.yaml").write_text(source)
    # Both fixture principals hold the same grant, so each fixture step names
    # the person whose jurisdiction it expects.
    people = {
        "synthetic-directory-editor": ("editor", "zone-a"),
        "synthetic-foreign-editor": ("foreign-editor", "zone-b"),
    }
    schema_test_people = {}
    steps = 0
    for line in (registry / "tests/journeys.yaml").read_text().splitlines():
        if match := re.fullmatch(r"  - id: (\S+)", line):
            journey = schema_test_people.setdefault(match[1], {})
        elif match := re.fullmatch(r"      - id: (\S+)", line):
            step = match[1]
            steps += 1
        elif match := re.fullmatch(r" +principal: (\S+)", line):
            journey[step] = people[match[1]][0]
    assert steps and sum(map(len, schema_test_people.values())) == steps, (
        schema_test_people
    )
    body = f"encrypted-note-{secrets.token_hex(8)}"
    plan = {
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "issuer": "https://directory-smoke.example.invalid",
        "products": {"breg": {"projects": {"breg": {"path": "registry"}}}},
        "audiences": {"breg": "directory"},
        "people": {
            alias: {
                "subject": principal,
                "client": "directory-smoke",
                "roles": ["directory-editor"],
                "claims": {"breg": {"jurisdiction": jurisdiction}},
                "purposes": {"breg": "directory-administration"},
            }
            for principal, (alias, jurisdiction) in people.items()
        },
        "schemaTestPeople": schema_test_people,
        "journey": {
            "id": "encrypted-note",
            "steps": [
                {
                    "id": "create-note",
                    "product": "breg",
                    "as": "editor",
                    "method": "POST",
                    "path": "/v1/records/notes",
                    "headers": {"Idempotency-Key": "encrypted-note"},
                    "body": {
                        "data": {
                            "title": "Encrypted note",
                            "body": body,
                            "jurisdiction": "zone-a",
                        }
                    },
                    "expect": {"status": 201},
                    "capture": {
                        "note": {
                            "type": "pointer",
                            "pointer": "/data/recordId",
                        }
                    },
                },
                {
                    "id": "read-note",
                    "product": "breg",
                    "as": "editor",
                    "method": "GET",
                    "path": "/v1/records/notes/{{note}}",
                    "expect": {
                        "status": 200,
                        "json": {"/data/domainData/body": body},
                    },
                },
            ],
        },
    }
    write_plan(checkout, plan, {
        "directory-editor": {
            "actorKind": "human",
            "claims": ["jurisdiction"],
            "accessProfiles": {"breg": ["directory-editor"]},
        },
    })
    return checkout, body


def field_key(state, run):
    """The run's key, after checking its custody: an owner-only file in the
    owner-only run directory holding 32 random bytes in base64."""
    key = state / run / "field-key"
    assert key.parent.stat().st_mode & 0o777 == 0o700, key
    assert key.stat().st_mode & 0o777 == 0o600, key
    encoded = key.read_bytes()
    assert len(base64.b64decode(encoded, validate=True)) == 32, key
    return encoded


def tree_bytes(root, skip=()):
    return [
        path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and path not in skip
    ]


def without_key(encoded, outputs):
    """No output carries the key, as base64 or as raw bytes. The assertion
    names no value so a failure cannot print the key."""
    raw = base64.b64decode(encoded)
    for output in outputs:
        assert encoded not in output and raw not in output, "the field key leaked"


def stored_values(pg, pg_env, run):
    """Every row of the run's BReg database, as text with byte columns hex
    encoded, so plaintext is found whether it sits in text or bytes."""
    dump = checked(
        pg / "pg_dump",
        "--data-only",
        env={**pg_env, "PGDATABASE": f"rstack_{run}_breg"},
    )
    return lambda value: value.encode() in dump or value.encode().hex().encode() in dump


def verify_field_encryption(root, bin_dir, pg, state, env, pg_env):
    """A project with encrypted fields runs on a per-run key that stays in the
    run directory and is removed on every cleanup path."""
    checkout, body = encrypted_project(root, "encrypted")
    before = files(checkout)
    baseline = inventory(pg, pg_env)

    report, printed = dev_output(bin_dir, env, checkout, "start", ".")
    run = report["run_id"]
    try:
        assert report["scenarios"][0]["result"] == "passed", report
        key = field_key(state, run)
        credential(bin_dir, env, checkout, run, "editor")
        _, token = dev_output(bin_dir, env, checkout, "token", run, "--as", "editor")
        _, status = dev_output(bin_dir, env, checkout, "status", run)
        without_key(
            key,
            [printed, token, status]
            + tree_bytes(state / run, skip={state / run / "field-key"})
            + tree_bytes(checkout),
        )
        stored = stored_values(pg, pg_env, run)
        assert stored("Encrypted note") and stored("__bregEncryptedV1")
        assert not stored(body), "the encrypted body is stored in plaintext"
    finally:
        stopped, printed = dev_output(bin_dir, env, checkout, "stop", run)
    assert stopped["status"] == "stopped", stopped
    assert not (state / run).exists()
    without_key(key, [printed])
    assert inventory(pg, pg_env) == baseline
    print("An encrypted field round-tripped on an owner-only run key that stop removed")

    short = dev(bin_dir, env, checkout, "start", ".", "--ttl", "5s")
    field_key(state, short["run_id"])
    wait_for_stop(bin_dir, env, checkout, short["run_id"])
    assert not (state / short["run_id"]).exists()
    assert live_runs(state) == []

    # The runtime fixture copies the key it was given so the test can look
    # for it in everything the failed start left behind.
    seen = root / "failed-run-key"
    failing = root / "failing-breg"
    failing.write_text(
        "#!/bin/sh\numask 077\n"
        f"cp \"$(dirname \"$2\")/field-key\" '{seen}'\n"
        "printf 'boom\\n' >&2\nexit 1\n"
    )
    failing.chmod(0o700)
    failure_env = {**env, "RSTACK_BREG_BIN": str(failing)}
    report, printed = dev_output(
        bin_dir, failure_env, checkout, "start", ".", expected=1
    )
    assert "breg exited before readiness" in report["error"]["message"], report
    logs = kept_logs(state, report["error"]["message"])
    key = seen.read_bytes()
    assert len(base64.b64decode(key, validate=True)) == 32
    assert not list(state.rglob("field-key")), "a failed start kept its key"
    without_key(key, [printed] + tree_bytes(logs.parent))
    assert live_runs(state) == []
    assert inventory(pg, pg_env) == baseline

    report, run = lose_supervisor(bin_dir, checkout, state, env)
    lost, printed = dev_output(bin_dir, env, checkout, "stop", run, expected=3)
    key = field_key(state, run)
    assert lost["recovery"]["field_encryption_key"] == str(state / run / "field-key")
    without_key(key, [printed])
    recovered, printed = dev_output(bin_dir, env, checkout, "stop", run, "--recover")
    assert recovered["status"] == "stopped", recovered
    assert not (state / run).exists()
    without_key(key, [printed])
    assert_nothing_listening(bin_dir, report["products"].values())
    assert inventory(pg, pg_env) == baseline
    assert live_runs(state) == []
    assert files(checkout) == before
    print("TTL expiry, a failed start and stop --recover removed the run's key")


def verify_spatial(root, bin_dir, pg, env, pg_env):
    checkout, registry, bbox = spatial_project(root, "spatial")
    before = files(registry)
    baseline = inventory(pg, pg_env)
    report = dev(bin_dir, env, checkout, "start", ".")
    run = report["run_id"]
    try:
        assert report["scenarios"][0]["result"] == "passed"
        origin = report["products"]["breg"]
        collection = f"{origin}/v1/gis/collections/service-site.map-reader"
        headers = credential(bin_dir, env, checkout, run, "public-map-reader")
        with HTTP.open(Request(collection, headers=headers), timeout=30) as response:
            metadata = json.load(response)
        items = next(
            link["href"] for link in metadata["links"] if link["rel"] == "items"
        )
        assert items == f"{collection}/items"
        request = Request(f"{items}?bbox={bbox}&f=json", headers=headers)
        with HTTP.open(request, timeout=30) as response:
            features = json.load(response)
        assert features["type"] == "FeatureCollection"
        assert len(features["features"]) == 1
        owners = set()
        for label in ("breg_test", "breg"):
            prefix = f"rstack_{run}_{label}"
            db_env = {**pg_env, "PGDATABASE": prefix}
            extension = psql(
                pg,
                db_env,
                """SELECT n.nspname
                FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
                WHERE e.extname = 'postgis';""",
            ).strip()
            assert extension == "registry_spatial_ext"
            owner = psql(
                pg,
                db_env,
                f"""SELECT granted.rolname
                FROM pg_auth_members membership
                JOIN pg_roles grantee ON grantee.oid = membership.member
                JOIN pg_roles granted ON granted.oid = membership.roleid
                WHERE grantee.rolname = '{prefix}_migration'
                AND granted.rolname LIKE 'breg_bbox_%' AND NOT granted.rolcanlogin
                AND membership.set_option AND NOT membership.inherit_option
                AND NOT membership.admin_option
                AND NOT pg_has_role('{prefix}_runtime', granted.oid, 'MEMBER');""",
            ).strip()
            assert owner.startswith("breg_bbox_") and "\n" not in owner
            owners.add(owner)
        assert len(owners) == 2
        assert files(registry) == before
    finally:
        assert dev(bin_dir, env, checkout, "stop", run)["status"] == "stopped"
    assert inventory(pg, pg_env) == baseline
    print("Spatial BReg bbox journey passed with distinct, cleaned-up spatial roles")


def verify_offline_plan(root, bin_dir, project):
    state = root / "offline-check-runs"
    check_env = {
        key: value
        for key, value in os.environ.items()
        if key
        not in {
            "RSTACK_DEV_DATABASE_URL",
            "RSTACK_DEV_DATABASE_CA",
            "RSTACK_BREG_BIN",
            "RSTACK_CASEWORK_BIN",
        }
    }
    check_env["RSTACK_BREGCTL_BIN"] = str(bin_dir / "bregctl")
    check_env["RSTACK_CASEWORKCTL_BIN"] = str(bin_dir / "caseworkctl")
    check_env["RSTACK_DEV_STATE_DIR"] = str(state)
    report = dev(bin_dir, check_env, project, "check", ".")
    assert report["ok"] and report["status"] == "complete"
    assert report["diagnostics"] == []
    assert not state.exists()

    review_pair = root / "offline-review-context-fields"
    shutil.copytree(STACK / "products/breg/examples/facility", review_pair / "registry")
    shutil.copytree(
        STACK / "products/casework/examples/canonical-review",
        review_pair / "casework",
    )
    facility = STACK / "products/breg/examples/facility"
    paired_service = yaml.safe_load((facility / "service.yaml").read_text())
    paired_service["products"]["breg"]["projects"]["breg"]["path"] = "registry"
    paired_service["products"]["casework"] = {"path": "casework"}
    paired_plan = yaml.safe_load((facility / "dev.yaml").read_text())
    paired_plan["issuer"] = "https://identity.example.test"
    paired_plan["audiences"]["casework"] = "urn:facility:casework"
    paired_plan["bindings"] = {
        "bregReviewAuthority": {
            "id": "casework", "producer": "facility-registry", "identity": "producer",
        },
        "caseworkContextProvider": {
            "id": "facility-proposal-context", "identity": "context-status",
            "action": "correct-address",
        },
    }
    paired_plan["people"]["reviewer"]["roles"].append("staff")
    paired_plan["people"].update({
        "producer": {
            "subject": "facility-registry-review-producer",
            "client": "facility-registry-producer", "roles": ["requester"],
        },
        "context-status": {
            "subject": "casework-status-reader", "client": "casework-service",
            "roles": ["review-status"], "purposes": {"breg": "facility-review"},
        },
    })
    (review_pair / "dev.yaml").write_text(yaml.safe_dump(paired_plan, sort_keys=False))
    paired_service["roles"].update({
        "staff": {"actorKind": "human", "accessProfiles": {"casework": ["staff"]}},
        "requester": {"actorKind": "service", "accessProfiles": {"casework": ["requester"]}},
        "review-status": {
            "actorKind": "service", "accessProfiles": {"breg": ["casework-review-status"]},
        },
    })
    (review_pair / "service.yaml").write_text(yaml.safe_dump(paired_service, sort_keys=False))
    shutil.copyfile(facility / "dev-journeys.yaml", review_pair / "dev-journeys.yaml")
    accepted = dev(bin_dir, check_env, review_pair, "check", ".")
    assert accepted["ok"] and accepted["diagnostics"] == [], accepted

    registry = review_pair / "registry/registry.yaml"
    authored = registry.read_text()
    complete = "readableContextFields: [facilityId, currentAddressLine, changes, supportingDocument]"
    incomplete = "readableContextFields: [facilityId, changes]"
    assert authored.count(complete) == 1
    registry.write_text(authored.replace(complete, incomplete))
    refused = dev(bin_dir, check_env, review_pair, "check", ".", expected=1)
    [diagnostic] = refused["diagnostics"]
    assert diagnostic["code"] == "rstack.dev.invalid-plan", diagnostic
    assert diagnostic["path"] == "/required", diagnostic
    assert Path(diagnostic["source"]["file"]) == review_pair / "casework/schemas/correct-address.schema.json"
    assert diagnostic["message"] == (
        "BReg profile proposal-reviewer cannot read required display fields for Action "
        "correct-address: currentAddressLine, supportingDocument"
    ), diagnostic
    assert diagnostic["suggestedAction"] == (
        "Grant the fields approved for this reviewer to the profile, or change the BReg "
        "review context, rebuild the BReg package and pair again."
    ), diagnostic
    [related] = diagnostic["related"]
    assert Path(related["file"]) == registry, diagnostic
    assert related["path"] == (
        "/accessProfiles/proposal-reviewer/permissions/proposals/0/readableContextFields"
    ), diagnostic
    assert related["line"] > 0 and related["column"] > 0, diagnostic
    assert not state.exists()

    retired = root / "offline-retired-grants"
    retired.mkdir()
    (retired / "dev.yaml").write_text(json.dumps({
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "people": {"intake": {"grants": {}}},
    }))
    refused = dev(bin_dir, check_env, retired, "check", ".", expected=1)
    diagnostic = next(item for item in refused["diagnostics"] if item["code"] == "config.removed-key")
    assert diagnostic["path"] == "/people/intake/grants", diagnostic
    assert "roles" in diagnostic["suggestedAction"] and "service.yaml" in diagnostic["suggestedAction"]
    assert not state.exists()

    invalid = root / "offline-invalid"
    shutil.copytree(project, invalid)
    plan = invalid / "service.yaml"
    authored = plan.read_text()
    profile = "casework: [intake]"
    unknown = "missing-check-profile"
    assert authored.count(profile) == 1
    plan.write_text(authored.replace(profile, f"casework: [{unknown}]"))
    refused = dev(bin_dir, check_env, invalid, "check", ".", expected=1)
    [diagnostic] = refused["diagnostics"]
    assert refused["status"] == "domain-refusal"
    assert diagnostic["code"] == "identity.deployment.unknown-profile", diagnostic
    assert diagnostic["path"] == "/roles/intake/accessProfiles/casework", diagnostic
    source = diagnostic["source"]
    assert Path(source["file"]) == plan, diagnostic
    assert source["line"] > 0 and source["column"] > 0, diagnostic
    assert diagnostic["suggestedAction"]
    assert unknown not in diagnostic["message"] + diagnostic["suggestedAction"]
    assert not state.exists()

    # Casework's own check refuses the context provider binding the run would
    # write, and the refusal lands on the plan field that produced it.
    binding = root / "offline-context-binding"
    binding.mkdir()
    for product in ("registry", "casework"):
        shutil.copytree(NATIVE_REVIEW / product, binding / product)
    shutil.copyfile(
        NATIVE_REVIEW / "dev-journeys.yaml", binding / "dev-journeys.yaml"
    )
    shutil.copyfile(NATIVE_REVIEW / "service.yaml", binding / "service.yaml")
    authored = (NATIVE_REVIEW / "dev.yaml").read_text()
    audience = 'breg: "urn:journey:breg"'
    assert authored.count(audience) == 1
    (binding / "dev.yaml").write_text(authored.replace(audience, "breg: registry"))
    refused = dev(bin_dir, check_env, binding, "check", ".", expected=1)
    [diagnostic] = refused["diagnostics"]
    assert refused["status"] == "domain-refusal"
    assert diagnostic["path"] == "/audiences/breg"
    assert diagnostic["message"].startswith("Casework refuses"), diagnostic
    assert (
        "contextProviders.registry.humanSourceAuthentication.audience: "
        "the resource must be one absolute URI without a fragment or userinfo."
    ) in diagnostic["message"], diagnostic
    assert not state.exists()
    print("Offline checks resolve product profiles and review disclosure with only the authoring tools")


RUN_LABEL = "org.registrystack.rstack.dev-run"


def project_volumes(checkout, state):
    identity = os.fsencode(checkout.resolve()) + b"\0" + os.fsencode(state.resolve())
    digest = hashlib.sha256(identity).hexdigest()[:32]
    volume = f"rstack-development-project-{digest}"
    label = f"org.registrystack.rstack.development-project={digest}"
    names = checked("docker", "volume", "ls", "-q", "--filter", f"label={label}")
    return [name for name in names.decode().split() if name == volume]


def remove_project_volume(checkout, state):
    for volume in project_volumes(checkout, state):
        checked("docker", "volume", "rm", volume)


def verify_restart(root, bin_dir, product):
    """Apply an authored successor, read earlier data and check audit continuity."""
    checkout = root / product
    source = (
        MINIMAL if product == "breg"
        else STACK / "products/scheduling/examples/standalone-exact-time"
    )
    shutil.copytree(source, checkout)
    state = root / f"{product}-runs"
    env = {key: value for key, value in os.environ.items() if key not in {
        "REGISTRY_STACK_POSTURE", "RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA",
    }}
    env.update({
        "RSTACK_DEV_STATE_DIR": str(state),
        f"RSTACK_{product.upper()}CTL_BIN": str(bin_dir / f"{product}ctl"),
        f"RSTACK_{product.upper()}_BIN": str(bin_dir / product),
    })
    other_state = root / f"{product}-other-runs"
    other_env = {**env, "RSTACK_DEV_STATE_DIR": str(other_state)}

    def release():
        for current_env, current_state in ((env, state), (other_env, other_state)):
            for run_root in live_runs(current_state):
                dev(bin_dir, current_env, checkout, "stop", run_root.name)
            remove_project_volume(checkout, current_state)

    with cleanup(release):
        first = dev(bin_dir, env, checkout, "start", ".")
        first_id = first["run_id"]
        assert first["scenarios"] and all(item["result"] == "passed" for item in first["scenarios"]), first
        other = dev(bin_dir, other_env, checkout, "start", ".")
        assert other["database"]["volume"] != first["database"]["volume"], other
        dev(bin_dir, other_env, checkout, "stop", other["run_id"], "--clean")
        dev(bin_dir, env, checkout, "stop", first_id)
        first = dev(bin_dir, env, checkout, "start", ".")
        first_id = first["run_id"]
        assert first["scenarios"] and all(item["result"] == "skipped" for item in first["scenarios"]), first
        assert not any("skipReason" in item for item in first["scenarios"]), first
        runtime = Path(first["runtimeConfigs"][product])
        config = yaml.safe_load(runtime.read_text())
        audit = Path(config["audit"]["path"])
        base = first["products"][product]
        person = "editor" if product == "breg" else "reader"
        headers = credential(bin_dir, env, checkout, first_id, person)
        if product == "breg":
            status, result = post_json(
                base + "/v1/records/contacts",
                {**headers, "Idempotency-Key": "retention-contact"},
                {"data": {"name": "Retained contact", "email": "retained@example.test", "jurisdiction": "zone-a"}},
            )
            assert status == 201, (status, result)
            path = f"/v1/records/contacts/{result['data']['recordId']}"
            expected = "Retained contact"
        else:
            records = (checkout / "records.yaml").read_text()
            inventory = root / "operator-records.yaml"
            inventory.write_text(records.replace(
                "locations:\n", "locations:\n  retained-counter:\n    timezone: UTC\n", 1,
            ))
            checked(
                bin_dir / "schedulingctl", "records", "apply",
                "--posture", "development", "--runtime-config", runtime, inventory, env=env,
            )
            path, expected = "/v1/locations", "retained-counter"
        status, body = get_body(base + path, headers)
        assert status == 200 and expected in body
        held = dev(bin_dir, env, checkout, "start", ".", "--clean", expected=1)
        assert "live development run holds this project" in held["error"]["message"], held
        dev(bin_dir, env, checkout, "stop", first_id)
        journal = audit if product == "breg" else audit.with_suffix(".schedulingctl.jsonl")
        prior = journal.read_bytes()
        assert prior.endswith(b"\n")
        volume = first["database"]["volume"]
        assert volume in project_volumes(checkout, state)
        state_dir = Path(first["database"]["developmentState"])
        state_dir.chmod(0o755)
        try:
            refused = dev(bin_dir, env, checkout, "start", ".", "--clean", expected=1)
            assert f"chmod 700 {state_dir}" in refused["error"]["message"], refused
            assert volume in project_volumes(checkout, state)
        finally:
            state_dir.chmod(0o700)
        generation = state_dir / "generation"
        saved_generation = generation.read_bytes()
        generation.write_bytes(b"other")
        try:
            refused = dev(bin_dir, env, checkout, "start", ".", expected=1)
            message = refused["error"]["message"]
            assert volume in message and str(state_dir) in message and "--clean" in message, refused
        finally:
            generation.write_bytes(saved_generation)
        if product == "breg":
            scenario = checkout / "dev-journeys.yaml"
            original = scenario.read_text()
            scenario.write_text(original.replace("contact@example.test", "changed@example.test"))
            try:
                for _ in range(2):
                    changed = dev(bin_dir, env, checkout, "start", ".", expected=1)
                    assert changed["scenarios"][0]["result"] == "failed", changed
                    assert "--clean" in changed["scenarios"][0]["action"], changed
                    dev(bin_dir, env, checkout, "stop", changed["run_id"])
            finally:
                scenario.write_text(original)
            registry = checkout / "registry.yaml"
            original = registry.read_text()
            revised, count = re.subn(r'(?m)^  version: .*$', '  version: 0.2.0', original, count=1)
            assert count == 1 and revised != original
            registry.write_text(revised)
            try:
                unsupported = dev(bin_dir, env, checkout, "start", ".", expected=1)
                message = unsupported["error"]["message"]
                assert "registry-version-changed" in message and "--clean" in message, unsupported
                assert "--reviewed-migrations" not in message, unsupported
            finally:
                registry.write_text(original)

        authored = checkout / ("registry.yaml" if product == "breg" else "scheduling.yaml")
        before = authored.read_text()
        if product == "breg":
            after = before.replace("\nactions:\n", """
  directory-note:
    route: directory-notes
    primaryDataset: directory
    mutationMode: mutable
    fields:
      - {id: name, type: string, maximumLength: 160, classification: internal}

actions:
""", 1)
        else:
            after = before.replace('version: "1"', 'version: "2"', 1)
        assert after != before
        authored.write_text(after)
        second = dev(bin_dir, env, checkout, "start", ".")
        for item in second["scenarios"]:
            assert item["result"] == "skipped" and item["skipReason"] == "configuration-changed", second
            assert f"rstack dev stop {second['run_id']} --clean" in item["action"], second
        new_runtime = Path(second["runtimeConfigs"][product])
        current = yaml.safe_load(new_runtime.read_text())
        assert current["identity"]["databaseId"] == config["identity"]["databaseId"]
        assert current["audit"]["path"] == str(audit)
        if product == "scheduling":
            assert current["package"]["root"] != config["package"]["root"]
        assert first["database"]["volume"] == second["database"]["volume"]
        if product == "breg":
            assert current["package"]["root"] != config["package"]["root"]
            activation = json.loads(checked(
                bin_dir / "bregctl", "--format", "json", "status",
                "--posture", "development", "--runtime-config", new_runtime, env=env,
            ))
            assert len(activation["ledger"]) == 2, activation
        headers = credential(bin_dir, env, checkout, second["run_id"], person)
        status, body = get_body(second["products"][product] + path, headers)
        assert status == 200 and expected in body
        dev(bin_dir, env, checkout, "stop", second["run_id"])
        updated = journal.read_bytes()
        # The current local audit format removed hash chaining. Verify that
        # restart preserved every prior byte and appended complete entries.
        assert updated.startswith(prior) and updated != prior
        for line in updated[len(prior):].splitlines():
            assert json.loads(line)["eventId"]
        if product == "scheduling":
            checked("docker", "volume", "rm", volume)
            clean = dev(bin_dir, env, checkout, "start", ".")
            assert clean["database"]["replacedMissingVolume"], clean
            assert all(item["result"] == "passed" for item in clean["scenarios"]), clean
        else:
            clean = dev(bin_dir, env, checkout, "start", ".", "--clean")
        headers = credential(bin_dir, env, checkout, clean["run_id"], person)
        if product == "breg":
            assert get(clean["products"][product] + path, headers) == 404
        else:
            status, body = get_body(clean["products"][product] + path, headers)
            assert status == 200 and expected not in body
        # A run that has just ended still holds its project for a moment. The
        # command that cleans it waits for the release.
        dev(bin_dir, env, checkout, "stop", clean["run_id"])
        [project_lock] = state.glob("development-project-*.lock")
        with project_lock.open("r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release = threading.Timer(2, fcntl.flock, (held, fcntl.LOCK_UN))
            release.start()
            try:
                cleaned = dev(bin_dir, env, checkout, "stop", clean["run_id"], "--clean")
            finally:
                release.join()
        assert cleaned["cleaned"], cleaned
        assert not project_volumes(checkout, state)
        print(f"{product} retained its record and appended to the same audit journal after an edit, then --clean removed the record")


def labelled_containers(run=None):
    """IDs of the containers a managed run labelled: one run's, or every run's."""
    label = RUN_LABEL if run is None else f"{RUN_LABEL}={run}"
    filters = ["--filter", f"label={label}"]
    if lane := os.environ.get("RSTACK_DEV_TEST_DOCKER_LABEL"):
        filters.extend(["--filter", f"label={lane}"])
    listed = checked("docker", "ps", "--all", "--quiet", "--no-trunc", *filters)
    return set(listed.decode().split())


PRODUCTION_STARTERS = {
    "breg": ("bregctl", "init"),
    "casework": ("caseworkctl", "init"),
    "evidence": ("evidencectl", "init", "--profile", "local", "--template-dir", EVIDENCE),
    "messaging": ("messagingctl", "init"),
    "scheduling": ("schedulingctl", "init", "--template", "standalone-exact-time"),
    "documents": ("documentsctl", "init"),
    "coordinator": ("coordinatorctl", "init"),
    "adapter": ("adapterctl", "init"),
    "render": ("registry-render", "init"),
    "discovery": ("discoveryctl", "init"),
}


def verify_package_posture(bin_dir, checkout, runtime, env, product, placeholder):
    if product == "breg":
        package = Path(yaml.safe_load(runtime.read_text())["package"]["root"])
        # Plan checks the target package under production rules before
        # resolving database credentials. Leave the private probe root empty.
        example = (checkout / "runtime.example.yaml").read_text()
        marker = "root: /var/lib/breg/package"
        assert example.count(marker) == 1
        package_probe = runtime.parent / "production-package-probe.yaml"
        secrets = runtime.parent / "production-probe-secrets"
        secrets.mkdir(mode=0o700)
        example = example.replace("root: /var/lib/breg/secrets", f"root: {json.dumps(str(secrets))}")
        package_probe.write_text(example.replace(marker, f"root: {json.dumps(str(package))}"))
        result = command(
            bin_dir / "bregctl", "--format", "json", "plan",
            "--runtime-config", package_probe, "--package", package, env=env,
        )
        report = json.loads(result.stdout)
        if placeholder:
            assert result.returncode == 1 and any(
                diagnostic["code"] == "breg.posture.placeholder-identity"
                and diagnostic["path"] == "/project/canonicalBaseIri"
                for diagnostic in report["diagnostics"]
            ), report
            print("BReg's placeholder canonicalBaseIri was refused by the production package loader")
        else:
            [diagnostic] = report["diagnostics"]
            assert diagnostic["code"].endswith(".database-configuration.refused"), report
            print("BReg's package with an authored canonicalBaseIri loaded in production")
    elif product == "evidence":
        # The candidate bundle is copied byte for byte to the runtime package root.
        bundle = runtime.parent / "bundle"
        result = command(
            bin_dir / "evidence", "bundle-check", "--bundle", bundle, "--json", env=env,
        )
        report = json.loads(result.stdout)
        assert result.returncode == 1 and any(
            diagnostic["code"] == "evidence.posture.local-assurance"
            and diagnostic["path"] == "/assuranceProfile"
            for diagnostic in report["diagnostics"]
        ), report
        print("Evidence's bundle with assuranceProfile local was refused in production")


def verify_production_refusal(root, bin_dir, product):
    """Check the generated runtime and the package it names under production."""
    placeholder = product == "breg-placeholder"
    external = product == "evidence-external-issuer"
    if placeholder:
        product = "breg"
    if external:
        product = "evidence"
    init_tool, *args = PRODUCTION_STARTERS[product]
    checkout = root / "project"
    env = {key: value for key, value in os.environ.items() if key not in {
        "REGISTRY_STACK_POSTURE", "RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA",
    }}
    checked(bin_dir / init_tool, *args, checkout, env=env)
    if placeholder:
        authored = checkout / "registry.yaml"
        text = authored.read_text()
        marker = "canonicalBaseIri: https://directory.example.gov"
        assert text.count(marker) == 1
        authored.write_text(text.replace(marker, "canonicalBaseIri: https://directory.example.invalid"))
    if product == "evidence":
        # The posture checks need neither a register nor an age check.
        plan_path = checkout / "dev.yaml"
        plan = yaml.safe_load(plan_path.read_text())
        del plan["sourceMocks"], plan["askOnStart"]
        plan_path.write_text(yaml.safe_dump(plan, sort_keys=False))
        (checkout / "dev-journeys.yaml").write_text(
            "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\n"
            "kind: RStackJourneys\n"
            "journeys:\n"
            "  - id: list-definitions\n"
            "    steps:\n"
            "      - {id: list, product: evidence, as: caller, method: GET, "
            "path: /v1/evidence-definitions, expect: {status: 200}}\n"
        )
    runtime_name = "registry-render" if product == "render" else product
    state = root / "runs"
    env.update({
        "RSTACK_DEV_STATE_DIR": str(state),
        f"RSTACK_{product.upper()}CTL_BIN": str(bin_dir / init_tool),
        f"RSTACK_{product.upper()}_BIN": str(bin_dir / runtime_name),
    })
    source = None
    source_thread = None
    if product == "discovery" or external:
        if external:
            path, content_type = "/oauth2/jwks", "application/json"
            keys = STACK / "products/evidence/fixtures/conformance/consumer-verification/jwks.json"
            payload = keys.read_bytes()
        else:
            path = "/evidence.jsonld"
            content_type = 'application/ld+json;profile="https://registrystack.org/discovery/profile/v1"'
            payload = (STACK / "products/discovery/fixtures/descriptions/v1/evidence.jsonld").read_bytes()

        class SourceHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != path:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_):
                pass

        source = ThreadingHTTPServer(("127.0.0.1", 0), SourceHandler)
        if external:
            issuer = f"http://127.0.0.1:{source.server_port}"
            plan = checkout / "dev.yaml"
            plan_text = plan.read_text()
            assert plan_text.count("issuer: run") == 1
            plan.write_text(plan_text.replace("issuer: run", f"issuer: {issuer}\nexternalJwksUri: {issuer}{path}"))
            scenarios = checkout / "dev-journeys.yaml"
            scenarios.write_text(scenarios.read_text().split("journeys:", 1)[0] + "journeys: []\n")
        else:
            origins = checkout / "origins.yaml"
            origins.write_text(origins.read_text().replace("38090", str(source.server_port)).replace("enabled: false", "enabled: true"))
        source_thread = threading.Thread(target=source.serve_forever)
        source_thread.start()

    def release():
        if source is not None:
            source.shutdown()
            source.server_close()
            source_thread.join()
        for run_root in live_runs(state):
            dev(bin_dir, env, checkout, "stop", run_root.name)
        remove_project_volume(checkout, state)

    with cleanup(release):
        report = dev(bin_dir, env, checkout, "start", ".")
        runtime = Path(report["runtimeConfigs"][product])
        tool, action, flags = {
            "breg": ("bregctl", "verify", ("--runtime-config", runtime)),
            "casework": ("caseworkctl", "check", (checkout, "--runtime-config", runtime)),
            "evidence": ("evidence", "check", ("--runtime-config", runtime)),
            "messaging": ("messagingctl", "check", ("--runtime-config", runtime)),
            "scheduling": ("schedulingctl", "check", (checkout, "--runtime-config", runtime)),
            "documents": ("documentsctl", "check", ("--runtime-config", runtime)),
            "coordinator": ("coordinatorctl", "check", ("--runtime-config", runtime)),
            "adapter": ("adapterctl", "check", (checkout, "--runtime-config", runtime)),
            "render": ("registry-render", "check", ("--runtime-config", runtime)),
            "discovery": ("discoveryctl", "check", ("--runtime-config", runtime)),
        }[product]
        code, pointer = {
            "adapter": ("platform.posture.test-issuer", "/oidc/issuers/main/jwksSource"),
            "coordinator": ("platform.posture.test-issuer", "/deployment/authentication/issuers/main/jwksSource"),
            "discovery": ("discovery.posture.loopback-catalog-url", "/origins/0/catalogUrl"),
            "evidence": ("evidence.posture.local-assurance", "/assuranceProfile"),
        }.get(product, ("platform.posture.test-issuer", "/authentication/oidc/issuers/main/jwksSource"))
        args = (bin_dir / tool, action, *flags, "--format", "json")
        production = command(*args, cwd=checkout, env=env)
        assert production.returncode != 0, f"{product} accepted {runtime} in production"
        refusal = json.loads(production.stdout)
        assert any(
            diagnostic["code"] == code and diagnostic["path"] == pointer
            and diagnostic["severity"] == "error"
            for diagnostic in refusal["diagnostics"]
        ), (product, code, pointer, refusal)
        development = command(*args, "--posture", "development", cwd=checkout, env=env)
        assert development.returncode == 0, (product, development.stdout, development.stderr)
        if product == "discovery":
            package = Path(yaml.safe_load(runtime.read_text())["package"]["root"])
            index = package / "discovery-index.json"
            probe = command(
                bin_dir / tool, "check", "--format", "json", "--index", index,
                cwd=checkout, env=env,
            )
            assert probe.returncode == 1 and any(
                diagnostic["code"] == code and diagnostic["path"] == pointer
                for diagnostic in json.loads(probe.stdout)["diagnostics"]
            ), probe.stdout.decode()
        mode = " with external issuer" if external else ""
        print(f"{product}{mode} refused {code} at {pointer} in production and passed development")
        verify_package_posture(bin_dir, checkout, runtime, env, product, placeholder)


def verify_managed_run(report, state, image):
    """The run names its image and owns one loopback-only, TLS-verified server."""
    run = report["run_id"]
    assert report["database"]["mode"] == "managed", report
    assert report["database"]["image"].startswith(image), report
    [container] = labelled_containers(run)
    published = checked("docker", "port", container, "5432/tcp").decode().split()
    assert published and all(
        address.startswith("127.0.0.1:") for address in published
    ), published
    runtime = urlsplit((state / run / "breg-runtime-url").read_text())
    assert f"{runtime.hostname}:{runtime.port}" in published, published
    return container


def exercise_managed(root, bin_dir, project, spatial):
    """Without an administrator URL each run starts and removes its own server."""
    checkout = root / "licensing"
    shutil.copytree(project, checkout)
    before = files(checkout)
    state = root / "runs"
    env = {
        **{
            key: value
            for key, value in os.environ.items()
            if key not in {"RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA"}
        },
        "RSTACK_DEV_STATE_DIR": str(state),
        "RSTACK_BREGCTL_BIN": str(bin_dir / "bregctl"),
        "RSTACK_BREG_BIN": str(bin_dir / "breg"),
        "RSTACK_CASEWORKCTL_BIN": str(bin_dir / "caseworkctl"),
        "RSTACK_CASEWORK_BIN": str(bin_dir / "casework"),
    }
    baseline = labelled_containers()
    started = []

    def release():
        for run_root in live_runs(state):
            dev(bin_dir, env, checkout, "stop", run_root.name)
        for run in started:
            left = labelled_containers(run)
            if left:
                print(f"Removing containers left by run {run}: {sorted(left)}")
                checked("docker", "rm", "--force", "--volumes", *sorted(left))
        remove_project_volume(checkout, state)
        remove_project_volume(root / "alone-breg", state)
        remove_project_volume(root / "alone-casework", state)
        if spatial:
            remove_project_volume(root / "spatial", state)

    with cleanup(release):
        report = dev(bin_dir, env, checkout, "start", ".")
        started.append(report["run_id"])
        assert report["scenarios"][0]["result"] == "passed", report
        verify_managed_run(report, state, "postgres:")
        assert dev(bin_dir, env, checkout, "stop", report["run_id"])["status"] == "stopped"
        assert labelled_containers(report["run_id"]) == set()
        assert_nothing_listening(bin_dir, report["products"].values())
        print("A managed run passed its journey on its own loopback TLS server and removed it")

        verify_alone(root, bin_dir, env)
        assert labelled_containers() == baseline

        short = dev(bin_dir, env, checkout, "start", ".", "--ttl", "1s")
        started.append(short["run_id"])
        wait_for_stop(bin_dir, env, checkout, short["run_id"])
        assert labelled_containers(short["run_id"]) == set()

        failing = root / "failing-casework"
        failing.write_text("#!/bin/sh\nprintf 'boom\\n' >&2\nexit 1\n")
        failing.chmod(0o700)
        failure_env = {**env, "RSTACK_CASEWORK_BIN": str(failing)}
        failed = dev(bin_dir, failure_env, checkout, "start", ".", expected=1)
        assert "casework exited before readiness" in failed["error"]["message"], failed
        fresh_state = root / "failed-start-state"
        fresh_env = {**failure_env, "RSTACK_DEV_STATE_DIR": str(fresh_state)}
        failed = dev(bin_dir, fresh_env, checkout, "start", ".", expected=1)
        assert "casework exited before readiness" in failed["error"]["message"], failed
        assert not project_volumes(checkout, fresh_state)
        assert not any(path.is_dir() for path in fresh_state.glob("development-project-*"))
        assert labelled_containers() == baseline
        print("TTL expiry and a failed start removed the managed server")

        lost, run = lose_supervisor(bin_dir, checkout, state, env)
        started.append(run)
        [container] = labelled_containers(run)
        status = dev(bin_dir, env, checkout, "status", run, expected=3)
        assert status["recovery"]["container"] == f"rstack-dev-{run}", status
        held = dev(bin_dir, env, checkout, "start", ".", expected=1)
        assert f"rstack dev stop {run} --recover" in held["error"]["message"], held
        checked("docker", "stop", container)
        recovered = dev(bin_dir, env, checkout, "stop", run, "--recover")
        assert recovered["status"] == "stopped", recovered
        assert recovered["recovered"]["containers"] == [container], recovered
        assert f"rstack_{run}_breg_test" in recovered["recovered"]["databases_and_roles"], recovered
        assert lost["database"]["volume"] in project_volumes(checkout, state)
        assert labelled_containers(run) == set()
        assert_nothing_listening(bin_dir, lost["products"].values())
        print("stop --recover removed a lost managed run's server without an administrator URL")

        if spatial:
            spatial_checkout, _, _ = spatial_project(root, "spatial")
            began = time.monotonic()
            report = dev(bin_dir, env, spatial_checkout, "start", ".")
            started.append(report["run_id"])
            verify_managed_run(report, state, "postgis/postgis:")
            assert report["scenarios"][0]["result"] == "passed", report
            stopped = dev(bin_dir, env, spatial_checkout, "stop", report["run_id"])
            assert stopped["status"] == "stopped", stopped
            assert labelled_containers(report["run_id"]) == set()
            print(
                f"A spatial managed run passed on the PostGIS image in {time.monotonic() - began:.0f} s"
            )

        assert files(checkout) == before
        assert labelled_containers() == baseline
        nothing_left_behind(state)


def browser_credential(issuer, callback, client, client_secret, audience, alias, scope="openid", *, refused=False):
    """Drive the local browser issuer's picker and code exchange without following the callback."""
    class StopAtCallback(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    http = build_opener(ProxyHandler({}), StopAtCallback())
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()
    authorization = {
        "client_id": client, "redirect_uri": callback, "response_type": "code",
        "code_challenge": challenge, "code_challenge_method": "S256",
        "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
        "scope": scope, "resource": audience,
    }
    with http.open(f"{issuer}/authorize?{urlencode(authorization)}", timeout=30) as response:
        picker = response.read().decode()
    if refused:
        assert f'value="{alias}"' not in picker
    transaction = re.search(r'name="transaction" value="([^"]+)"', picker)[1]
    try:
        http.open(f"{issuer}/authorize", urlencode({
            "transaction": transaction, "identity": alias,
        }).encode(), timeout=30).close()
    except HTTPError as redirect:
        if refused:
            assert redirect.code == 403, redirect.code
            assert json.load(redirect)["error"] == "access_denied"
            return None
        assert redirect.code == 303, redirect.code
        location = urlsplit(redirect.headers["Location"])
        assert location._replace(query="").geturl() == callback
        query = parse_qs(location.query)
        assert query["state"] == [authorization["state"]]
    else:
        raise AssertionError("The browser issuer did not redirect to the callback")
    with http.open(f"{issuer}/token", urlencode({
        "grant_type": "authorization_code", "client_id": client,
        "client_secret": client_secret, "code": query["code"][0],
        "redirect_uri": callback, "code_verifier": verifier, "resource": audience,
    }).encode(), timeout=30) as response:
        return {"Authorization": f"Bearer {json.load(response)['access_token']}"}


def verify_application_ui(bin_dir, env, project, app, inputs):
    """Use the scope-free application fixture as a signed-in browser host behind ui.dev."""
    archive, browser = (path.resolve(strict=True) for path in inputs)
    plan = yaml.safe_load((project / "dev.yaml").read_text())
    service = yaml.safe_load((project / "service.yaml").read_text())
    frontend = project / "web"
    frontend.mkdir()
    ui_port = port()
    service["ui"] = {"project": "web", "output": "dist", "dev": {
        "command": ["node", "frontend.cjs", str(ui_port)],
        "url": f"http://127.0.0.1:{ui_port}/staff/",
    }}
    (project / "service.yaml").write_text(yaml.safe_dump(service, sort_keys=False))
    plan["application"]["entry"] = "main.mjs"
    (project / "dev.yaml").write_text(yaml.safe_dump(plan, sort_keys=False))
    fixture = STACK / "products/platform/scripts/test-application-ui.mjs"
    shutil.copyfile(fixture, app / "main.mjs")
    (frontend / "frontend.cjs").write_text("""const assert = require('node:assert/strict')
const { createHash } = require('node:crypto')
const server = require('node:http').createServer((req, res) => {
  assert.equal(req.headers.cookie, undefined)
  assert.equal(req.headers.authorization, undefined)
  assert.equal(req.headers.referer, undefined)
  if (req.url === '/staff/quit') process.exit(23)
  res.setHeader('content-type', 'text/html')
  res.setHeader('set-cookie', 'frontend=ignored')
  res.end('<h1>External frontend</h1>')
})
server.on('upgrade', (req, socket) => {
  assert.equal(req.headers.cookie, undefined)
  assert.equal(req.headers.authorization, undefined)
  const accept = createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
  socket.write(`HTTP/1.1 101 Switching Protocols\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\nSec-WebSocket-Accept: ${accept}\\r\\n\\r\\n`)
  socket.end(Buffer.from([0x81, 2, 111, 107]))
})
assert.deepEqual(Object.keys(process.env).sort(), ['HOME', 'PATH'])
server.listen(Number(process.argv[2]), '127.0.0.1')
""")
    checked("npm", "install", "--no-save", "--ignore-scripts", "--no-audit", "--no-fund", str(archive), cwd=project)
    state = Path(env["RSTACK_DEV_STATE_DIR"])
    dev(bin_dir, env, project, "check", ".")
    started = dev(bin_dir, env, project, "start", ".", "--application-root", str(app))
    run = started["run_id"]
    try:
        origin = started["application"]
        generated = json.loads((state / run / "application-host.json").read_text())
        assert generated["origin"] == origin
        assert generated["port"] != urlsplit(origin).port
        assert started["database"]["mode"] == "managed"
        checked("node", str(fixture), str(browser), origin, timeout=90)
        assert get(origin + "/health", {"Host": "foreign.invalid"}) == 403
        assert get(origin + "/staff/", {"Cookie": "fixture=should-not-forward"}) == 200
        try:
            get(origin + "/staff/quit", {})
        except (URLError, OSError):
            pass
        wait_for_stop(bin_dir, env, project, run)
        assert labelled_containers(run) == set()
        assert_nothing_listening(bin_dir, [origin, f"http://127.0.0.1:{generated['port']}", f"http://127.0.0.1:{ui_port}"])
    finally:
        dev(bin_dir, env, project, "stop", run, "--clean")
    strict = dev(bin_dir, env, project, "start", ".", "--application-root", str(app), "--strict")
    try:
        origin = strict["application"]
        generated = json.loads((state / strict["run_id"] / "application-host.json").read_text())
        assert generated["port"] == urlsplit(origin).port
        assert get(origin + "/staff/", {}) == 404
        assert get(origin + "/staffing", {}) == 200
        with socket.socket() as connection:
            assert connection.connect_ex(("127.0.0.1", ui_port)) != 0
    finally:
        dev(bin_dir, env, project, "stop", strict["run_id"], "--clean")
    print("The real application origin served the external page, preserved sign-in and protected reads and writes, and cleaned up both listeners.")


def check_breg_implicit_subject(bin_dir, env, project, registry_file, registry):
    """The issuer supplies scalar sub for both scoped and scope-free BReg profiles."""
    def check_variant(config, expected=0):
        registry_file.write_text(yaml.safe_dump(config, sort_keys=False))
        return dev(bin_dir, env, project, "check", ".", expected=expected)

    def boundaries(config):
        for profile in config["accessProfiles"].values():
            if profile["permissions"]["records"][0]["rowBoundaries"] != "unrestricted":
                yield profile["permissions"]["records"][0]
            yield profile["permissions"]["actions"][0]["targets"][0]

    try:
        control = copy.deepcopy(registry)
        for grant in boundaries(control):
            grant["rowBoundaries"] = "unrestricted"
        check_variant(control)
        check_variant(registry)
        scoped = copy.deepcopy(registry)
        operator = scoped["accessProfiles"]["operator"]["permissions"]["records"][0]
        staff = scoped["accessProfiles"]["staff"]["permissions"]["records"][0]
        staff["rowBoundaries"] = copy.deepcopy(operator["rowBoundaries"])
        check_variant(scoped)
        invalid = copy.deepcopy(registry)
        for grant in boundaries(invalid):
            for boundary in grant["rowBoundaries"]:
                boundary["operator"] = "in"
        refused = check_variant(invalid, expected=1)
        assert any("scalar subject string" in item["message"] for item in refused["diagnostics"]), refused
    finally:
        registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))
    print("Dev check accepted scoped and scope-free scalar subject predicates and the unrestricted control, and refused an array subject predicate")


def write_assertion_signer(root):
    signer = root / "assertion.cjs"
    signer.write_text("""const { createPrivateKey, generateKeyPairSync, randomUUID, sign } = require('node:crypto')
const { readFileSync } = require('node:fs')
const [keyFile, client, audience, foreign] = process.argv.slice(2)
const jwk = JSON.parse(readFileSync(keyFile))
const key = foreign ? generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
  : createPrivateKey({ key: jwk, format: 'jwk' })
const enc = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const now = Math.floor(Date.now() / 1000)
const input = enc({ alg: 'ES256', typ: 'JWT', kid: jwk.kid }) + '.' +
  enc({ iss: client, sub: client, aud: audience, iat: now, exp: now + 120, jti: randomUUID() })
process.stdout.write(input + '.' + sign('sha256', Buffer.from(input),
  { key, dsaEncoding: 'ieee-p1363' }).toString('base64url'))
""")
    return signer


def exchange_service_credential(
    signer, report, path, *, who, target, granted_scope, audience=None, foreign=False,
    scope=None, expected=200, error=None,
):
    assertion = subprocess.run(
        ["node", str(signer), str(path), who, audience or report["issuer"],
         *(["foreign"] if foreign else [])],
        check=True, stdout=subprocess.PIPE, timeout=60,
    ).stdout.decode()
    form = {
        "grant_type": "client_credentials", "client_id": who, "client_assertion": assertion,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }
    if target is not None:
        form["resource"] = target
    if scope is not None:
        form["scope"] = scope
    try:
        response = HTTP.open(report["token_endpoint"], urlencode(form).encode(), timeout=30)
    except HTTPError as refused:
        assert refused.code == expected, (error, expected, refused.code)
        assert json.load(refused)["error"] == error
        return None
    with response:
        assert response.status == expected, response.status
        document = json.load(response)
        claims = document["access_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
        assert document["expires_in"] <= 300
        assert claims["exp"] - claims["iat"] <= 300 and claims["exp"] <= report["expires_at"]
        assert claims["registry_posture"] == "development"
        assert claims["client_id"] == who
        assert set(claims["scope"].split()) == set((scope or granted_scope).split())
        return {"Authorization": f"Bearer {document['access_token']}"}


def verify_scope_free_breg(root, bin_dir, application_ui=None):
    """Use one requester client for the project's browser and CLI own-record reads."""
    project = root / "project"
    shutil.copytree(STACK / "products/platform/conformance/projects/breg-project-dev", project)
    client = "people-app"
    registry_file = project / "registry/registry.yaml"
    registry = yaml.safe_load(registry_file.read_text())
    profile = registry["accessProfiles"]["operator"]
    profile.update(principalClaim="sub", actorKind="human", requesterClients=[client])
    for rule in profile["permissions"]["records"][0]["rowBoundaries"]:
        rule["claim"] = "sub"
    for rule in profile["permissions"]["actions"][0]["targets"][0]["rowBoundaries"]:
        rule["claim"] = "sub"
    staff = copy.deepcopy(profile)
    staff_scope = "records:staff"
    staff.update(default=True, requiredScopes=[staff_scope])
    staff["permissions"]["records"][0]["rowBoundaries"] = "unrestricted"
    profile["default"] = False
    registry["accessProfiles"]["staff"] = staff
    registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))
    service_file = project / "service.yaml"
    service = yaml.safe_load(service_file.read_text())
    service["roles"]["operator"]["actorKind"] = "human"
    service["roles"]["staff"] = {"actorKind": "human", "accessProfiles": {"breg": ["staff"]}}
    service_file.write_text(yaml.safe_dump(service, sort_keys=False))
    dev_file = project / "dev.yaml"
    plan = yaml.safe_load(dev_file.read_text())
    plan["issuer"] = "run"
    plan["people"] = {alias: {"subject": alias, "client": client, "roles": ["operator"]}
                      for alias in ("alice", "bob")}
    plan["people"]["staff"] = {"subject": "staff", "client": client, "roles": ["staff"]}
    plan["people"]["staff-fixture"] = {
        "subject": "staff", "client": client, "roles": ["staff"],
        "tokenFixtures": {"breg": {"scopes": []}},
    }
    plan["application"] = {
        "client": client, "callbackPath": "/callback", "healthPath": "/health",
        "entry": "main.cjs", "prepare": "prepare.cjs", "checker": "check.cjs",
        "deployment": "deployment.json", "configSchema": "fixture/run/v1",
        "configEnvironment": "FIXTURE_CONFIG", "prepareVersion": "fixture-prepare 1.0",
    }
    dev_file.write_text(yaml.safe_dump(plan, sort_keys=False))
    (project / "dev-journeys.yaml").write_text("""apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1
kind: RStackJourneys
journeys:
  - id: alice-record
    steps:
      - id: create
        product: breg
        as: alice
        method: POST
        path: /v1/actions/review-action
        headers: {Idempotency-Key: alice-record}
        body: {input: {name: Alice's record, owner: alice}}
        expect: {status: 200}
      - id: create-staff-record
        product: breg
        as: staff
        method: POST
        path: /v1/actions/review-action
        headers: {Idempotency-Key: staff-record}
        body: {input: {name: Staff record, owner: staff}}
        expect: {status: 200}
""")
    fixtures = project / "registry/tests"
    fixtures.mkdir(exist_ok=True)
    (fixtures / "journeys.yaml").write_text(f"""\
apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: own-records
    steps:
      - id: list
        actor: alice
        recordType: record
        accessProfile: operator
        claims:
          principal: alice
          scopes: []
          actorKind: human
          requesterClient: {client}
          directClaims: {{sub: alice}}
        request: {{type: list}}
        expect: {{outcome: success, status: 200, count: 0}}
""")
    (project / "deployment.json").write_text(json.dumps({"client": client}))
    app = root / "app"
    app.mkdir()
    (app / "prepare.cjs").write_text("""const fs = require('node:fs')
const args = process.argv.slice(2)
if (args.includes('--version')) {
  console.log('fixture-prepare 1.0')
} else {
  const read = flag => JSON.parse(fs.readFileSync(args[args.indexOf(flag) + 1], 'utf8'))
  fs.writeFileSync(args[args.indexOf('--out') + 1],
    JSON.stringify({ ...read('--run'), ...read('--deployment') }), { mode: 0o600 })
}
""")
    (app / "check.cjs").write_text("""const assert = require('node:assert/strict')
const config = JSON.parse(require('node:fs').readFileSync(process.argv[2], 'utf8'))
assert.equal(config.schema, 'fixture/run/v1')
assert.equal(config.client, 'people-app')
""")
    (app / "main.cjs").write_text("""const config = JSON.parse(require('node:fs').readFileSync(process.env.FIXTURE_CONFIG, 'utf8'))
require('node:http').createServer((req, res) => {
  res.statusCode = req.url === '/health' ? 200 : 404
  res.end()
}).listen(config.port, '127.0.0.1')
""")
    state = root / "runs"
    env = {key: value for key, value in os.environ.items()
           if key not in {"RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA"}}
    # A caller can supply a matching, independently built runtime.
    env.setdefault("RSTACK_BREG_BIN", str(bin_dir / "breg"))
    env.update(RSTACK_DEV_STATE_DIR=str(state), RSTACK_BREGCTL_BIN=str(bin_dir / "bregctl"))

    def release():
        for run_root in live_runs(state):
            dev(bin_dir, env, project, "stop", run_root.name)
        remove_project_volume(project, state)

    with cleanup(release):
        if application_ui:
            verify_application_ui(bin_dir, env, project, app, application_ui)
            return
        check_breg_implicit_subject(bin_dir, env, project, registry_file, registry)
        machine_scope = "records:read"
        lookup = copy.deepcopy(profile)
        lookup.update(actorKind="service", requesterClients=["lookup-client"],
                      requiredScopes=[machine_scope])
        lookup["permissions"].pop("actions")
        lookup["permissions"]["records"][0]["rowBoundaries"] = "unrestricted"
        registry["accessProfiles"]["lookup"] = lookup
        registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))
        service["roles"]["lookup"] = {"actorKind": "service", "accessProfiles": {"breg": ["lookup"]}}
        service_file.write_text(yaml.safe_dump(service, sort_keys=False))
        plan["people"]["lookup"] = {
            "subject": "lookup", "client": "lookup-client", "roles": ["lookup"],
            "clientCredentials": True,
        }
        dev_file.write_text(yaml.safe_dump(plan, sort_keys=False))
        report = dev(bin_dir, env, project, "start", ".", "--application-root", str(app))
        assert report["bregClientDeclarations"] == {
            "breg": {client: {"kind": "human", "profiles": ["operator"]}},
        }
        [scenario] = report["scenarios"]
        assert scenario["result"] == "passed", scenario
        run = report["run_id"]
        origin = report["products"]["breg"]
        cli = {alias: credential(bin_dir, env, project, run, alias) for alias in plan["people"]}
        records = f"{origin}/v1/records/records"
        _, listed = get_body(records, cli["alice"])
        [record] = json.loads(listed)["items"]
        target = f"{records}/{record['recordId']}"
        assert get(target, cli["alice"]) == 200
        assert get(target, cli["bob"]) == 404
        secret = (state / run / "application-client-secret").read_text()
        resource = plan["audiences"]["breg"]
        lookup = report["clients"]["lookup-client"]
        assert lookup["resources"] == [resource]
        service_token = exchange_service_credential(
            write_assertion_signer(root), report, Path(lookup["key_file"]),
            who="lookup-client", target=resource, granted_scope=machine_scope,
        )
        assert get(target, service_token) == 200
        assert get(target, cli["lookup"]) == 200
        browser_credential(
            report["issuer"], f"{report['application']}/callback", client,
            secret, resource, "lookup", refused=True,
        )
        for alias, expected in [("alice", 200), ("bob", 404)]:
            claims = browser_credential(
                report["issuer"], f"{report['application']}/callback", client,
                secret, plan["audiences"]["breg"], alias,
            )
            assert get(target, claims) == expected, alias
        def owners(credential):
            status, body = get_body(records, credential)
            assert status == 200
            return sorted(item["domainData"]["owner"] for item in json.loads(body)["items"])

        assert owners(cli["staff"]) == ["alice", "staff"]
        assert owners(cli["staff-fixture"]) == ["staff"]
        for scope, expected in [(f"openid {staff_scope}", ["alice", "staff"]), ("openid", ["staff"])]:
            claims = browser_credential(
                report["issuer"], f"{report['application']}/callback", client,
                secret, plan["audiences"]["breg"], "staff", scope,
            )
            assert owners(claims) == expected
            assert get(target, claims) == (200 if scope != "openid" else 404)
        assert dev(bin_dir, env, project, "stop", run)["status"] == "stopped"
        print("One application run served a scope-omitting lookup client and refused its browser sign-in. "
              "Scoped staff read both rows, Alice read her row, and Bob received 404.")

        machine_profile = copy.deepcopy(profile)
        machine_profile.update(default=False, actorKind="service", requesterClients=[client, "bob-client"])
        registry["accessProfiles"]["machine"] = machine_profile
        registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))
        service["roles"]["machine"] = {"actorKind": "service", "accessProfiles": {"breg": ["machine"]}}
        service_file.write_text(yaml.safe_dump(service, sort_keys=False))
        plan["people"]["bob"].update(client="bob-client", roles=["machine"])
        dev_file.write_text(yaml.safe_dump(plan, sort_keys=False))
        refused = dev(bin_dir, env, project, "start", ".", "--application-root", str(app), expected=1)
        assert "error[rstack.dev.breg-client-kind-conflict]" in refused["error"]["message"], refused
        assert not live_runs(state)
        print("Incompatible BReg role kinds for one client were refused before allocating a run")


def verify_client_credentials(root, bin_dir):
    """Use a marked service identity to obtain a short-lived BReg bearer."""
    project = root / "project"
    shutil.copytree(STACK / "products/platform/conformance/projects/breg-project-dev", project)
    source = project / "registry/registry.yaml"
    registry = yaml.safe_load(source.read_text())
    registry["accessProfiles"]["operator"].update(
        actorKind="service", requiredScopes=["records:read", "records:write"]
    )
    source.write_text(yaml.safe_dump(registry, sort_keys=False))
    dev_file = project / "dev.yaml"
    plan = yaml.safe_load(dev_file.read_text())
    plan["issuer"] = "run"
    plan["people"] = {
        "operator": {"subject": "operator", "client": "operator-client", "roles": ["operator"],
                     "clientCredentials": True},
        "unmarked": {"subject": "unmarked", "client": "unmarked-client", "roles": ["operator"]},
    }

    def author():
        dev_file.write_text(yaml.safe_dump(plan, sort_keys=False))

    author()
    (project / "dev-journeys.yaml").write_text("""apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1
kind: RStackJourneys
journeys:
  - id: service-record
    steps:
      - id: create
        product: breg
        as: operator
        method: POST
        path: /v1/actions/review-action
        headers: {Idempotency-Key: service-record}
        body: {input: {name: Service record, owner: operator}}
        expect: {status: 200}
""")
    fixtures = project / "registry/tests"
    fixtures.mkdir(exist_ok=True)
    (fixtures / "journeys.yaml").write_text("""apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: service-reads
    steps:
      - id: list
        actor: operator
        recordType: record
        accessProfile: operator
        claims:
          principal: operator
          scopes: ['records:read', 'records:write']
          actorKind: service
          directClaims: {registry_principal: operator}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
""")
    signer = write_assertion_signer(root)
    state = root / "runs"
    env = {key: value for key, value in os.environ.items()
           if key not in {"RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA"}}
    env.setdefault("RSTACK_BREG_BIN", str(bin_dir / "breg"))
    env.update(RSTACK_DEV_STATE_DIR=str(state), RSTACK_BREGCTL_BIN=str(bin_dir / "bregctl"))
    client = "operator-client"
    resource = plan["audiences"]["breg"]

    def exchange(report, path, *, who=client, target=resource, **kwargs):
        return exchange_service_credential(
            signer, report, path, who=who, target=target,
            granted_scope="records:read records:write", **kwargs,
        )

    def refusal(mutator, fragment):
        original = copy.deepcopy(plan)
        try:
            mutator()
            author()
            report = dev(bin_dir, env, project, "check", ".", expected=1)
            assert any(row["path"].endswith("/clientCredentials") and fragment in row["message"]
                       for row in report["diagnostics"]), report["diagnostics"]
        finally:
            plan.clear()
            plan.update(original)
            author()

    refusal(lambda: plan["people"].update(duplicate={
        "subject": "duplicate", "client": client, "roles": ["operator"], "clientCredentials": True,
    }), "distinct client IDs")
    refusal(lambda: plan.update(bindings={"caseworkContextProvider": {
        "id": "local-context", "identity": "operator", "action": "review-action",
    }}), "already belongs to a run binding")
    refusal(lambda: plan.update(issuer="http://127.0.0.1:39123",
                                externalJwksUri="http://127.0.0.1:39123/jwks"), "own signing key")
    service_file = project / "service.yaml"
    original_service = service_file.read_text()
    service_file.write_text(original_service.replace("actorKind: service", "actorKind: human"))
    try:
        refusal(lambda: None, "service role with a product grant")
    finally:
        service_file.write_text(original_service)

    def release():
        for run_root in live_runs(state):
            dev(bin_dir, env, project, "stop", run_root.name)
        remove_project_volume(project, state)

    with cleanup(release):
        dev(bin_dir, env, project, "check", ".")
        report = dev(bin_dir, env, project, "start", ".", "--ttl", "2m")
        assert report["clients"].keys() == {client}
        entry = report["clients"][client]
        key = Path(entry["key_file"])
        assert key.stat().st_mode & 0o777 == 0o600
        assert key.stat().st_uid == os.geteuid()
        assert entry["resources"] == [resource]
        status = dev(bin_dir, env, project, "status", report["run_id"])
        assert status["clients"] == report["clients"]
        assert status["token_endpoint"] == report["token_endpoint"]
        records = report["products"]["breg"] + "/v1/records/records"
        token = exchange(report, key)
        exchange(report, key, scope="records:read")
        renewed = exchange(report, key, scope="records:write records:read")
        assert token != renewed
        for credential_headers in [token, renewed]:
            _, body = get_body(records, credential_headers)
            assert len(json.loads(body)["items"]) == 1
        for kwargs, expected, code in [
            ({"foreign": True}, 401, "invalid_client"),
            ({"who": "unmarked-client", "scope": "records:read"}, 401, "invalid_client"),
            ({"who": "unmarked-client"}, 400, "invalid_request"),
            ({"target": "urn:ungranted"}, 400, "invalid_target"),
            ({"target": None}, 400, "invalid_request"),
            ({"scope": "ungranted"}, 400, "invalid_scope"),
            ({"scope": ""}, 400, "invalid_scope"),
            ({"audience": report["token_endpoint"]}, 401, "invalid_client"),
        ]:
            exchange(report, key, **kwargs, expected=expected, error=code)
        old_key = root / "retired-key"
        with open(old_key, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as saved:
            saved.write(key.read_bytes())
        dev(bin_dir, env, project, "stop", report["run_id"])
        assert not key.exists()
        try:
            HTTP.open(report["token_endpoint"], timeout=2).close()
        except URLError as error:
            assert not isinstance(error, HTTPError)
        else:
            raise AssertionError("The token endpoint survived stop")
        second = dev(bin_dir, env, project, "start", ".")
        assert second["token_endpoint"] == report["token_endpoint"]
        exchange(second, old_key, expected=401, error="invalid_client")
        assert get(second["products"]["breg"] + "/v1/records/records", token) == 401
        exchange(second, Path(second["clients"][client]["key_file"]))
        dev(bin_dir, env, project, "stop", second["run_id"])
        del plan["people"]["operator"]["clientCredentials"]
        plan["issuer"] = "https://issuer.example.invalid"
        author()
        plain = dev(bin_dir, env, project, "start", ".")
        assert "token_endpoint" not in plain and "clients" not in plain
        dev(bin_dir, env, project, "stop", plain["run_id"])
        print("Marked BReg service obtained and renewed a bearer, with bounded expiry and refusals across restart")


EVENT_NOTICES = """\
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: notices
  version: '1'
types:
  notice:
    type: object
    additionalProperties: false
    required: [trigger, event, subjectId]
    properties:
      trigger: {type: string, maxLength: 64}
      subjectId: {type: string, maxLength: 128}
      event: {type: string, format: uuid}
workflow:
  input:
    typeRef: notice
  deadlineSeconds: 3600
  start: noted
  steps:
    noted:
      type: finish
      outcome: noted
      output:
        type: input
  outcomes:
    noted:
      typeRef: notice
"""

EVENT_RUNTIME = """\
apiVersion: id.registrystack.org/formats/coordinator/runtime/v1
kind: CoordinatorRuntimeConfig
secretProviders:
  file:
    root: /run/registry-coordinator/secrets
database:
  runtimeUrlRef: secret:file/runtime-url
  migrationUrlRef: secret:file/migration-url
namespace: coordinator_notices
connections:
  registry:
    type: breg
    baseUrl: http://127.0.0.1:8100
    profile: notice-reader
    authorization:
      tokenEndpoint: http://127.0.0.1:8090/token
      clientAssertionAudience: http://127.0.0.1:8090
      clientId: notice-reader
      signingKeyRef: secret:file/client-key
      resource: urn:example:local-directory
      scopes: [contacts:read]
deployment:
  databaseId: notices
  runtimeRole: coordinator_runtime
  operatorProfiles: []
  recoveryProfiles: []
  workflows:
    notices:
      package:
        root: /opt/registry-coordinator/package
        expectedDigest: sha256:0000000000000000000000000000000000000000000000000000000000000000
      startingProfiles: []
      operatorProfiles: [run-operator]
      recoveryProfiles: []
  listener:
    bind: 127.0.0.1:8108
    tlsTermination: operator-controlled-upstream
  authentication:
    issuers:
      main:
        issuer: https://identity.directory.example.test
        audience: urn:example:notices
        allowedClients: from-access-profiles
    accessProfiles:
      run-operator:
        actsAs: operator
        requesterClients: [run-operator]
        subjects: [synthetic-run-operator]
        requiredScopes: [coordinator:operate]
  auditFile: /var/lib/registry-coordinator/audit.jsonl
  auditKeyRef: secret:file/audit-key
  activeStateKey: 1
  stateKeys:
    "1":
      keyRef: secret:file/state-key-1
  admissionKeyRef: secret:file/admission-key
"""


def hook_delivery_project(root, bin_dir, env):
    """A registry whose hooks feed a Coordinator that names no `eventSources`."""
    checkout = root / "hook-delivery"
    shutil.copytree(MINIMAL, checkout / "registry")
    registry_file = checkout / "registry/registry.yaml"
    registry = yaml.safe_load(registry_file.read_text())
    url = lambda destination: {"type": "url", "destinationId": destination}
    registry["recordTypes"]["contact"]["hooks"] = [
        {"id": event, "phase": "after", "trigger": "created",
         "projection": ["name"], "handler": url(destination)}
        for event, destination in (("contact-created-v1", "contact-events"), ("contact-audited-v1", "contact-audit"))
    ]
    registry["actions"]["register-contact"]["execution"]["proposal"]["hooks"] = [
        {"id": "registration-submitted", "transitions": ["submitted"], "handler": url("registrations")},
    ]
    registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))

    notices = checkout / "notices"
    notices.mkdir()
    (notices / "runtime.yaml").write_text(EVENT_RUNTIME)
    for name in ("dev.yaml", "service.yaml", "dev-journeys.yaml"):
        shutil.move(checkout / "registry" / name, checkout / name)
    # The plan's journey only reads, so every event comes from this test.
    journeys = yaml.safe_load((checkout / "dev-journeys.yaml").read_text())
    journeys["journeys"] = [{"id": "list-contacts", "steps": [{
        "id": "list", "product": "breg", "as": "editor", "method": "GET",
        "path": "/v1/records/contacts", "expect": {"status": 200},
    }]}]
    (checkout / "dev-journeys.yaml").write_text(yaml.safe_dump(journeys, sort_keys=False))
    plan = yaml.safe_load((checkout / "dev.yaml").read_text())
    plan["audiences"]["coordinator"] = "urn:example:notices"
    plan["people"]["operator"] = {
        "subject": "synthetic-run-operator", "client": "run-operator", "roles": ["run-operator"],
    }
    (checkout / "dev.yaml").write_text(yaml.safe_dump(plan, sort_keys=False))
    service = yaml.safe_load((checkout / "service.yaml").read_text())
    service["products"] = {
        "breg": {"projects": {"breg": {"path": "registry"}}},
        "coordinator": {"projects": {"coordinator": {"path": "notices"}}},
    }
    service["roles"]["run-operator"] = {
        "actorKind": "service", "accessProfiles": {"coordinator": ["run-operator"]},
    }
    (checkout / "service.yaml").write_text(yaml.safe_dump(service, sort_keys=False))

    deliveries = json.loads(checked(
        bin_dir / "bregctl", "--format", "json", "explain", "events", checkout / "registry", env=env,
    ))["explanation"]["deliveries"]
    schemas = {item["destinationId"]: item["dataSchema"] for item in deliveries}
    events = {"contact-events": ("contact-created-v1", "recordId"),
              "registrations": ("proposal.submitted", "proposalId")}

    def write_triggers(triggers):
        workflow = yaml.safe_load(EVENT_NOTICES)
        workflow["workflow"]["eventTriggers"] = {
            trigger: {
                "source": "registry",
                "eventType": events[destination][0],
                "dataSchema": schemas[destination],
                "event": {"type": "object", "required": ["id", "data"], "properties": {
                    "id": {"type": "string", "format": "uuid"},
                    "data": {"type": "object", "required": [events[destination][1]],
                             "properties": {events[destination][1]: {"type": "string", "maxLength": 128}}},
                }},
                "input": {"type": "fields", "fields": {
                    "trigger": {"type": "literal", "value": trigger},
                    "event": {"type": "input", "path": "/id"},
                    "subjectId": {"type": "input", "path": f"/data/{events[destination][1]}"},
                }},
            }
            for trigger, destination in triggers.items()
        }
        (notices / "workflow.yaml").write_text(yaml.safe_dump(workflow, sort_keys=False))

    return checkout, write_triggers


def verify_hook_delivery(root, bin_dir):
    """A committed Record write and a Proposal transition each start one
    Coordinator run, also when BReg keeps the delivery over a restart, and a
    renamed trigger never starts a second one."""
    state = root / "hook-delivery-runs"
    env = {key: value for key, value in os.environ.items() if key not in {
        "REGISTRY_STACK_POSTURE", "RSTACK_DEV_DATABASE_URL", "RSTACK_DEV_DATABASE_CA",
    }}
    env.update({
        "RSTACK_DEV_STATE_DIR": str(state),
        "RSTACK_BREGCTL_BIN": str(bin_dir / "bregctl"),
        "RSTACK_BREG_BIN": str(bin_dir / "breg"),
        "RSTACK_COORDINATORCTL_BIN": str(bin_dir / "coordinatorctl"),
        "RSTACK_COORDINATOR_BIN": str(bin_dir / "coordinator"),
    })
    checkout, write_triggers = hook_delivery_project(root, bin_dir, env)
    operators = {}

    def workflow_runs(run, report):
        if run not in operators:
            operators[run] = credential(bin_dir, env, checkout, run, "operator")
        status, body = get_body(report["products"]["coordinator"] + "/v1/runs?limit=100", operators[run])
        assert status == 200, body
        runs = json.loads(body)["runs"]
        assert all(item["workflow"] == "notices" for item in runs), runs
        assert len({item["output"]["event"] for item in runs if item["output"]}) == sum(
            1 for item in runs if item["output"]), runs
        return runs

    def noted(run, report):
        """The trigger of every workflow run Coordinator holds."""
        return sorted(item["output"]["trigger"] if item["output"] else item["state"]
                      for item in workflow_runs(run, report))

    def started_for(run, report, trigger, written):
        """Whether exactly one run of `trigger` names the Record or Proposal `written`."""
        return [item["output"]["trigger"] for item in workflow_runs(run, report)
                if item["output"]["subjectId"] == written] == [trigger]

    def captured(url):
        return [json.loads(item["body"]) for item in get_json(url)]

    def settles_at(run, report, expected):
        expected = sorted(expected)
        try:
            eventually(lambda: noted(run, report) == expected, "the runs did not settle", timeout=60)
        except AssertionError as error:
            raise AssertionError(f"Coordinator runs are {noted(run, report)}, expected {expected}") from error
        # BReg retries within a second of an answer it does not accept, so a
        # repeat would show by now.
        time.sleep(3)
        assert noted(run, report) == expected, noted(run, report)

    def create(report, headers, name):
        status, result = post_json(
            report["products"]["breg"] + "/v1/records/contacts",
            {**headers, "Idempotency-Key": f"create-{name.replace(' ', '-')}"},
            {"data": {"name": name, "email": "contact@example.test", "jurisdiction": "zone-a"}},
        )
        assert status == 201, (status, result)
        return result["data"]["recordId"]

    def binding(report, destination):
        return report["bregHookBindings"]["destinations"][destination]

    write_triggers({"contact-created": "contact-events", "registration": "registrations"})

    def release():
        for run_root in live_runs(state):
            dev(bin_dir, env, checkout, "stop", run_root.name)
        remove_project_volume(checkout, state)

    with cleanup(release):
        dev(bin_dir, env, checkout, "check", ".")
        first = dev(bin_dir, env, checkout, "start", ".")
        run = first["run_id"]
        coordinator = first["products"]["coordinator"]
        for destination, trigger in (("contact-events", "contact-created"), ("registrations", "registration")):
            assert binding(first, destination) == {
                "workflow": "notices", "trigger": trigger,
                "url": f"{coordinator}/v1/events/notices/{trigger}",
            }, first["bregHookBindings"]
        received = first["bregHookSink"]["receivedUrl"]
        assert binding(first, "contact-audit") == {"captured": received}, first["bregHookBindings"]
        assert noted(run, first) == []

        editor = credential(bin_dir, env, checkout, run, "editor")
        contact = create(first, editor, "First contact")
        settles_at(run, first, ["contact-created"])
        assert started_for(run, first, "contact-created", contact), workflow_runs(run, first)
        # No trigger names this contact's other event, so the run captures it.
        eventually(lambda: captured(received), "the unmatched hook was not captured", timeout=60)
        [audited] = captured(received)
        assert (audited["type"], audited["data"]["recordId"]) == ("contact-audited-v1", contact), audited

        breg = first["products"]["breg"]
        status, draft = post_json(
            breg + "/v1/actions/register-contact/proposals?accessProfile=directory-editor",
            {**editor, "Idempotency-Key": "start-registration"},
            {"input": {"name": "Registered contact", "email": "registered@example.test", "jurisdiction": "zone-a"}},
        )
        assert status in (200, 201), (status, draft)
        submit = draft["links"]["submit"]
        status, submitted = post_json(
            f"{breg}{submit['path']}?{urlencode({'accessProfile': submit['accessProfile']})}",
            {**editor, "Idempotency-Key": "submit-registration", "If-Match": submit["ifMatch"]}, {},
        )
        assert status in (200, 201), (status, submitted)
        # The Proposal also creates its contact, which is a Record event.
        settles_at(run, first, ["contact-created", "contact-created", "registration"])
        assert started_for(run, first, "registration", draft["id"]), workflow_runs(run, first)
        eventually(lambda: len(captured(received)) == 2, "the unmatched hook was not captured", timeout=60)
        assert {item["type"] for item in captured(received)} == {"contact-audited-v1"}, captured(received)

        def stop_keeping(run, report, name):
            """Ends the run while BReg holds an event no trigger took. The hook
            receiver is part of the supervisor, so while that is frozen nothing
            reaches Coordinator and nothing ends the run. Coordinator is gone
            when the receiver continues, so any attempt finds no trigger."""
            editor = credential(bin_dir, env, checkout, run, "editor")
            [supervisor] = listener_pids(report["bregHookSink"]["receivedUrl"])
            [coordinator] = listener_pids(report["products"]["coordinator"])
            os.kill(int(supervisor), signal.SIGSTOP)
            try:
                os.kill(int(coordinator), signal.SIGKILL)
                eventually(lambda: not listener_pids(report["products"]["coordinator"]),
                           "Coordinator did not end", timeout=30)
                contact = create(report, editor, name)
            finally:
                os.kill(int(supervisor), signal.SIGCONT)
            command(bin_dir / "rstack", "dev", "stop", run, env=env, cwd=checkout)
            eventually(lambda: not live_runs(state), "the run did not end", timeout=120)
            [record] = state.glob("development-project-*/breg-hook-deliveries.jsonl")
            last = {entry["event"]: entry["state"] for entry in map(json.loads, record.read_text().splitlines())}
            assert "sent" not in last.values(), f"a trigger may have taken {name}: {last}"
            return contact

        # The address an event was kept for delivers it, once.
        contact = stop_keeping(run, first, "Kept contact")
        [kept_port] = state.glob("development-project-*/breg-hook-port")
        port = kept_port.read_text()
        second = dev(bin_dir, env, checkout, "start", ".")
        run = second["run_id"]
        before = ["contact-created", "contact-created", "contact-created", "registration"]
        settles_at(run, second, before)
        assert started_for(run, second, "contact-created", contact), workflow_runs(run, second)

        # A renamed trigger takes the event BReg has not sent yet. It never
        # takes one the earlier trigger took, or may have taken when the
        # answer was lost.
        contact = stop_keeping(run, second, "Held contact")
        record = kept_port.with_name("breg-hook-deliveries.jsonl")
        taken = next(entry["event"] for entry in map(json.loads, record.read_text().splitlines())
                     if entry["destination"] == "contact-events" and entry["state"] == "accepted")
        uncertain = str(uuid.uuid4())
        with record.open("a") as lines:
            lines.write(json.dumps({
                "destination": "contact-events", "event": uncertain, "state": "sent",
                "trigger": "/v1/events/notices/contact-created", "at": int(time.time()),
            }) + "\n")
        # Without its trigger the event has nowhere to go. BReg starts, holds
        # it and sends it nowhere.
        write_triggers({"registration": "registrations"})
        held = dev(bin_dir, env, checkout, "start", ".")
        run = held["run_id"]
        settles_at(run, held, before)
        dev(bin_dir, env, checkout, "stop", run)
        eventually(lambda: not live_runs(state), "the run did not end", timeout=120)
        write_triggers({"contact-created": "contact-events", "registration": "registrations"})
        # A changed registry is refused while the run applies its package, and
        # the refusal says how to deliver the event.
        registry_file = checkout / "registry/registry.yaml"
        kept_registry = registry_file.read_text()
        for change in ("removed hook", "edited projection"):
            registry = yaml.safe_load(kept_registry)
            hooks = registry["recordTypes"]["contact"]["hooks"]
            [hook] = [item for item in hooks if item["id"] == "contact-created-v1"]
            if change == "removed hook":
                hooks.remove(hook)
            else:
                hook["projection"] = ["name", "jurisdiction"]
            registry_file.write_text(yaml.safe_dump(registry, sort_keys=False))
            refused = dev(bin_dir, env, checkout, "start", ".", expected=1)
            for part in ("Restore the trigger", "apply.hooks.retained-bindings"):
                assert part in refused["error"]["message"], (change, refused)
        registry_file.write_text(kept_registry)
        write_triggers({"contact-issued": "contact-events", "registration": "registrations"})
        third = dev(bin_dir, env, checkout, "start", ".")
        run = third["run_id"]
        assert binding(third, "contact-events")["trigger"] == "contact-issued", third["bregHookBindings"]
        after = [*before, "contact-issued"]
        settles_at(run, third, after)
        assert started_for(run, third, "contact-issued", contact), workflow_runs(run, third)
        for event, answer in ((taken, 204), (uncertain, 409)):
            retry = Request(f"http://127.0.0.1:{port}/events/contact-events", data=b"{}",
                            headers={"webhook-id": event}, method="POST")
            try:
                with HTTP.open(retry, timeout=30) as response:
                    status = response.status
            except HTTPError as error:
                status = error.code
            assert status == answer, (event, status)
        settles_at(run, third, after)
        dev(bin_dir, env, checkout, "stop", run, "--clean")
        assert not project_volumes(checkout, state)
        print("each Record write and Proposal transition started one Coordinator run, also across restarts and a trigger rename")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument(
        "--database",
        choices=("address", "managed"),
        default="address",
        help="address: a TLS PostgreSQL this script runs, given by URL; "
        "managed: no URL, so each run starts its own server in Docker",
    )
    parser.add_argument("--postgres-bin-dir", type=Path)
    parser.add_argument("--scratch-parent", type=Path)
    parser.add_argument("--client-credentials", action="store_true",
                        help="verify marked service credentials against managed BReg")
    parser.add_argument("--scope-free-breg", action="store_true",
                        help="verify browser and CLI own-row access on managed PostgreSQL")
    parser.add_argument("--application-ui", nargs=2, type=Path, metavar=("CLIENT_ARCHIVE", "BROWSER_MODULE"),
                        help="verify the scope-free application fixture with an external frontend in Chromium")
    parser.add_argument("--spatial", action="store_true", help="also verify PostGIS")
    parser.add_argument("--restart", choices=("breg", "scheduling"), help="verify one managed restart with an authored edit")
    parser.add_argument("--hook-delivery", action="store_true",
                        help="only verify that BReg hooks start Coordinator runs, on managed PostgreSQL")
    parser.add_argument(
        "--evidence",
        action="store_true",
        help="only verify Evidence alone, which needs no database and no Docker",
    )
    parser.add_argument(
        "--messaging",
        action="store_true",
        help="only verify Messaging alone, which runs its own PostgreSQL server "
        "and a Mailpit in Docker",
    )
    parser.add_argument(
        "--production-checks", choices=(*PRODUCTION_STARTERS, "breg-placeholder", "evidence-external-issuer", "all"),
        help="check generated runtimes and packages under production and development",
    )
    args = parser.parse_args()
    # A CI log then dates each step, not only the end of the script.
    sys.stdout.reconfigure(line_buffering=True)
    if args.client_credentials:
        with tempfile.TemporaryDirectory(prefix="rstack-dev-client-", dir=args.scratch_parent) as directory:
            verify_client_credentials(Path(directory), args.bin_dir.resolve())
        return
    if args.scope_free_breg or args.application_ui:
        with tempfile.TemporaryDirectory(prefix="rstack-dev-scope-free-", dir=args.scratch_parent) as directory:
            verify_scope_free_breg(Path(directory), args.bin_dir.resolve(), args.application_ui)
        return
    if args.production_checks:
        products = (
            (*PRODUCTION_STARTERS, "breg-placeholder", "evidence-external-issuer")
            if args.production_checks == "all" else (args.production_checks,)
        )
        failures = []
        for product in products:
            with tempfile.TemporaryDirectory(prefix="m4b-production-", dir=args.scratch_parent) as directory:
                try:
                    verify_production_refusal(Path(directory), args.bin_dir.resolve(), product)
                except (AssertionError, RuntimeError) as error:
                    failures.append(f"{product}: {error}")
        assert not failures, "\n".join(failures)
        return
    if args.restart:
        with tempfile.TemporaryDirectory(prefix="m4b-rstack-dev-", dir=args.scratch_parent) as directory:
            verify_restart(Path(directory), args.bin_dir.resolve(), args.restart)
        return
    if args.hook_delivery:
        with tempfile.TemporaryDirectory(prefix="rstack-dev-hooks-", dir=args.scratch_parent) as directory:
            verify_hook_delivery(Path(directory), args.bin_dir.resolve())
        return
    if args.messaging:
        with tempfile.TemporaryDirectory(
            prefix="rstack-dev-", dir=args.scratch_parent
        ) as directory:
            verify_messaging_alone(Path(directory), args.bin_dir.resolve())
        return
    if args.evidence:
        with tempfile.TemporaryDirectory(
            prefix="rstack-dev-", dir=args.scratch_parent
        ) as directory:
            verify_evidence_alone(Path(directory), args.bin_dir.resolve())
        return
    if args.database == "address" and args.postgres_bin_dir is None:
        parser.error("--postgres-bin-dir is required with --database address")
    with tempfile.TemporaryDirectory(
        prefix="rstack-dev-", dir=args.scratch_parent
    ) as directory:
        root = Path(directory)
        bin_dir = args.bin_dir.resolve()
        project = STACK / "products/platform/examples/licensing"
        verify_offline_plan(root, bin_dir, project)
        if args.database == "managed":
            verify_client_credentials(root / "client-credentials", bin_dir)
            verify_scope_free_breg(root / "scope-free-breg", bin_dir)
            exercise_managed(root, bin_dir, project, args.spatial)
            return
        pg = args.postgres_bin_dir.resolve()
        cluster, ca, url, pg_env = prepare_postgres(root, pg)
        checked(
            pg / "pg_ctl", "-D", cluster, "-l", root / "postgres.log", "-w", "start"
        )
        stop = lambda: checked(pg / "pg_ctl", "-D", cluster, "-m", "fast", "-w", "stop")
        with cleanup(stop):
            assert (
                psql(
                    pg,
                    pg_env,
                    "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();",
                ).strip()
                == "t"
            )
            exercise(
                root,
                bin_dir,
                pg,
                project,
                ca,
                url,
                pg_env,
                args.spatial,
            )


if __name__ == "__main__":
    main()
