#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic native-CLI composition proof. Never connect it to operated services."""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import http.server as http_server
import importlib.util
import threading
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from real_service_fixtures import (write_breg, write_casework, write_messaging, write_review_casework,
                                   write_scheduling, BREG_RESOURCE, CASEWORK_PRINCIPALS, MESSAGING_RESOURCE,
                                   CASEWORK_RESOURCE, SCHEDULING_RESOURCE, COORDINATOR_RESOURCE)

REPO = Path(__file__).resolve().parents[3]
SOURCE_FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                "scripts/cargo_runtime_library_path.py")
SOURCE_PREFIXES = ("crates/", "products/", ".cargo/")
NATIVE_BINARIES = ("rstack", "breg", "bregctl", "casework", "caseworkctl", "messaging", "messagingctl",
                   "scheduling", "schedulingctl", "coordinator", "coordinatorctl")
NATIVE_PACKAGES = ("registry-rstack", "registry-thunderid-tooling", "registry-breg", "registry-bregctl", "registry-casework", "registry-caseworkctl",
                   "registry-messaging", "registry-messagingctl", "registry-scheduling",
                   "registry-schedulingctl", "registry-coordinator")
NATIVE_FEATURES = ",".join((
    "registry-thunderid-tooling/session", "registry-breg/runtime", "registry-breg/postgres-test", "registry-breg/tooling", "registry-breg/schema",
    "registry-bregctl/schema", "registry-casework/schema", "registry-casework/postgres-test",
    "registry-caseworkctl/schema", "registry-caseworkctl/postgres-test", "registry-messaging/schema",
    "registry-messaging/postgres-test", "registry-messagingctl/postgres-test", "registry-scheduling/schema",
    "registry-scheduling/postgres-test", "registry-schedulingctl/postgres-test",
    "registry-coordinator/schema", "registry-coordinator/postgres-test",
))
_cargo_spec = importlib.util.spec_from_file_location("cargo_runtime_library_path", REPO / "scripts/cargo_runtime_library_path.py")
cargo_runtime = importlib.util.module_from_spec(_cargo_spec)
_cargo_spec.loader.exec_module(cargo_runtime)


AUTHORITY = "https://casework.local.example"
SOURCE = "coordinator-source"
REVIEW_COMPLETION_KEY_REF = "secret:file/reviewed-notice-completion-key"
# The PostgreSQL image the local dev runners pin, for the databases this
# journey owns directly.
POSTGRES_IMAGE = ("public.ecr.aws/docker/library/postgres:17.11"
                  "@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675")
MAILPIT_IMAGE = ("ghcr.io/axllent/mailpit:v1.31.2"
                 "@sha256:74d609a42ec279aa63c6b4622a6fa9b5408d1ad5b1d76a1c4be40a265ce0863d")
DOCKER_INVOCATION_LABEL = "org.registrystack.invocation"
IMAGE_TOOL_LAUNCH = "COORDINATOR_MESSAGINGCTL_LAUNCH"
RSTACK_EXIT_WAIT_SECONDS = 5
# Scope statement logging to each credential-bearing psql connection. Keep
# ordinary server error messages and the logging settings of other sessions.
PASSWORD_SETUP_PGOPTIONS = ("-c log_statement=none -c log_min_error_statement=panic "
                            "-c log_min_duration_statement=-1 -c log_min_duration_sample=-1 "
                            "-c log_transaction_sample_rate=0")
# Synthetic server and root certificate extensions for that database. Casework
# verifies the server by its IP address against the pinned root.
DATABASE_TLS = """[req]
distinguished_name = name
prompt = no
[name]
CN = Coordinator journey database
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1, DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


def private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if isinstance(value, bytes):
        path.write_bytes(value)
    else:
        path.write_text(value if isinstance(value, str) else json.dumps(value, indent=2) + "\n")
    path.chmod(0o600)


def worker_receipts(root, invocation):
    return root / ("workers-" + invocation)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write(path, value, mode=0o600):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    Path(stream.name).replace(path)
    sync_directory(path.parent)


def durable_json(path, value):
    durable_write(path, json.dumps(value))


def owned_file(path):
    return not path.is_symlink() and path.is_file()


def owned_directory(path):
    return not path.is_symlink() and path.is_dir()


def read_owned_json(path):
    if not owned_file(path):
        raise RuntimeError("missing or invalid ownership receipt")
    return json.loads(path.read_text(encoding="utf-8"))


def run_id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def initialize_launches(root, invocation):
    worker_receipts(root, invocation).mkdir(mode=0o700)
    write_launches(root, invocation, {"workers": [], "runs": [], "issuer": None, "tool": None})


def write_launches(root, invocation, launches):
    durable_json(root / ("launches-" + invocation + ".json"), launches)


def read_launches(root, invocation):
    if not owned_directory(root):
        raise RuntimeError("native launch journal is missing or invalid")
    try:
        launches = read_owned_json(root / ("launches-" + invocation + ".json"))
    except (OSError, ValueError, RuntimeError):
        raise RuntimeError("native launch journal is missing or invalid") from None
    if (not isinstance(launches, dict) or set(launches) != {"workers", "runs", "issuer", "tool"}
            or not isinstance(launches["workers"], list) or not all(map(run_id, launches["workers"]))
            or len(set(launches["workers"])) != len(launches["workers"])
            or not isinstance(launches["runs"], list)
            or (launches["tool"] is not None and not isinstance(launches["tool"], str))):
        raise RuntimeError("native launch journal is missing or invalid")
    return launches


def settled_tool_launches(root, invocation):
    launches = read_launches(root, invocation)
    if launches["tool"] is not None:
        raise RuntimeError(f'{launches["tool"]} tool completion is unconfirmed')
    return launches


def confirmed_runs(launches):
    runs = launches["runs"]
    if not all(isinstance(run, dict) and run_id(run.get("id")) for run in runs):
        raise RuntimeError("rstack managed run launch is unconfirmed")
    if len({run["id"] for run in runs}) != len(runs):
        raise RuntimeError("duplicate rstack managed run identity")
    return runs


def confirmed_issuer(launches):
    issuer = launches["issuer"]
    if issuer is not None and (not isinstance(issuer, dict) or issuer.get("confirmed") is not True):
        raise RuntimeError("issuer launch is unconfirmed")
    return issuer


def inode(info):
    return [info.st_dev, info.st_ino]


def worker_lock_identity(info):
    # Unlinking rstack's copy changes ctime, but leaves mtime intact.
    return [*inode(info), info.st_mtime_ns]


def record_rstack_run(root, invocation, run):
    source = root / "rstack-runs" / run / "worker.lock"
    receipt = worker_receipts(root, invocation) / (run + ".lock")
    if (not owned_directory(source.parent.parent) or not owned_directory(source.parent)
            or not owned_directory(receipt.parent) or not owned_file(source)):
        raise RuntimeError("rstack launch is missing its worker lock")
    os.link(source, receipt, follow_symlinks=False)
    sync_directory(receipt.parent)
    return {"id": run, "lock": worker_lock_identity(receipt.stat())}


def rstack_run_paths(root, invocation, receipt, *, expect_absent=False):
    run = receipt.get("id")
    run_root = root / "rstack-runs"
    if not run_id(run) or not owned_directory(run_root):
        raise RuntimeError("rstack run ownership is unconfirmed")
    run_dir = run_root / run
    lock_path = worker_receipts(root, invocation) / (run + ".lock")
    if (run_dir.is_symlink() or not owned_directory(lock_path.parent) or not owned_file(lock_path)
            or worker_lock_identity(lock_path.stat()) != receipt.get("lock")):
        raise RuntimeError("rstack run ownership is unconfirmed")
    try:
        source = (run_dir / "worker.lock").lstat()
    except FileNotFoundError:
        if run_dir.exists() or run_dir.is_symlink():
            raise RuntimeError("rstack run ownership is unconfirmed") from None
        return run_dir, lock_path, False
    except NotADirectoryError:
        raise RuntimeError("rstack run ownership is unconfirmed") from None
    if not stat.S_ISREG(source.st_mode) or worker_lock_identity(source) != receipt["lock"]:
        raise RuntimeError("rstack run ownership is unconfirmed")
    if expect_absent or receipt.get("stopped") is True:
        raise RuntimeError("rstack run exit is unconfirmed")
    return run_dir, lock_path, True


def confirm_rstack_exit(run_dir, lock_path, receipt):
    """A missing run directory alone cannot prove that rstack exited."""
    try:
        with os.fdopen(os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW), "rb+") as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or worker_lock_identity(info) != receipt.get("lock"):
                raise RuntimeError("rstack run ownership is unconfirmed")
            deadline = time.monotonic() + RSTACK_EXIT_WAIT_SECONDS
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise
                    time.sleep(min(0.1, remaining))
            # The descriptor can still refer to the original lock after its path changes.
            retained = lock_path.lstat()
            if (not owned_directory(lock_path.parent) or not owned_directory(run_dir.parent)
                    or not stat.S_ISREG(retained.st_mode) or worker_lock_identity(retained) != receipt.get("lock")):
                raise RuntimeError("rstack run ownership is unconfirmed")
            try:
                run_dir.lstat()
            except FileNotFoundError:
                return
            else:
                raise RuntimeError("rstack run exit is unconfirmed")
    except OSError:
        raise RuntimeError("rstack run exit is unconfirmed") from None


def stop_rstack_run(root, invocation, receipt, stop, *, clean=False, expect_absent=False):
    run_dir, lock_path, present = rstack_run_paths(root, invocation, receipt, expect_absent=expect_absent)
    run = run_dir.name
    clean_pending = clean and receipt.get("stopped") is not True
    if present:
        flags = ("--clean",) if clean else ()
        if stop(run, *flags) == 0:
            clean_pending = False
        else:
            # A supported rstack recovery is scoped to the same recorded run.
            _, _, present = rstack_run_paths(root, invocation, receipt)
            if present and stop(run, "--recover") != 0:
                raise RuntimeError("rstack run cleanup is unconfirmed")
    confirm_rstack_exit(run_dir, lock_path, receipt)
    if clean_pending:
        # Rstack looks up retained managed project state by the ended run ID.
        if stop(run, "--clean") != 0:
            raise RuntimeError("rstack run cleanup is unconfirmed")
        confirm_rstack_exit(run_dir, lock_path, receipt)
    receipt["stopped"] = True


def container_receipts(root, invocation):
    return root / ("containers-" + invocation)


def docker_engine(command, environment):
    result = subprocess.run([*command, "info", "--format", "{{.ID}}"], env=environment,
                            capture_output=True, text=True, timeout=30, check=False)
    identity = result.stdout.strip()
    if result.returncode != 0 or not re.fullmatch(r"[A-Za-z0-9:_-]+", identity):
        raise RuntimeError("Docker engine identity is unavailable")
    return identity


def docker_socket(host):
    if (not isinstance(host, str) or not host.startswith("unix:///")
            or any(character in host for character in "\r\n\0?#")):
        raise RuntimeError("the journey requires a local Unix socket for Docker")
    path = Path(host.removeprefix("unix://")).resolve(strict=True)
    info = path.stat()
    if not stat.S_ISSOCK(info.st_mode):
        raise RuntimeError("the Docker endpoint is not a local Unix socket")
    return "unix://" + str(path), inode(info)


def docker_endpoint_command(binding, environment):
    # Keep the caller's Docker configuration for registry auth. Transport
    # selection is explicit and applies only to these child processes.
    scoped = {key: value for key, value in environment.items()
              if key not in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")}
    program, host = binding.get("program"), binding.get("host")
    if not isinstance(program, str) or not Path(program).is_absolute():
        raise RuntimeError("Docker executable ownership is unconfirmed")
    endpoint = docker_socket(host)
    if endpoint[0] != host:
        raise RuntimeError("Docker socket path changed during the journey")
    command = [program, "--host", host]
    actual = docker_engine(command, scoped)
    if docker_socket(host) != endpoint:
        raise RuntimeError("Docker socket changed during engine verification")
    return command, scoped, actual


def discover_docker(environment):
    program = shutil.which("docker", path=environment.get("PATH", os.defpath))
    if not program:
        raise RuntimeError("Docker CLI is unavailable")
    # Multicall launchers such as OrbStack select Docker by the invoked basename.
    program = str(Path(program).absolute())
    # With no CLI flags, Docker gives a nonempty DOCKER_HOST precedence over
    # DOCKER_CONTEXT. Otherwise inspect the context that Docker selects.
    host = environment.get("DOCKER_HOST")
    if not host:
        command = [program, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            raise RuntimeError("Docker context endpoint is unavailable")
        host = result.stdout.strip()
    binding = {"program": program, "host": docker_socket(host)[0]}
    _, _, binding["engine"] = docker_endpoint_command(binding, environment)
    if docker_engine([program], environment) != binding["engine"]:
        raise RuntimeError("the local Docker socket and the default Docker command selected different engines")
    return binding


def docker_binding(receipts):
    if not owned_directory(receipts):
        raise RuntimeError("missing or invalid Docker ownership journal")
    binding = read_owned_json(receipts / "engine")
    if not isinstance(binding, dict) or set(binding) != {"program", "host", "engine"}:
        raise RuntimeError("Docker engine ownership could not be verified")
    return binding


def verified_docker(binding, environment):
    command, scoped, actual = docker_endpoint_command(binding, environment)
    if binding["engine"] != actual:
        raise RuntimeError("Docker engine changed during the journey")
    return command, scoped


def ensure_images(images, environment):
    """Pull each image Docker does not hold yet, given as (reference, *pull options).

    Run this before anything that cleanup would have to settle. The connection
    sets the time a pull needs, so a pull has no limit here. Docker's progress
    goes to stderr, and Ctrl-C ends the wait.
    """
    command, scoped = verified_docker(discover_docker(environment), environment)
    for image, *options in images:
        held = subprocess.run([*command, "image", "inspect", "--format", "{{.Id}}", image], env=scoped,
                              capture_output=True, timeout=30, check=False)
        # The inspect does not say for which platform Docker holds the image.
        if held.returncode == 0 and not scoped.get("DOCKER_DEFAULT_PLATFORM"):
            continue
        print(f"Downloading the container image {image}. This can take long on a slow connection.",
              file=sys.stderr, flush=True)
        try:
            pulled = subprocess.run([*command, "pull", *options, image], env=scoped,
                                    stdin=subprocess.DEVNULL, stdout=sys.stderr, check=False).returncode == 0
        except KeyboardInterrupt:
            pulled = False
        if not pulled:
            raise RuntimeError(f"cannot download the container image {image}")


def docker_wrapper(root, invocation):
    command = ["python3", str(Path(__file__).resolve()), "--owned-docker",
               str(container_receipts(root, invocation))]
    return "#!/bin/sh\nexec " + shlex.join(command) + ' "$@"\n'


def delegated_docker_environment(root, invocation, environment):
    bin_dir = root / "bin"
    wrapper = bin_dir / "docker"
    if not owned_directory(bin_dir):
        raise RuntimeError("the owned Docker command is unavailable")
    verified_docker(docker_binding(container_receipts(root, invocation)), environment)
    expected = docker_wrapper(root, invocation)
    if not wrapper.exists() and not wrapper.is_symlink():
        durable_write(wrapper, expected, mode=0o700)
    if (not owned_file(wrapper) or not os.access(wrapper, os.X_OK)
            or wrapper.read_text(encoding="utf-8") != expected):
        raise RuntimeError("the owned Docker command is unavailable")
    return dict(environment, PATH=str(bin_dir) + os.pathsep + environment.get("PATH", os.defpath))


def run_owned_docker(receipts, args):
    if not args or args[0] not in {
        "cp", "exec", "image", "info", "port", "ps", "pull", "rm", "run", "start", "version", "volume",
    }:
        raise RuntimeError("unsupported operation for the owned Docker command")
    command, environment = verified_docker(docker_binding(receipts), os.environ)
    os.execve(command[0], [*command, *args], environment)


def container_launch(receipts, name):
    """Keep intent outside the directory Docker writes its CID file into."""
    if not owned_directory(receipts) or not re.fullmatch(r"[a-z0-9-]+", name):
        raise RuntimeError("invalid Docker launch journal")
    launch = receipts / name
    intent = launch.with_suffix(".intent")
    if intent.exists() or intent.is_symlink() or launch.exists() or launch.is_symlink():
        raise RuntimeError("Docker launch is already recorded")
    durable_write(intent, "")
    launch.mkdir(mode=0o700)
    sync_directory(receipts)
    return launch / "id"


def container_name(invocation, name):
    return f"coordinator-{invocation}-{name}"


def container_launch_identity(launch):
    directory = launch.lstat()
    intent = launch.with_suffix(".intent").lstat()
    if not stat.S_ISDIR(directory.st_mode) or not stat.S_ISREG(intent.st_mode) or intent.st_size != 0:
        raise RuntimeError("Docker launch ownership is unconfirmed")
    return [*inode(directory), *inode(intent), intent.st_ctime_ns]


def container_create_receipt(invocation, launch, binding):
    return {"name": container_name(invocation, launch.name), "engine": binding,
            "launch": container_launch_identity(launch)}


def run_image_tool(receipts, invocation, options):
    if not run_id(invocation) or receipts.name != "containers-" + invocation:
        raise RuntimeError("invalid Messaging tool launch journal")
    environment = dict(os.environ)
    launch_id = environment.pop(IMAGE_TOOL_LAUNCH, None)
    if launch_id is not None and not run_id(launch_id):
        raise RuntimeError("invalid Messaging tool launch ID")
    binding = docker_binding(receipts)
    command, environment = verified_docker(binding, environment)
    cidfile = container_launch(receipts, "messagingctl-" + (launch_id or uuid.uuid4().hex))
    if launch_id is not None:
        launch = cidfile.parent
        durable_json(launch / "before-exec", container_create_receipt(invocation, launch, binding))
    os.execve(command[0], [*command, "run", "--rm", "--name", container_name(invocation, cidfile.parent.name),
                           "--cidfile", str(cidfile), *options], environment)


def cleanup_containers(root, invocation, environment, *, verify_only=False):
    receipts = container_receipts(root, invocation)
    if receipts.is_symlink() or not receipts.is_dir():
        return ["missing or invalid Docker ownership journal"]
    failures = []
    containers = []
    failed_creates = []
    try:
        entries = {entry for entry in receipts.iterdir() if entry.name != "engine"}
        intents = {entry for entry in entries if entry.suffix == ".intent" and owned_file(entry)}
        launches = {intent.with_suffix("") for intent in intents}
        if entries != intents | launches:
            return ["Docker launch directory or durable intent is missing"]
        if not launches:
            return failures
        binding = docker_binding(receipts)
        for launch in sorted(launches):
            cidfile = launch / "id"
            if not owned_directory(launch):
                return ["Docker container creation is unconfirmed"]
            failed = launch / "create-failed"
            if failed.exists() or failed.is_symlink():
                if (not run_id(invocation) or not re.fullmatch(r"[a-z0-9-]+", launch.name)
                        or list(launch.iterdir()) != [failed]):
                    return ["Docker container creation is unconfirmed"]
                expected = container_create_receipt(invocation, launch, binding)
                if read_owned_json(failed) != expected:
                    return ["Docker container creation is unconfirmed"]
                failed_creates.append(expected["name"])
                continue
            if not owned_file(cidfile):
                return ["Docker container creation is unconfirmed"]
            container = cidfile.read_text(encoding="ascii").strip()
            if re.fullmatch(r"[0-9a-f]{64}", container):
                containers.append(container)
            else:
                return ["invalid Docker container identity"]
        if failed_creates:
            settled_tool_launches(root, invocation)
    except (OSError, ValueError, RuntimeError):
        return [*failures, "Docker ownership could not be verified"]

    def docker(*args, timeout=30):
        command, scoped = verified_docker(binding, environment)
        result = subprocess.run([*command, *args], env=scoped, capture_output=True,
                                text=True, timeout=timeout, check=False)
        if result.returncode < 0:
            raise RuntimeError("Docker cleanup command completion is unconfirmed")
        return result

    def absent(exact_filter):
        listing = docker("container", "ls", "--all", "--no-trunc", "--filter",
                         exact_filter, "--format", "{{.ID}}")
        return listing.returncode == 0 and not listing.stdout.strip()

    for name in failed_creates:
        try:
            # A conflict at the exact name is ambiguous without a CID,
            # including a container with a matching invocation label.
            confirmed_absent = absent(f"name=^/{name}$")
            if confirmed_absent:
                verified_docker(binding, environment)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            confirmed_absent = False
        if not confirmed_absent:
            return ["could not confirm absence after Docker create failed for " + name]

    ident = '{{.Id}} {{index .Config.Labels "' + DOCKER_INVOCATION_LABEL + '"}}'
    owned = []
    for container in reversed(containers):
        try:
            inspected = docker("container", "inspect", "--format", ident, container)
            if inspected.returncode != 0:
                if absent("id=" + container):
                    continue
            elif inspected.stdout.strip() == f"{container} {invocation}":
                owned.append(container)
                continue
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            failures.append("could not check Docker container " + container)
            continue
        failures.append("could not verify Docker container " + container)
    if failures or verify_only:
        return failures
    for container in owned:
        try:
            removed = docker("rm", "--force", "--volumes", container, timeout=60)
            settled = removed.returncode == 0 or absent("id=" + container)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            settled = False
        if not settled:
            return ["could not remove owned Docker container " + container]
    return failures


def generate_task_authority_key():
    """Return a fresh P-256 JWK, with its private member, for Casework's task authority."""
    generated = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                               check=True, capture_output=True, timeout=30).stdout
    described = subprocess.run(["openssl", "pkey", "-text", "-noout"], input=generated,
                               check=True, capture_output=True, timeout=30).stdout.decode()
    private_hex = described.split("priv:\n", 1)[1].split("pub:\n", 1)[0]
    public_hex = described.split("pub:\n", 1)[1].split("ASN1 OID:", 1)[0]
    secret = bytes.fromhex("".join(private_hex.split()).replace(":", ""))
    public = bytes.fromhex("".join(public_hex.split()).replace(":", ""))
    assert len(secret) == 32 and len(public) == 65 and public[0] == 4
    def encoded(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    x, y = encoded(public[1:33]), encoded(public[33:])
    thumbprint = json.dumps({"crv": "P-256", "kty": "EC", "x": x, "y": y}, sort_keys=True, separators=(",", ":")).encode()
    return {"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": encoded(hashlib.sha256(thumbprint).digest()),
            "x": x, "y": y, "d": encoded(secret)}


class JwksFixture:
    """Publish the task authority's public key where the issuer fetches it for token exchange."""

    def __init__(self, port, key):
        body = json.dumps({"keys": [{name: value for name, value in key.items() if name != "d"}]}).encode()

        class Handler(http_server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                if self.path != "/oauth2/jwks":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        # The issuer runs in a container and reaches this listener through the host.
        self.server = http_server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


# Kept until this process ends, so that nothing else is given these ports.
_RESERVED_PORTS = []


def free_ports(count, published=False):
    """Choose loopback ports for listeners that start later.

    On Linux a bound socket that never listens keeps a port from every other
    process, and the products may still listen on it because both sides set
    SO_REUSEADDR. Other systems refuse that second bind. A port that Docker
    publishes is given back, because Docker checks that it is free.
    """
    listeners = [socket.socket() for _ in range(count)]
    for listener in listeners:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
    ports = [listener.getsockname()[1] for listener in listeners]
    if sys.platform == "linux" and not published:
        _RESERVED_PORTS.extend(listeners)
    else:
        for listener in listeners:
            listener.close()
    return ports


def stamp(seconds=0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)).isoformat()


def http(method, url, token=None, body=None, headers=None, expected=(200,)):
    fields = dict(headers or {})
    if token:
        fields["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        fields["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=fields, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read(1_048_577)
        if len(raw) > 1_048_576:
            raise AssertionError("response exceeds fixture bound")
        if response.status not in expected:
            raise AssertionError(f"{method} {urllib.parse.urlparse(url).path}: HTTP {response.status}")
    return json.loads(raw) if raw else None


def exported_context_schema(artifacts, action):
    """Read and verify exact bytes published by the owning BReg generator."""
    artifacts = Path(artifacts).resolve()
    index = json.loads((artifacts / "generated/review-context-schemas/index.json").read_text())
    entry = index[action]
    path = (artifacts / entry["path"]).resolve()
    assert path.is_relative_to(artifacts), "the owning artifact path must remain in its export"
    raw = path.read_bytes()
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == entry["digest"]
    schema = json.loads(raw)
    assert schema["$id"] == entry["id"]
    assert schema["x-registry-definition-revision"] == entry["revision"]
    return {"bytes": raw, "contract": {"id": entry["id"], "revision": entry["revision"], "schemaDigest": entry["digest"]}}


def bind_review_policy(project, binding, policy="application-review"):
    """Pin one task-owned authored request to the owning compiled PolicyBinding.

    The fixture receipts name the same policy, so they take its digest too.
    """
    assert set(binding) == {"id", "version", "digest"}, "require an exact owning PolicyBinding"
    assert binding["id"] == policy and binding["version"] == "1"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", binding["digest"])
    path = Path(project) / "functions.rhai"
    pattern = (r'policy:\s*#\{id:\s*"' + re.escape(policy)
               + r'",\s*version:\s*"1",\s*digest:\s*"(sha256:[0-9a-f]{64})"\}')
    found = re.findall(pattern, path.read_text())
    assert len(found) == 1, "the native copy must contain one exact review-policy request binding"
    for file in (path, *sorted((Path(project) / "fixtures").glob("*.yaml"))):
        private(file, file.read_text().replace(found[0], binding["digest"]))


def short_review_project(source, project, seconds):
    """Copy reviewed-notice with a short review limit for one actual timeout.

    Only the limit moves. Each fixture decision keeps its side of the new
    limit, because the wait compares completedAt with it.
    """
    limit = 14 * 86400
    shutil.copytree(source, project)
    workflow, procedure = project / "workflow.yaml", project / "procedure.bpmn"
    for path, old, new in (
            (workflow, "\n  id: reviewed-notice\n", "\n  id: reviewed-notice-short-timeout\n"),
            (procedure, "<bpmn:timeDuration>P14D</bpmn:timeDuration>",
             f"<bpmn:timeDuration>PT{seconds}S</bpmn:timeDuration>")):
        text = path.read_text()
        assert text.count(old) == 1, f"the native copy must contain one {old.strip()} in {path.name}"
        private(path, text.replace(old, new))
    for path in sorted((project / "fixtures").glob("*.yaml")):
        text = path.read_text()
        admitted = dt.datetime.fromisoformat(re.search(r"(?m)^admittedAt: '([^']+)Z'$", text)[1])
        def moved(match):
            # A decision made days before the limit becomes one a second after admission.
            instant = dt.datetime.fromisoformat(match[2]) - dt.timedelta(seconds=limit - seconds)
            return f"{match[1]}{max(instant, admitted + dt.timedelta(seconds=1)).isoformat()}Z'"
        changed = re.sub(r"(completedAt: ')([^']+)Z'", moved, text)
        changed = re.sub(rf"(?m)^(  workflowElapsedSeconds: ){limit}$", rf"\g<1>{seconds}", changed)
        if changed != text:
            private(path, changed)


def fixture_claims(token):
    # Display data from our own dev fixture. Products still verify signatures.
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def subject(token):
    return fixture_claims(token)["sub"]


def database_environment(database, base):
    # libpq does not expand a URI supplied through PGDATABASE. Pass its
    # parts through private environment values, never credentials in argv.
    parts = urllib.parse.urlsplit(database)
    parameters = {"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT",
                  "sslkey": "PGSSLKEY", "connect_timeout": "PGCONNECT_TIMEOUT", "application_name": "PGAPPNAME"}
    query = urllib.parse.parse_qsl(parts.query)
    if any(key not in parameters for key, _ in query):
        raise RuntimeError("disposable database URL has unsupported query settings")
    env = {key: value for key, value in base.items() if not key.startswith("PG")}
    env.update(PGHOST=parts.hostname, PGPORT=str(parts.port or 5432),
               PGDATABASE=urllib.parse.unquote(parts.path.lstrip("/")), PGCONNECT_TIMEOUT="5")
    if parts.username is not None:
        env["PGUSER"] = urllib.parse.unquote(parts.username)
    if parts.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parts.password)
    env.update({parameters[key]: value for key, value in query})
    return env


class LostResponseProxy:
    """Forward exact private fixture commands, dropping the first committed reply."""
    def __init__(self, origin, mutation_path):
        try:
            parts = urllib.parse.urlsplit(origin)
            valid_origin = (parts.scheme == "http" and parts.username is None
                and parts.password is None and parts.port is not None
                and 1 <= parts.port <= 65535 and not parts.path
                and not parts.query and not parts.fragment
                and "?" not in origin and "#" not in origin
                and not any(ord(char) <= 32 or ord(char) == 127 for char in origin)
                and ipaddress.ip_address(parts.hostname).is_loopback)
        except ValueError:
            valid_origin = False
        if not valid_origin:
            raise ValueError("fixture proxy origin must be an HTTP numeric loopback origin with an explicit port")
        # Submit starts its own draft. Its ID is unknown when the proxy starts.
        mutation_route = re.compile(re.escape(mutation_path).replace(
            re.escape("{proposal_id}"), r"[0-9a-f-]{36}"))
        self.commands = []
        self.lost = False
        proxy = self
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        class Handler(http_server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass
            def do_GET(self):
                self.forward()
            def do_POST(self):
                self.forward()
            def forward(self):
                # BaseHTTPRequestHandler normalizes leading // in self.path.
                target = self.requestline.split()[1]
                if (not target.startswith("/") or target.startswith("//")
                    or "#" in target
                    or any(ord(char) <= 32 or ord(char) == 127 for char in target)):
                    self.send_error(400, "fixture proxy requires an origin-form request target")
                    self.close_connection = True
                    return
                length = int(self.headers.get("Content-Length", "0"))
                assert 0 <= length <= 131_072
                body = self.rfile.read(length) if length else None
                fields = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length")}
                request = urllib.request.Request(origin + target, data=body, headers=fields, method=self.command)
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
                try:
                    response = opener.open(request, timeout=10)
                except urllib.error.HTTPError as error:
                    response = error
                raw = response.read(1_048_577)
                assert len(raw) <= 1_048_576
                mutation = self.command == "POST" and mutation_route.fullmatch(self.path) is not None
                if mutation:
                    bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
                    encoded = bearer.split(".")[1]
                    claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
                    proxy.commands.append({"key": self.headers.get("Idempotency-Key"),
                        "bodyHash": hashlib.sha256(body or b"").hexdigest(), "responseStatus": response.status,
                        "issuedAt": claims.get("iat"), "accessTokenExpiresAt": claims.get("exp"),
                        "subject": claims.get("sub"),
                        "issuer": claims.get("iss"), "audience": claims.get("aud"), "clientId": claims.get("client_id"),
                        "scopes": claims.get("scope", "").split(),
                        "signedIdentityObject": isinstance(claims.get("identity"), dict),
                        "signedIdentityClaims": sorted(claims["identity"]) if isinstance(claims.get("identity"), dict) else None,
                        "boundsHash": hashlib.sha256(json.dumps(claims.get("registry_grant_bounds"), sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                        "grantId": claims.get("registry_grant_id"), "grantExpiresAt": claims.get("registry_grant_exp")})
                if mutation and 200 <= response.status < 300 and not proxy.lost:
                    proxy.lost = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.send_response(response.status)
                for key, value in response.headers.items():
                    if key.lower() not in ("connection", "transfer-encoding", "content-length", "server", "date"):
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        self.server = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_manifest():
    # Working bytes, including untracked source files, identify this build.
    if (REPO / ".git").exists():
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=REPO,
        ).split(b"\0")
    else:
        # The docs reader deliberately copies source without Git metadata.
        # Its checkout already excludes ignored build output, so enumerate the
        # same bounded source roots directly.
        candidates = [REPO / name for name in SOURCE_FILES]
        for root in (REPO / "crates", REPO / "products", REPO / ".cargo"):
            candidates.extend(root.rglob("*"))
        paths = [os.fsencode(path.relative_to(REPO)) for path in sorted(candidates)]
    manifest = {}
    for encoded in paths:
        if not encoded:
            continue
        name = os.fsdecode(encoded)
        if name in SOURCE_FILES or name.startswith(SOURCE_PREFIXES):
            path = REPO / name
            if path.is_file() and not path.is_symlink():
                manifest[name] = file_digest(path)
    return manifest


def source_digest():
    return hashlib.sha256(json.dumps(source_manifest(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_snapshot(inventory_path=None):
    manifest = source_manifest()
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    snapshot = {"sourceInventorySha256": hashlib.sha256(encoded.encode()).hexdigest(),
        "capturedAt": stamp()}
    if inventory_path is not None:
        private(inventory_path, encoded)
        snapshot["sourceInventoryFile"] = inventory_path.name
    if (REPO / ".git").exists():
        snapshot["gitHead"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip()
        snapshot["workingDiffSha256"] = hashlib.sha256(subprocess.check_output(
            ["git", "diff", "--binary", "HEAD"], cwd=REPO)).hexdigest()
        untracked = subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=REPO).split(b"\0")
        snapshot["untrackedSourceSha256"] = {os.fsdecode(name): manifest[os.fsdecode(name)]
            for name in untracked if name and os.fsdecode(name) in manifest}
    return snapshot


def cargo_metadata(environment):
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=REPO, env=environment))


def cargo_build(command, log_path, environment):
    with log_path.open("w") as log:
        result = subprocess.run(command, cwd=REPO, env=environment, stdout=log, check=False)
    lines = log_path.read_text().splitlines()
    if result.returncode:
        # Cargo's JSON stream contains rendered rustc diagnostics. Replay them
        # before a temporary build directory can be removed by its owner.
        sys.stderr.write(cargo_runtime.rendered_diagnostics(lines))
        raise SystemExit("native Cargo build failed; see compiler diagnostics above")
    return [json.loads(line) for line in lines if line.strip()]


def exact_fips_library(messages):
    directory = cargo_runtime.resolve_aws_lc_fips_artifacts(
        [json.dumps(message) for message in messages])
    build = next(message for message in messages if message.get("reason") == "build-script-executed"
        and "aws-lc-fips-sys@" in message.get("package_id", ""))
    library = next(name.removeprefix("dylib=") for name in build["linked_libs"]
        if name.startswith("dylib=aws_lc_fips_") and name.endswith("_crypto"))
    return directory / ("lib" + library + ".dylib")


def prepare_native(destination, environment=None):
    """Build explicitly, then retain exact executables and their runtime library."""
    destination = destination.resolve()
    destination.mkdir(mode=0o700)
    environment = dict(os.environ if environment is None else environment)
    for key in ("CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG"):
        environment.setdefault(key, "0")
    before = source_snapshot(destination / "source-before-build.inventory.json")
    private(destination / "source-before-build.json", before)
    metadata = cargo_metadata(environment)
    command = ["cargo", "build", "--locked"]
    for package in NATIVE_PACKAGES:
        command += ["-p", package]
    command += ["--features", NATIVE_FEATURES]
    for binary in NATIVE_BINARIES:
        command += ["--bin", binary]
    command += ["--example", "journey-issuer", "--example", "reviewed-notice-input", "--message-format", "json-render-diagnostics"]
    messages = cargo_build(command, destination / "build.jsonl", environment)
    artifacts = {message["target"]["name"]: Path(message["executable"]) for message in messages
        if message.get("reason") == "compiler-artifact" and message.get("executable")}
    binaries = destination / "bin"
    binaries.mkdir(mode=0o700)
    for name in (*NATIVE_BINARIES, "reviewed-notice-input", "journey-issuer"):
        if name not in artifacts:
            raise SystemExit("Cargo did not report the required executable: " + name)
        shutil.copy2(artifacts[name], binaries / name)
        (binaries / name).chmod(0o500)
    libraries = {}
    if sys.platform == "darwin":
        library = exact_fips_library(messages)
        library_root = destination / "libraries"
        library_root.mkdir(mode=0o700)
        frozen = library_root / library.name
        shutil.copy2(library, frozen)
        frozen.chmod(0o500)
        libraries[library.name] = {"path": str(frozen), "sha256": file_digest(frozen)}
    after = source_snapshot(destination / "source-after-build.inventory.json")
    private(destination / "source-after-build.json", after)
    if before["sourceInventorySha256"] != after["sourceInventorySha256"]:
        raise SystemExit("source changed during preparation; retry with stable source in a new output directory")
    manifest = {"sourceBeforeBuild": before, "sourceAfterBuild": after, "command": command,
        "cargoTargetDirectory": metadata["target_directory"],
        "buildEnvironment": {key: environment[key] for key in (
            "RUSTC_WRAPPER", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_DEBUG",
            "CARGO_PROFILE_TEST_DEBUG", "CARGO_BUILD_JOBS", "CARGO_NET_OFFLINE") if key in environment},
        "binarySha256": {name: file_digest(binaries / name) for name in NATIVE_BINARIES},
        "helperSha256": {name: file_digest(binaries / name)
                         for name in ("reviewed-notice-input", "journey-issuer")},
        "runtimeLibraries": libraries,
        "fipsBuildScripts": [message for message in messages
            if message.get("reason") == "build-script-executed" and "aws-lc-fips-sys@" in message.get("package_id", "")]}
    private(destination / "build-manifest.json", manifest)
    print(f"Native preparation complete: {destination}", flush=True)
    return binaries, destination / "build-manifest.json"


class Journey:
    dev_issuer_run = None
    issuer_fixture = None
    messaging_image = None
    # Docker's own default. A caller that ran ensure_images sets "never".
    pull_policy = "missing"
    active_tool = None

    def __init__(self, root, binaries, wait_seconds, build_manifest=None, authority_preflight=False,
                 required_binaries=None, require_reviewed_notice_starter=True, use_dev_issuer=False,
                 invocation=None):
        self.root = root
        self.invocation = invocation or uuid.uuid4().hex
        initialize_launches(root, self.invocation)
        container_receipts(root, self.invocation).mkdir(mode=0o700)
        self.started_at = stamp()
        self.source_at_start = source_digest()
        self.binary_digests = {}
        self.build_provenance = json.loads(build_manifest.read_text()) if build_manifest else None
        self.wait_seconds = wait_seconds
        self.authority_preflight = authority_preflight
        self.use_dev_issuer = use_dev_issuer
        self.proxies = []
        self.log_index = 0
        self.children = {}
        self.dev_issuer_run = None
        self.dev_issuer_clients = {}
        self.issuer_root = root / "thunderid"
        self.issuer_clients = None
        self.issuer_resource = BREG_RESOURCE
        self.casework_resource = CASEWORK_RESOURCE
        self.issuer_fixture = None
        if not use_dev_issuer:
            self.issuer_fixture = binaries / "journey-issuer"
            if not self.issuer_fixture.is_file():
                self.issuer_fixture = binaries / "examples/journey-issuer"
        self.mailpit_url = None
        self.env = os.environ.copy()
        self.env.pop(IMAGE_TOOL_LAUNCH, None)
        # rstack dev provisions the journey's own managed database through Docker.
        self.env.pop("RSTACK_DEV_DATABASE_URL", None)
        self.env.pop("RSTACK_DEV_DATABASE_CA", None)
        self.bin = root / "bin"
        self.bin.mkdir(mode=0o700)
        # An empty installation root makes rstack use the frozen binary overrides.
        self.rstack_install_root = root / "rstack-install"
        self.rstack_install_root.mkdir(mode=0o700)
        # Freeze executable bytes so a concurrent build cannot change a worker
        # at its restart. Source builds select the library from Cargo.
        frozen_binaries = root / "native-binaries"
        frozen_binaries.mkdir(mode=0o700)
        dylibs = sorted({str(p.parent) for p in (binaries / "build").glob("aws-lc-fips-sys-*/out/build/artifacts/*.dylib")})
        self.library_digests = {}
        release_bundles = None
        linked_release_tools = False
        if sys.platform == "darwin" and not self.build_provenance:
            bundles = binaries / ".bundles"
            if bundles.is_symlink() or (bundles.exists() and not bundles.is_dir()):
                raise RuntimeError("released macOS bundles must be a directory")
            if bundles.is_dir():
                release_bundles = bundles
            else:
                # The tutorial runner can supply links to extracted archives.
                linked_release_tools = any(binaries.glob("libaws_lc_fips_*.dylib"))
        if sys.platform == "darwin" and self.build_provenance:
            library_dir = root / "native-libraries"
            library_dir.mkdir(mode=0o700)
            retained = self.build_provenance.get("runtimeLibraries")
            if retained is None:
                libraries = [exact_fips_library(self.build_provenance.get("fipsBuildScripts", []))]
            else:
                libraries = [Path(item["path"]) for item in retained.values()]
                assert all(file_digest(Path(item["path"])) == item["sha256"] for item in retained.values()), "prepared runtime library changed"
            for library in libraries:
                destination = library_dir / library.name
                digest = file_digest(library)
                assert not destination.exists() or file_digest(destination) == digest
                shutil.copy2(library, destination)
                destination.chmod(0o500)
                self.library_digests[library.name] = digest
            assert self.library_digests, "exact Cargo FIPS library evidence is required on macOS"
            dylibs = [str(library_dir)]
        if release_bundles is not None or linked_release_tools:
            dylibs = []
        required_binaries = required_binaries or NATIVE_BINARIES
        for name in required_binaries:
            binary = binaries / name
            frozen = frozen_binaries / name
            if name != "rstack" and (release_bundles is not None or linked_release_tools):
                # Released tools have loader-relative loads. Freeze each closure
                # beside its own executable so a restart uses the same bytes.
                if release_bundles is not None:
                    binary = release_bundles / name / name
                elif binary.is_symlink():
                    binary = binary.resolve()
                else:
                    raise RuntimeError("rerun the tutorial preparation to create per-tool macOS bundles")
                if binary.parent.is_symlink() or binary.is_symlink() or not binary.is_file():
                    raise RuntimeError(f"released macOS bundle is missing a regular executable for {name}")
                libraries = sorted(binary.parent.glob("libaws_lc_fips_*.dylib"))
                if not libraries:
                    raise RuntimeError(f"released macOS bundle is missing FIPS libraries for {name}")
                frozen.mkdir(mode=0o700)
                for library in libraries:
                    if library.is_symlink() or not library.is_file():
                        raise RuntimeError(f"released runtime library must be a regular file: {name}/{library.name}")
                    destination = frozen / library.name
                    digest = file_digest(library)
                    shutil.copy2(library, destination)
                    destination.chmod(0o500)
                    if file_digest(destination) != digest:
                        raise RuntimeError(f"released runtime library changed while freezing: {name}/{library.name}")
                    self.library_digests[f"{name}/{library.name}"] = digest
                frozen /= name
            if not binary.is_file():
                raise RuntimeError(f"build {name} before running this journey")
            self.binary_digests[name] = file_digest(binary)
            shutil.copy2(binary, frozen)
            frozen.chmod(0o500)
            if file_digest(frozen) != self.binary_digests[name]:
                raise RuntimeError(f"{name} changed while freezing")
            wrapper = self.bin / name
            env = f"export DYLD_FALLBACK_LIBRARY_PATH={shlex.quote(':'.join(dylibs))}\n" if sys.platform == "darwin" and dylibs else ""
            private(wrapper, "#!/bin/sh\n" + env + f"exec {shlex.quote(str(frozen))} \"$@\"\n")
            wrapper.chmod(0o700)
        if not self.use_dev_issuer:
            assert self.issuer_fixture.is_file(), "build the journey-issuer example with the session feature"
            fixture_digest = file_digest(self.issuer_fixture)
            frozen = frozen_binaries / "journey-issuer"
            shutil.copy2(self.issuer_fixture, frozen)
            frozen.chmod(0o500)
            assert file_digest(frozen) == fixture_digest
            if self.build_provenance:
                assert self.build_provenance["helperSha256"]["journey-issuer"] == fixture_digest
            self.issuer_fixture = self.bin / "journey-issuer"
            environment = f"export DYLD_FALLBACK_LIBRARY_PATH={shlex.quote(':'.join(dylibs))}\n" if sys.platform == "darwin" and dylibs else ""
            private(self.issuer_fixture, "#!/bin/sh\n" + environment + f"exec {shlex.quote(str(frozen))} \"$@\"\n")
            self.issuer_fixture.chmod(0o700)
        self.reviewed_notice_starter_digest = None
        if require_reviewed_notice_starter:
            starter = binaries / "reviewed-notice-input"
            if not starter.is_file():
                starter = binaries / "examples/reviewed-notice-input"
            assert starter.is_file(), "build the reviewed-notice-input example before running this journey"
            frozen = frozen_binaries / starter.name
            shutil.copy2(starter, frozen)
            frozen.chmod(0o500)
            wrapper = self.bin / starter.name
            private(wrapper, "#!/bin/sh\n" + env + f"exec {shlex.quote(str(frozen))} \"$@\"\n")
            wrapper.chmod(0o700)
            self.reviewed_notice_starter_digest = file_digest(frozen)
        if self.build_provenance:
            assert all(self.build_provenance["binarySha256"].get(name) == digest for name, digest in self.binary_digests.items()), "native binaries differ from build evidence"
            if require_reviewed_notice_starter and "helperSha256" in self.build_provenance:
                assert self.build_provenance["helperSha256"]["reviewed-notice-input"] == self.reviewed_notice_starter_digest, "reviewed-notice-input differs from build evidence"
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env.get("PATH", "")
        self.env["REGISTRY_THUNDERID_TOOLING_DIAGNOSTICS"] = "1"
        # All services in this journey run in development. Coordinator's
        # breg_action::tests::a_development_peer_is_refused_as_an_invalid_response
        # and review::tests::a_development_peer_read_is_refused_as_an_invalid_response
        # cover refusals of development responses through production clients.
        self.env["REGISTRY_STACK_POSTURE"] = "development"
        self.env["RSTACK_DEV_STATE_DIR"] = str(root / "rstack-runs")
        self.env["RSTACK_BREGCTL_BIN"] = str(self.bin / "bregctl")
        self.env["RSTACK_BREG_BIN"] = str(self.bin / "breg")
        if (self.bin / "caseworkctl").is_file():
            self.env["RSTACK_CASEWORKCTL_BIN"] = str(self.bin / "caseworkctl")
        self.ports = dict(zip(["casework", "jwks"], free_ports(2), strict=True))
        self.ports.update(zip(["breg", "issuer", "bregdb", "caseworkdb"], free_ports(4, published=True), strict=True))
        self.urls = {key: f"http://127.0.0.1:{port}" for key, port in self.ports.items()}

    def settled_launches(self):
        # A failed journal write can still leave a readable file. Also require
        # this supervisor to have observed the command and recorded its exit.
        if self.active_tool is not None:
            raise RuntimeError(f"{self.active_tool} tool completion is unconfirmed")
        return settled_tool_launches(self.root, self.invocation)

    def run_tool(self, command, **options):
        launches = self.settled_launches()
        tool = Path(command[0]).name
        image_launch = None
        if self.messaging_image is not None and Path(command[0]) == self.bin / "messagingctl":
            # Only the direct wrapper shares the process whose exit we observe.
            receipts = container_receipts(self.root, self.invocation)
            binding = docker_binding(receipts)
            launch_id = uuid.uuid4().hex
            image_launch = receipts / ("messagingctl-" + launch_id)
            entries = set(receipts.iterdir())
            if {image_launch, image_launch.with_suffix(".intent")} & entries:
                raise RuntimeError("Messaging tool launch is already recorded")
            options["env"] = dict(options["env"], **{IMAGE_TOOL_LAUNCH: launch_id})
        self.active_tool = tool
        launches["tool"] = tool
        write_launches(self.root, self.invocation, launches)
        try:
            result = subprocess.run(command, **options, check=False)
        except FileNotFoundError:
            result = None
        except (OSError, subprocess.TimeoutExpired):
            # A CLI can leave delegated work behind after an interrupted call.
            raise RuntimeError(f"{tool} tool completion is unconfirmed") from None
        if result is not None and result.returncode < 0:
            raise RuntimeError(f"{tool} tool completion is unconfirmed")
        try:
            if read_launches(self.root, self.invocation) != launches:
                raise RuntimeError("native launch journal changed during command")
            if image_launch is not None and result is not None:
                self.settle_image_tool(image_launch, binding, entries, failed=result.returncode > 0)
            launches["tool"] = None
            write_launches(self.root, self.invocation, launches)
            if read_launches(self.root, self.invocation) != launches:
                raise RuntimeError("native launch journal did not record completion")
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            raise RuntimeError(f"{tool} tool completion is unconfirmed") from None
        self.active_tool = None
        if result is None:
            raise RuntimeError(f"{tool} tool is unavailable")
        return result

    def settle_image_tool(self, launch, binding, entries, *, failed):
        receipts = launch.parent
        if set(receipts.iterdir()) != entries | {launch, launch.with_suffix(".intent")}:
            raise RuntimeError("Messaging tool launch is unconfirmed")
        prepared = launch / "before-exec"
        expected = container_create_receipt(self.invocation, launch, binding)
        if docker_binding(receipts) != binding or read_owned_json(prepared) != expected:
            raise RuntimeError("Messaging tool launch is unconfirmed")
        artifacts = set(launch.iterdir())
        if failed and launch / "id" not in artifacts:
            if artifacts != {prepared}:
                raise RuntimeError("Messaging tool launch is unconfirmed")
            verified_docker(binding, self.env)
            prepared.replace(launch / "create-failed")
            sync_directory(launch)

    def ctl(self, binary, *args, success=True, track_run=False):
        self.log_index += 1
        command = [str(self.bin / binary), "--format", "json"]
        if binary == "rstack":
            command.extend(("--install-root", str(self.rstack_install_root)))
        environment = self.env
        if binary == "rstack" and args[:2] in (("dev", "issuer"), ("dev", "start"), ("dev", "stop")):
            environment = (self.pin_docker() if track_run else
                           delegated_docker_environment(self.root, self.invocation, self.env))
        if track_run:
            launches = read_launches(self.root, self.invocation)
            is_issuer = args[:2] == ("dev", "issuer")
            if is_issuer:
                if launches["issuer"] is not None:
                    raise RuntimeError("rstack issuer launch already recorded")
                launches["issuer"] = {"kind": "rstack", "confirmed": False}
            else:
                launches["runs"].append(None)
            write_launches(self.root, self.invocation, launches)
        result = self.run_tool([*command, *map(str, args)],
                               env=environment, capture_output=True, timeout=240)
        log = self.root / "logs" / f"command-{self.log_index:03d}.txt"
        private(log, result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        if track_run:
            if result.returncode != 0:
                raise RuntimeError(f"rstack launch is unconfirmed; inspect private {log}")
            report = json.loads(result.stdout)
            run = report.get("run_id") if isinstance(report, dict) else None
            if not run_id(run):
                raise RuntimeError("rstack launch is missing its exact run ID")
            receipt = record_rstack_run(self.root, self.invocation, run)
            if is_issuer:
                launches["issuer"] = {"kind": "rstack", "confirmed": True, **receipt}
            else:
                launches["runs"][-1] = receipt
            write_launches(self.root, self.invocation, launches)
        if success:
            if result.returncode != 0:
                raise RuntimeError(f"{binary} {args[0]} failed; inspect private {log}")
            report = json.loads(result.stdout)
            if report.get("kind") == "CaseworkReport" and not (report["ok"] and report["status"] == "complete"):
                raise RuntimeError(f"{binary} {args[0]} did not complete; inspect private {log}")
            return report
        return result.returncode

    def issuer_command(self, *args):
        self.log_index += 1
        environment = self.env
        if args[0] == "start":
            environment = self.pin_docker()
        if args[0] == "stop":
            environment = delegated_docker_environment(self.root, self.invocation, self.env)
        result = self.run_tool([str(self.issuer_fixture), *map(str, args)], env=environment,
                               capture_output=True, timeout=240)
        log = self.root / "logs" / f"issuer-{self.log_index:03d}.txt"
        private(log, result.stderr)
        if result.returncode != 0:
            raise RuntimeError(f"issuer fixture failed; inspect private {log}")
        return result.stdout.decode().strip()

    def start_dev_issuer(self, breg_project, coordinator_project, completion_url):
        """Start rstack dev issuer over a dev.yaml covering BReg, Casework, Messaging, and Coordinator."""
        if not self.use_dev_issuer:
            raise RuntimeError("start_dev_issuer requires use_dev_issuer=True")
        issuer_dir = self.root / "dev-issuer"
        issuer_dir.mkdir(mode=0o700)
        breg_dir = issuer_dir / "breg"
        breg_dir.mkdir(mode=0o700)
        shutil.copy2(Path(breg_project) / "registry.yaml", breg_dir / "registry.yaml")
        write_review_casework(issuer_dir / "casework", self.urls)
        write_messaging(issuer_dir / "messaging")
        coord_dir = issuer_dir / "coordinator"
        coord_dir.mkdir(mode=0o700)
        for name in ("workflow.yaml", "procedure.bpmn"):
            shutil.copy2(Path(coordinator_project) / name, coord_dir / name)
        # Compile the original project so the compiler can resolve its referenced assets.
        workflow_id = self.ctl("coordinatorctl", "explain", coordinator_project).get("workflow")
        if not isinstance(workflow_id, str) or not workflow_id:
            raise RuntimeError("coordinatorctl explain did not report a workflow ID")
        issuer = "https://dev-issuer.local.test"
        private(coord_dir / "runtime.yaml", {
            "apiVersion": "id.registrystack.org/formats/coordinator/runtime/v1",
            "kind": "CoordinatorRuntimeConfig",
            # Identity facts validate this binding's shape. The served runtime
            # binds the actual endpoints and exported credentials after registration.
            "connections": {"applications": {
                "type": "breg",
                "baseUrl": self.urls["breg"],
                "profile": "follow-up-reader",
                "authorization": {
                    "tokenEndpoint": self.urls["issuer"] + "/oauth2/token",
                    "clientId": "application-reader",
                    "clientAssertionAudience": issuer,
                    "signingKeyRef": "secret:file/bootstrap-breg-assertion-key",
                    "resource": self.issuer_resource,
                    "scopes": ["records:get"],
                },
            }},
            "deployment": {
                "operatorProfiles": ["coordinator-operator"],
                "recoveryProfiles": ["coordinator-operator"],
                "workflows": {
                    workflow_id: {
                        "startingProfiles": ["coordinator-producer"],
                        "operatorProfiles": ["coordinator-operator"],
                        "recoveryProfiles": ["coordinator-operator"],
                    },
                },
                "authentication": {"accessProfiles": {
                    "coordinator-producer": {
                        "actsAs": "requester",
                        "requesterClients": ["coordinator-producer"],
                        "subjects": ["coordinator-producer"],
                        "requiredScopes": ["coordinator:start"],
                    },
                    "coordinator-operator": {
                        "actsAs": "operator",
                        "requesterClients": ["coordinator-operator"],
                        "subjects": ["coordinator-operator"],
                        "requiredScopes": ["coordinator:operate"],
                    },
                }},
            },
        })
        private(issuer_dir / "casework/runtime.yaml", {
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
            "kind": "CaseworkRuntimeConfig",
            # Identity facts validate the policy's destination binding before
            # the fixture starts Casework and provisions its delivery key.
            "destinations": {"hooks": {"coordinator": {
                "url": completion_url, "hmacSha256KeyRef": REVIEW_COMPLETION_KEY_REF,
            }}},
            "taskAuthority": {
                "issuer": AUTHORITY,
                "exchangeAudience": issuer,
                "signingKeyRef": "secret:file/task-authority-signing-key",
                "statusClients": {"status-client": self.issuer_resource},
            },
        })
        private(issuer_dir / "dev-journeys.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
            "kind": "RStackJourneys",
            "journeys": [{
                "id": "read-applications",
                "steps": [{
                    "id": "list",
                    "product": "breg",
                    "as": "seed-client",
                    "method": "GET",
                    "path": "/v1/records/applications",
                    "expect": {"status": 200},
                }],
            }],
        })
        authorities = {
            "seed-client": ("seed-client", "service", {"breg": ["seeder"]}, {"breg": {"tenant_claim": "tenant-a"}}),
            "application-reader": ("application-reader", "service", {"breg": ["follow-up-reader"]}, {"breg": {"tenant_claim": "tenant-a"}}),
            "review-producer": (CASEWORK_PRINCIPALS["review-producer"], "service", {"casework": ["coordinator-producer"]}, {}),
            "staff": (CASEWORK_PRINCIPALS["staff"], "human", {"casework": ["staff"], "breg": ["reviewer"]}, {"breg": {"tenant_claim": "tenant-a"}}),
            "administrator": (CASEWORK_PRINCIPALS["administrator"], "human", {"casework": ["administrator"]}, {}),
            "case-system": ("case-system", "service", {"messaging": ["case-notices"]}, {}),
            "coordinator-producer": ("coordinator-producer", "service", {"coordinator": ["coordinator-producer"]}, {}),
            "coordinator-operator": ("coordinator-operator", "service", {"coordinator": ["coordinator-operator"]}, {}),
            "status-client": ("status-client", "service", {"casework": ["task-status"]}, {}),
        }
        private(issuer_dir / "service.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
            "kind": "RStackService",
            "roles": {
                alias: {
                    "actorKind": kind,
                    "claims": sorted({name for values in claims.values() for name in values}),
                    "accessProfiles": profiles,
                }
                for alias, (_, kind, profiles, claims) in authorities.items()
            },
        })
        private(issuer_dir / "dev.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
            "kind": "RStackDev",
            "issuer": issuer,
            "journeyFile": "dev-journeys.yaml",
            "products": {
                "breg": {"projects": {"breg": {"path": "breg"}}},
                "casework": {"path": "casework"},
                "messaging": {"path": "messaging"},
                "coordinator": {"projects": {"coordinator": {"path": "coordinator"}}},
            },
            "audiences": {
                "breg": self.issuer_resource,
                "casework": self.casework_resource,
                "messaging": "urn:example:messaging",
                "coordinator": COORDINATOR_RESOURCE,
            },
            "people": {
                alias: {
                    "subject": principal, "client": alias, "roles": [alias],
                    **({"claims": claims} if claims else {}),
                    **({"purposes": {"breg": "review"}} if "breg" in profiles else {}),
                }
                for alias, (principal, _, profiles, claims) in authorities.items()
            },
        })
        self.env["RSTACK_COORDINATORCTL_BIN"] = str(self.bin / "coordinatorctl")
        self.env["RSTACK_MESSAGINGCTL_BIN"] = str(self.bin / "messagingctl")
        report = self.ctl("rstack", "dev", "issuer", issuer_dir, track_run=True)
        self.dev_issuer_run = report["run_id"]
        self.urls["issuer"] = report["issuer"]
        self.dev_issuer_clients = report["clients"]
        return report

    def token_file(self, client, resource=None):
        if self.use_dev_issuer:
            products_by_resource = {
                self.issuer_resource: "breg", self.casework_resource: "casework",
                COORDINATOR_RESOURCE: "coordinator", MESSAGING_RESOURCE: "messaging",
                SCHEDULING_RESOURCE: "scheduling",
            }
            product = products_by_resource[resource] if resource is not None else None
            if resource is None and client == "staff":
                product = "casework"
            report = self.ctl("rstack", "dev", "token", self.dev_issuer_run, "--as", client)
            credentials = [item for item in report["credentials"]
                           if product is None or item["product"] == product]
            assert len(credentials) == 1, f"expected one credential for {client} and {resource}"
            return {"headerFile": credentials[0]["header_file"]}
        header = self.root / "headers" / f"{client}-{uuid.uuid4().hex}"
        header.parent.mkdir(exist_ok=True, mode=0o700)
        args = ("token", self.issuer_root, self.issuer_clients, client, header)
        if resource is not None:
            args += (resource,)
        self.issuer_command(*args)
        return {"headerFile": str(header)}

    def token(self, client, resource=None):
        lines = Path(self.token_file(client, resource)["headerFile"]).read_text().splitlines()
        return next(line.removeprefix("Authorization: Bearer ") for line in lines if line.startswith("Authorization: Bearer "))

    def _start_breg_with_dev_issuer(self, project, resource):
        """Serve BReg directly against the ES256 rstack dev issuer over a TLS database."""
        admin_url, ca_pem, container = self.tls_database("breg-database", superuser=True)
        parts = urllib.parse.urlsplit(admin_url)
        host, port = parts.hostname, parts.port or 5432
        secrets_dir = self.root / "breg-secrets"
        secrets_dir.mkdir(mode=0o700)
        ca_path = secrets_dir / "database-ca.pem"
        private(ca_path, ca_pem)
        private(secrets_dir / "jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        private(secrets_dir / "audit-key", secrets.token_hex(32))
        private(secrets_dir / "cursor-key", secrets.token_hex(32))
        private(secrets_dir / "seed-token", self.token("seed-client"))
        admin_url_file = self.root / "breg-admin-url"
        private(admin_url_file, admin_url)

        def db_url(role, password, database):
            return f"postgresql://{role}:{password}@{host}:{port}/{database}?sslmode=require"

        breg_schemas = (
            "registry_internal", "registry_data", "registry_source",
            "registry_derived", "registry_context",
        )
        urls = {}
        for label in ("breg_test", "breg"):
            mig_role = f"{label}_migration"
            run_role = f"{label}_runtime"
            mig_pw = secrets.token_hex(32)
            run_pw = secrets.token_hex(32)
            create_sql = (
                f"CREATE ROLE {mig_role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{mig_pw}';\n"
                f"CREATE ROLE {run_role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{run_pw}';\n"
                f"CREATE DATABASE {label};\n"
                f"REVOKE ALL ON DATABASE {label} FROM PUBLIC;\n"
                f"GRANT CONNECT ON DATABASE {label} TO {mig_role}, {run_role};\n"
            )
            self.docker_password_setup(container, create_sql, redact=(mig_pw, run_pw))
            schema_sql = "CREATE EXTENSION btree_gist;\n" + "".join(
                f'CREATE SCHEMA "{schema}" AUTHORIZATION {mig_role};\nREVOKE ALL ON SCHEMA "{schema}" FROM PUBLIC;\n'
                for schema in breg_schemas
            )
            self.docker("exec", "-i", container, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1",
                        "-U", "postgres", "-d", label, stdin=schema_sql.encode())
            urls[label] = (
                mig_role, run_role,
                db_url(mig_role, mig_pw, label),
                db_url(run_role, run_pw, label),
            )

        journeys = Path(project) / "tests/journeys.yaml"
        rehearsal = json.loads(journeys.read_text())
        for scenario in rehearsal["journeys"]:
            for step in scenario["steps"]:
                if step["claims"].get("principal") == "$localClientSubject":
                    step["claims"]["principal"] = "seed-client"
        private(journeys, rehearsal)

        breg_port, = free_ports(1)
        breg_bind = f"127.0.0.1:{breg_port}"

        authored = json.loads((Path(project) / "fixture/issuer-registration.json").read_text())
        task_grant_status = []
        assertion_issuers = {}
        for status in authored.get("taskGrantStatus", {}).values():
            status_client = status["client"]
            key_path = Path(self.dev_issuer_clients[status_client]["key_file"])
            private(secrets_dir / f"{status_client}-key", key_path.read_bytes())
            assertion_issuers.setdefault("task-agent", []).append(status["sourceIssuer"])
            task_grant_status.append({
                "sourceIssuer": status["sourceIssuer"],
                "baseUrl": status["baseUrl"],
                "tokenEndpoint": self.urls["issuer"] + "/oauth2/token",
                "clientAssertionAudience": self.urls["issuer"],
                "clientId": status_client,
                "privateKeyRef": f"secret:file/{status_client}-key",
                "statusResource": self.casework_resource,
            })

        def write_breg_runtime(path, label, package_dir, bind):
            mig_role, run_role, mig_url, run_url = urls[label]
            private(secrets_dir / f"{label}-migration-url", mig_url)
            private(secrets_dir / f"{label}-runtime-url", run_url)
            main_issuer = {
                "issuer": self.urls["issuer"],
                "audience": resource,
                "allowedAlgorithm": "ES256",
                "accessTokenType": "at+jwt",
                "scopeClaim": "scope",
                "scopeSeparator": " ",
                "allowedClients": ["seed-client", "application-reader", "source-reader", "staff", "task-agent"],
                "maximumTokenLifetimeSeconds": 3600,
                "leewayMilliseconds": 1000,
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
                "jwksCache": {
                    "cacheTtlSeconds": 600, "negativeCacheTtlSeconds": 60,
                    "refreshCooldownSeconds": 30, "maximumDocumentBytes": 65536,
                    "attemptTimeoutMilliseconds": 5000, "outageToleranceSeconds": 0,
                },
            }
            if assertion_issuers:
                main_issuer["assertionIssuers"] = assertion_issuers
            runtime_doc = {
                "apiVersion": "id.registrystack.org/formats/breg/runtime/v1",
                "kind": "BRegRuntimeConfig",
                "identity": {"environment": "local", "instanceId": f"coordinator-{label}", "databaseId": f"coordinator-{label}"},
                "package": {"root": str(package_dir)},
                "listener": {"bind": bind, "tlsTermination": "loopback-plaintext"},
                "secretProviders": {"file": {"root": str(secrets_dir)}},
                "database": {
                    "runtimeUrlRef": f"secret:file/{label}-runtime-url",
                    "migrationUrlRef": f"secret:file/{label}-migration-url",
                    "caBundleRef": "secret:file/database-ca.pem",
                    "pool": {"maximumConnections": 4},
                    "roles": {"runtime": run_role, "migration": mig_role},
                },
                "authentication": {
                    "oidc": {"issuers": {"main": main_issuer}},
                    "authorityClaims": {"principal": "sub", "purpose": "registry_purpose"},
                },
                "audit": {
                    "destination": "file",
                    "path": str(self.root / f"audit/{label}.ndjson"),
                    "retentionDays": 90,
                    "hashKeyRef": "secret:file/audit-key",
                    "hashKeyCustody": "development-generated",
                },
                "cursor": {"secretRef": "secret:file/cursor-key", "maximumAgeSeconds": 300},
                "destinations": {"hooks": {}},
                "operationalTimeouts": {
                    "httpRequestMilliseconds": 10000, "shutdownGraceMilliseconds": 1000,
                    "recordLockMilliseconds": 5000, "migrationLockMilliseconds": 30000,
                    "migrationStatementMilliseconds": 60000,
                },
            }
            if task_grant_status:
                runtime_doc["taskGrantStatus"] = task_grant_status
            private(path, runtime_doc)

        empty_pkg = self.root / "breg-test-package"
        empty_pkg.mkdir(mode=0o700)
        test_runtime = self.root / "breg-test-runtime.yaml"
        write_breg_runtime(test_runtime, "breg_test", empty_pkg, "127.0.0.1:0")
        creds = self.root / "breg-schema-credentials.json"
        private(creds, {
            "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
            "kind": "BRegSchemaTestCredentials",
            "bindings": [
                {"journeyId": "synthetic-application", "stepId": "create", "credential": {"type": "bearer", "tokenRef": "secret:file/seed-token"}},
                {"journeyId": "synthetic-application", "stepId": "read", "credential": {"type": "bearer", "tokenRef": "secret:file/seed-token"}},
            ],
        })
        receipt = self.root / "breg-schema-receipt.json"
        self.ctl("bregctl", "provision", project, "--runtime-config", test_runtime,
                 "--admin-url-file", admin_url_file)
        self.ctl("bregctl", "test", project, "--runtime-config", test_runtime, "--credentials", creds, "--output", receipt)
        build_dir = self.root / "breg-build"
        self.ctl("bregctl", "package", project, "--test-receipt", receipt, "--output", build_dir, "--posture", "development")
        package = build_dir / "package"
        runtime = self.root / "breg-runtime.yaml"
        write_breg_runtime(runtime, "breg", package, breg_bind)
        self.ctl("bregctl", "provision", "--package", package, "--runtime-config", runtime,
                 "--admin-url-file", admin_url_file)
        self.ctl("bregctl", "apply", "--runtime-config", runtime, "--package", package, "--initial")
        self.ctl("bregctl", "verify", "--runtime-config", runtime)
        breg_url = f"http://{breg_bind}"
        child = self.spawn("breg", runtime, "breg")
        self.ready(child, breg_url)
        self.urls["breg"] = breg_url
        return {"resource": resource, "issuer": self.urls["issuer"],
                "runtimeConfig": str(runtime), "package": str(package), "instanceId": "coordinator-breg"}

    def start_breg(self, project, resource=None):
        if self.use_dev_issuer:
            return self._start_breg_with_dev_issuer(project, resource or self.issuer_resource)
        import yaml

        registration = project / "fixture/issuer-registration.json"
        authored = json.loads(registration.read_text())
        if self.issuer_clients is None:
            self.issuer_clients = registration
            self.pin_docker()
            launches = read_launches(self.root, self.invocation)
            if launches["issuer"] is not None:
                raise RuntimeError("ThunderID fixture launch already recorded")
            issuer = {"kind": "thunderid", "id": str(uuid.uuid4()), "confirmed": False}
            launches["issuer"] = issuer
            write_launches(self.root, self.invocation, launches)
            self.issuer_command("start", self.issuer_root, registration, issuer["id"],
                                self.ports["issuer"], self.issuer_resource)
            self.check_thunderid_receipt(issuer)
            issuer["confirmed"] = True
            write_launches(self.root, self.invocation, launches)
        issuer = self.urls["issuer"]
        resource = resource or self.issuer_resource
        external = {"schemaTestHeaders": {}}
        people = {}
        roles = {}
        journeys = project / "tests/journeys.yaml"
        rehearsal = json.loads(journeys.read_text())
        rehearsal_clients = {
            step["claims"].get("requesterClient")
            for scenario in rehearsal["journeys"] for step in scenario["steps"]
        }
        for client in authored["clients"]:
            # An agent acts under a task grant, so it is no test person. BReg
            # admits its client from the access profile that names it.
            if client["claims"].get("registry_actor_kind") == "agent":
                continue
            for profile in client["accessProfiles"]:
                alias = client["id"] if len(client["accessProfiles"]) == 1 else f'{client["id"]}-{profile}'
                # The schema rehearsal needs the real token's exact principal.
                bearer = self.token(client["id"], resource)
                claims = dict(client["claims"])
                # Casework reads this claim, and no BReg profile does.
                claims.pop("casework_principal", None)
                kind = claims.pop("registry_actor_kind", "service")
                purpose = claims.pop("registry_purpose", None)
                roles[alias] = {
                    "actorKind": kind,
                    "claims": sorted(claims),
                    "accessProfiles": {"breg": [profile]},
                }
                people[alias] = {
                    "subject": subject(bearer), "client": client["id"], "roles": [alias],
                    **({"claims": {"breg": claims}} if claims else {}),
                    **({"purposes": {"breg": purpose}} if purpose else {}),
                }
                if client["id"] in rehearsal_clients:
                    header = project / "fixture" / f"{alias}.header"
                    private(header, f"Authorization: Bearer {bearer}\n")
                    external["schemaTestHeaders"][alias] = "secret:file/" + header.name
        for scenario in rehearsal["journeys"]:
            for step in scenario["steps"]:
                if step["claims"].get("principal") == "$localClientSubject":
                    caller = step["claims"]["requesterClient"]
                    profile = step["accessProfile"]
                    person = people.get(caller) or people[f"{caller}-{profile}"]
                    step["claims"]["principal"] = person["subject"]
        private(journeys, rehearsal)

        def fixture_key(client, purpose):
            key = project / "fixture" / purpose
            private(key, (self.issuer_root / "keys" / client).read_bytes())
            return "secret:file/" + key.name

        for authority_id, authority in authored.get("reviewAuthorities", {}).items():
            client = authority["client"]
            client_spec = next(item for item in authored["clients"] if item["id"] == client)
            external["reviewAuthority"] = {
                "id": authority_id, "endpoint": authority["endpoint"], "profile": authority["profile"],
                "producerId": authority["producerId"], "recoveryDays": authority["recoveryDays"],
                "clientId": client, "tokenEndpoint": issuer + "/oauth2/token",
                "assertionKeyRef": fixture_key(client, "review.key"),
                "resource": CASEWORK_RESOURCE, "scopes": client_spec["scopes"],
            }
        for status in authored.get("taskGrantStatus", {}).values():
            external["taskGrant"] = {
                "sourceIssuer": status["sourceIssuer"], "assertionClient": "task-agent",
                "statusUrl": status["baseUrl"], "tokenEndpoint": issuer + "/oauth2/token",
                "statusClient": status["client"], "statusKeyRef": fixture_key(status["client"], "status.key"),
                "statusResource": CASEWORK_RESOURCE,
            }
        for name, hook in authored.get("destinations", {}).get("hooks", {}).items():
            key_root = Path(authored["secretProviders"]["file"]["root"])
            key = project / "fixture" / f"{name}.key"
            private(key, (key_root / hook["hmacSha256KeyRef"].removeprefix("secret:file/")).read_bytes())
            external.setdefault("hooks", {})[name] = {
                "origin": hook["origin"], "path": hook["path"], "keyRef": "secret:file/" + key.name,
            }
        private(project / "service.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
            "kind": "RStackService",
            "roles": roles,
        })
        private(project / "dev.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1", "kind": "RStackDev",
            "issuer": issuer, "externalJwksUri": issuer + "/oauth2/jwks",
            "products": {"breg": {"projects": {"breg": {"path": "."}}}},
            "audiences": {"breg": resource},
            "people": people, "journeyFile": "dev-journeys.yaml", "externalBreg": external,
        })
        private(project / "dev-journeys.yaml", {
            "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1", "kind": "RStackJourneys",
            "journeys": [],
        })
        report = self.ctl("rstack", "dev", "start", project, track_run=True)
        self.urls["breg"] = report["products"]["breg"]
        runtime = yaml.safe_load(Path(report["runtimeConfigs"]["breg"]).read_text())
        served = runtime["authentication"]["oidc"]["issuers"]["main"]
        return {"resource": served["audience"], "issuer": served["issuer"],
                "runtimeConfig": report["runtimeConfigs"]["breg"],
                "package": runtime["package"]["root"], "instanceId": runtime["identity"]["instanceId"]}

    def casework_start(self, project, owner, resource):
        """Serve the paired Casework project against the shared issuer and the BReg source."""
        package = self.root / "casework-package"
        self.ctl("caseworkctl", "package", project, "--output", package)
        database, root_certificate, _ = self.tls_database("casework-database")
        keys = self.root / "casework-secrets"
        private(keys / "database", database)
        private(keys / "database-root.pem", root_certificate)
        private(keys / "audit-key", secrets.token_hex(32))
        private(keys / "jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        # The source reader is the service client Casework presents to BReg for
        # the paired review-status provider.
        reader = self.export(owner, "source-reader", keys)
        assert reader["resource"] == resource
        authority_key = generate_task_authority_key()
        private(keys / "task-authority-signing-key", authority_key)
        jwks = JwksFixture(self.ports["jwks"], authority_key)
        self.proxies.append(jwks)
        runtime = self.root / "casework-runtime.yaml"
        private(runtime, {
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1", "kind": "CaseworkRuntimeConfig",
            "identity": {"databaseId": "coordinator-casework"}, "package": {"root": str(package)},
            "listener": {"bind": f"127.0.0.1:{self.ports['casework']}", "tlsTermination": "development-loopback",
                         "networkExposure": "private-address"},
            "secretProviders": {"file": {"root": str(keys)}},
            "database": {"runtimeUrlRef": "secret:file/database", "migrationUrlRef": "secret:file/database",
                         "caBundleRef": "secret:file/database-root.pem"},
            "authentication": {"oidc": {"issuers": {"main": {"issuer": self.urls["issuer"], "audience": CASEWORK_RESOURCE,
                "allowedClients": ["staff", "supervisor", "administrator", "producer", "task-agent",
                                   "status-client", "scheduling-status"],
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"}}}}},
            "audit": {"path": str(self.root / "audit/casework.ndjson"), "hashKeyRef": "secret:file/audit-key", "retentionDays": 90},
            "contextProviders": {"applications": {
                "baseUrl": self.urls["breg"], "statusProfile": "reader",
                "tokenEndpoint": reader["tokenEndpoint"], "clientAssertionAudience": reader["clientAssertionAudience"],
                "resource": resource, "scopes": ["records:get"],
                "clientIdRef": "secret:file/" + Path(reader["clientIdFile"]).name,
                "clientAssertionKeyRef": "secret:file/" + Path(reader["assertionKeyFile"]).name,
                "humanSourceAuthentication": {"audience": resource}}},
            "taskAuthority": {"issuer": AUTHORITY, "exchangeAudience": self.urls["issuer"],
                "signingKeyRef": "secret:file/task-authority-signing-key",
                "statusClients": {"status-client": resource, "scheduling-status": SCHEDULING_RESOURCE}},
        })
        self.ctl("caseworkctl", "check", project, "--runtime-config", runtime)
        self.ctl("caseworkctl", "apply", "--runtime-config", runtime)
        child = self.spawn("casework", runtime, "casework")
        self.ready(child, self.urls["casework"])
        administrator = self.token("administrator")
        directory = http("GET", self.urls["casework"] + "/v1/directory?accessProfile=administrator", administrator)
        principal = lambda name: {"issuer": self.urls["issuer"], "subject": CASEWORK_PRINCIPALS[name]}
        http("POST", self.urls["casework"] + "/v1/directory/bootstrap?accessProfile=administrator", administrator,
             {"teamId": "team", "queueId": "review", "supervisors": [principal("supervisor")],
              "staff": [principal("staff")]},
             {"If-Match": f'"{directory["revision"]}"', "Idempotency-Key": str(uuid.uuid4())})
        return child

    def export(self, owner, client, destination):
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        client_id = destination / (client + "-id")
        key = destination / (client + "-key")
        private(client_id, client)
        if self.use_dev_issuer:
            info = self.dev_issuer_clients[client]
            private(key, Path(info["key_file"]).read_bytes())
            resource = info["resources"][0]
        else:
            registration = json.loads(self.issuer_clients.read_text())
            resource = registration.get("issuer", {}).get("clientResources", {}).get(client, self.issuer_resource)
            private(key, (self.issuer_root / "keys" / client).read_bytes())
        return {"issuer": self.urls["issuer"], "tokenEndpoint": self.urls["issuer"] + "/oauth2/token",
                "clientAssertionAudience": self.urls["issuer"], "resource": resource, "clientIdFile": str(client_id), "assertionKeyFile": str(key)}

    def spawn(self, binary, runtime, label):
        runtime_args = ["--runtime-config", str(runtime)]
        if binary not in ("coordinator", "breg"):
            runtime_args.append("serve")
        args, environment = [str(self.bin / binary), *runtime_args], self.env
        if binary == "messaging" and self.messaging_image:
            container = self.create_container("messaging-service", *self.messaging_image_options("messaging"), *runtime_args)
            binding = docker_binding(container_receipts(self.root, self.invocation))
            command, environment = verified_docker(binding, self.env)
            args = [*command, "start", "--attach", container]
        with open(self.root / "logs" / f"{label}.log", "wb") as log:
            worker = uuid.uuid4().hex
            launches = read_launches(self.root, self.invocation)
            launches["workers"].append(worker)
            write_launches(self.root, self.invocation, launches)
            try:
                child = subprocess.Popen(args, env=environment, stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=log, start_new_session=True)
            except OSError:
                # Popen reports a failed exec after reaping the child.
                launches["workers"].remove(worker)
                write_launches(self.root, self.invocation, launches)
                raise
            self.children[child] = worker
        return child

    def stop(self, child):
        launches = self.settled_launches()
        if self.children.get(child) not in launches["workers"]:
            raise RuntimeError("worker ownership is unconfirmed")
        try:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=25)
        except (OSError, subprocess.TimeoutExpired):
            raise RuntimeError("worker exit is unconfirmed") from None

    def ready(self, child, url, path="/ready"):
        for _ in range(300):
            if child.poll() is not None:
                raise RuntimeError("fixture service exited; inspect private logs")
            try:
                http("GET", url + path)
                return
            except (OSError, AssertionError):
                time.sleep(0.1)
        raise AssertionError("fixture service failed readiness")

    def producer_request(self, owner, method, url, body=None, headers=None):
        return http(method, url, self.token("coordinator-producer"), body, headers)

    def operator_request(self, owner, method, url, body=None, headers=None):
        return http(method, url, self.token("coordinator-operator"), body, headers)

    def reviewed_notice_input(self, owner, application):
        """Use the maintained Rust client and protocol digest for one current application."""
        report = self.token_file("application-reader")
        output = self.root / "reviewed-notice-inputs" / f"{application}.json"
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        result = self.run_tool([
            str(self.bin / "reviewed-notice-input"),
            "--breg-url", self.urls["breg"],
            "--record-id", application,
            "--token-file", report["headerFile"],
            "--output", output,
        ], env=self.env, capture_output=True, timeout=30)
        if result.returncode != 0:
            log = self.root / "logs" / "reviewed-notice-input.log"
            private(log, result.stderr)
            raise AssertionError(f"reviewed-notice input preparation failed; inspect private {log}")
        prepared = json.loads(output.read_text())
        assert set(prepared) == {"applicationId", "applicationRevision", "applicationDigest"}
        return prepared

    def start_proposal(self, owner, action_id, inputs):
        token = self.token("seed-client")
        metadata = http("GET", self.urls["breg"] + "/v1/registry?accessProfile=seeder", token)
        action = next(action for action in metadata["actions"] if action["id"] == action_id)
        assert action["execution"]["mode"] == "proposal"
        route = action["routes"]["start"]
        assert route["method"] == "POST"
        url = urllib.parse.urljoin(self.urls["breg"], route["path"]) + "?accessProfile=seeder"
        proposal = http("POST", url, token, {"input": inputs},
                        {"Idempotency-Key": str(uuid.uuid4())}, (200, 201))
        assert proposal["state"] == "draft" and proposal["actionId"] == action_id
        assert proposal["actionRevision"] == action["revision"]
        assert "application" not in proposal
        return proposal

    def proposal_transition(self, owner, proposal, operation, body=None):
        link = proposal["links"][operation]
        assert link["method"] == "POST" and link["operation"] == operation
        assert link["availability"]["available"]
        url = urllib.parse.urljoin(self.urls["breg"], link["path"]) + "?" + urllib.parse.urlencode({"accessProfile": link["accessProfile"]})
        return http("POST", url, self.token("seed-client"),
                    {} if body is None else body,
                    {"Idempotency-Key": str(uuid.uuid4()), "If-Match": link["ifMatch"]}, (200, 201))

    def read_proposal(self, owner, proposal):
        link = proposal["links"]["self"]
        assert link["method"] == "GET" and link["operation"] == "get"
        url = urllib.parse.urljoin(self.urls["breg"], link["path"]) + "?" + urllib.parse.urlencode({"accessProfile": link["accessProfile"]})
        return http("GET", url, self.token("seed-client"))

    def patch_application(self, owner, application, field, value):
        """Submit one genuine no-review Proposal and observe its exact application."""
        action, value_field = {
            "requestedAmount": ("correct-amount", "proposedAmount"),
            "noticeAllowed": ("correct-notice-permission", "proposedNoticeAllowed"),
        }[field]
        draft = self.start_proposal(owner, action, {"applicationId": application,
            value_field: value, "reason": "Exercise the reviewed-notice post-review guard"})
        submitted = self.proposal_transition(owner, draft, "submit")
        assert submitted["state"] == "submitted" and submitted["effectDigest"]
        binding = {key: submitted[key] for key in ("id", "actionId", "actionRevision", "submissionVersion", "effectDigest")}
        deadline = time.monotonic() + 30
        while True:
            current = self.read_proposal(owner, submitted)
            assert {key: current[key] for key in binding} == binding, "a successor cannot satisfy exact application observation"
            if current["state"] == "applied":
                assert current["application"]["submissionVersion"] == binding["submissionVersion"]
                assert current["application"]["effectDigest"] == binding["effectDigest"]
                break
            if current["state"] != "submitted" or time.monotonic() >= deadline:
                raise RuntimeError("the no-review mutation did not apply")
            time.sleep(0.1)
        return http("GET", self.urls["breg"] +
                    f"/v1/records/applications/{application}?accessProfile=seeder",
                    self.token("seed-client"))

    def start(self, owner, url, label, data, flow="deferred-appointment"):
        contract = self.producer_request(owner, "GET", url + "/v1/workflows/" + urllib.parse.quote(flow, safe=""))
        if contract["workflow"] != flow:
            raise AssertionError("the served workflow contract must match the selected workflow")
        body = {"workflow": flow, "workflowRevision": contract["workflowRevision"], "input": data}
        first = self.producer_request(owner, "POST", url + "/v1/runs", body, {"Idempotency-Key": label})
        repeat = self.producer_request(owner, "POST", url + "/v1/runs", body, {"Idempotency-Key": label})
        assert repeat["runId"] == first["runId"]
        return first["runId"]

    def inspect(self, owner, url, run):
        return self.operator_request(owner, "GET", url + f"/v1/runs/{run}/inspect")

    def drive(self, owner, url, run):
        deadline = time.monotonic() + 120
        reconciled = []
        while time.monotonic() < deadline:
            result = self.inspect(owner, url, run)
            private(self.root / "native-progress.json", result)
            if (result["run"]["state"] == "attention" and result["run"].get("uncertain")) or result["run"]["state"] == "uncertain":
                step = result["run"]["step"]
                self.operator_request(owner, "POST", url + f"/v1/runs/{run}/reconcile",
                    {"reasonCode": "response-lost"})
                reconciled.append(step)
            elif result["run"]["state"] != "running":
                return result, reconciled
            time.sleep(0.15)
        raise AssertionError("coordinator did not settle within fixture deadline")

    def cleanup(self, success):
        launches = self.settled_launches()
        if set(launches["workers"]) != set(self.children.values()):
            raise RuntimeError("worker ownership is unconfirmed")
        issuer = confirmed_issuer(launches)
        runs = confirmed_runs(launches)
        rstack_runs = runs.copy()
        if issuer is not None:
            if issuer.get("kind") == "rstack":
                if any(run["id"] == issuer.get("id") for run in runs):
                    raise RuntimeError("duplicate rstack run identity")
                rstack_runs.append(issuer)
            elif issuer.get("kind") == "thunderid":
                self.check_thunderid_receipt(issuer)
            else:
                raise RuntimeError("issuer ownership is unconfirmed")
        absent_runs = set()
        for receipt in rstack_runs:
            run_dir, lock_path, present = rstack_run_paths(self.root, self.invocation, receipt)
            if not present:
                confirm_rstack_exit(run_dir, lock_path, receipt)
                absent_runs.add(receipt["id"])
                if receipt is issuer and receipt.get("stopped") is not True:
                    receipt["stopped"] = True
                    write_launches(self.root, self.invocation, launches)
        self.check_containers(verify_only=True)
        for child in reversed(self.children):
            self.stop(child)

        def stop_run(run, *options):
            return self.ctl("rstack", "dev", "stop", run, *options, success=False)

        if issuer is not None:
            if issuer.get("kind") == "rstack":
                if issuer["id"] not in absent_runs:
                    stop_rstack_run(self.root, self.invocation, issuer, stop_run)
                    write_launches(self.root, self.invocation, launches)
            else:
                try:
                    self.check_thunderid_receipt(issuer)
                    self.issuer_command("stop", self.issuer_root)
                except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                    raise RuntimeError("ThunderID fixture exit is unconfirmed") from None
        for run in reversed(runs):
            stop_rstack_run(self.root, self.invocation, run, stop_run, clean=True,
                            expect_absent=run["id"] in absent_runs)
            write_launches(self.root, self.invocation, launches)
        for proxy in self.proxies:
            proxy.close()
        # The journey's own database holds nothing a diagnosis needs, so it is
        # removed whether or not the journey passed.
        self.check_containers()

    def check_containers(self, *, verify_only=False):
        failures = cleanup_containers(self.root, self.invocation, self.env, verify_only=verify_only)
        if failures:
            raise RuntimeError(f"owned cleanup failed for {', '.join(failures)}; inspect private logs in {self.root}")

    def check_thunderid_receipt(self, issuer):
        try:
            if owned_directory(self.issuer_root):
                receipt = read_owned_json(self.issuer_root / "fixture.json")
                if isinstance(receipt, dict) and issuer.get("id") and receipt.get("id") == issuer["id"]:
                    return
        except (OSError, ValueError, RuntimeError):
            raise RuntimeError("ThunderID fixture exit is unconfirmed") from None
        raise RuntimeError("ThunderID fixture exit is unconfirmed")

    def run(self):
        # Start the issuer owner before compiling the task-grant policy. Its
        # exact client subjects and audience are part of that policy binding.
        bootstrap = write_breg(self.root / "breg-schema-bootstrap", self.urls)
        self.ctl("bregctl", "check", bootstrap)
        bootstrap_report = self.start_breg(bootstrap)
        resource = bootstrap_report["resource"]
        agent = subject(self.token("task-agent"))
        exported = self.root / "breg-schema-export"
        self.ctl("bregctl", "generate", "schemas", bootstrap, "--output", exported)
        context = exported_context_schema(exported, "correct-email")
        policy_project = write_casework(self.root / "casework-policy-bootstrap", self.urls,
            resource, agent, context)
        self.ctl("caseworkctl", "provider", "pair", policy_project, "--provider-id", "applications",
            "--breg-package", bootstrap_report["package"],
            "--action-id", "correct-email", "--bregctl-bin", self.bin / "bregctl", "--apply")
        checked = self.ctl("caseworkctl", "check", policy_project)
        binding = next(item for item in checked["policyBindings"] if item["id"] == "external-review")
        # A separate disposable source borrows the same issuer and uses the
        # actual compiled consumer policy. The producer schema stays acyclic.
        owner = write_breg(self.root / "breg", self.urls, binding, borrower=True)
        self.ctl("bregctl", "check", owner)
        report = self.start_breg(owner)
        fixture = fixture_claims(self.token("seed-client"))
        audiences = fixture["aud"]
        if isinstance(audiences, str):
            audiences = [audiences]
        assert all(
            started["issuer"] == fixture["iss"] and [started["resource"]] == audiences
            for started in (bootstrap_report, report)
        ), "BReg runtime issuer and audience must match the shared fixture token"
        print("BReg and stock issuer ready through native dev tooling.", flush=True)
        casework = self.root / "casework"
        shutil.copytree(policy_project, casework)
        self.ctl("caseworkctl", "provider", "pair", casework, "--provider-id", "applications",
                 "--breg-package", report["package"], "--action-id", "correct-email",
                 "--bregctl-bin", self.bin / "bregctl", "--apply")
        checked = self.ctl("caseworkctl", "check", casework)
        assert next(item for item in checked["policyBindings"] if item["id"] == "external-review") == binding, "pairing cannot silently change the frozen review policy"
        self.casework_start(casework, bootstrap, resource)
        seed = self.token("seed-client")
        def create(collection, data):
            value = http("POST", self.urls["breg"] + f"/v1/records/{collection}?accessProfile=seeder", seed,
                         {"data":data}, {"Idempotency-Key":str(uuid.uuid4())}, (201,))
            return value["data"]["recordId"]
        application = create("applications", {
            "tenant": "tenant-a", "applicantName": "Amina Example",
            "benefitProgram": "housing-support", "requestedAmount": 1200,
            "email": "synthetic@example.invalid", "noticeAllowed": True,
            "appointmentAllowed": True,
        })
        draft = self.start_proposal(owner, "correct-email", {"applicationId": application,
            "proposedEmail": "updated@example.invalid", "reason": "Synthetic native review"})
        submitted = self.proposal_transition(owner, draft, "submit")
        assert submitted["state"] == "submitted" and submitted["effectDigest"]
        # BReg owns review submission. Casework only observes the exact source
        # binding through its paired, read-only context provider.
        human = self.token("staff")
        human_source = self.token("staff", resource)
        human_headers = {
            "Registry-Source-Profile": "reviewer",
            "Registry-Source-Authorization": "Bearer " + human_source,
        }
        deadline = time.monotonic() + 90
        while True:
            page = http("GET", self.urls["casework"] + "/v1/review-tasks?queue=review&limit=25&accessProfile=staff", human, headers=human_headers)
            private(self.root / "native-source-inbox-progress.json", page)
            item = next((row for row in page["items"] if row["state"] == "open" and row["subject"]["id"] == submitted["id"]), None)
            if item is not None:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("BReg's exact review submission never reached Casework")
            time.sleep(0.2)
        task_url = self.urls["casework"] + "/v1/review-tasks/" + item["taskId"]
        http("POST", task_url + "/claim?accessProfile=staff", human, headers={**human_headers,
                       "If-Match":f'"{item["revision"]}"', "Idempotency-Key":str(uuid.uuid4())})
        http("GET", task_url + "/task-templates?accessProfile=staff", human, headers=human_headers)
        def approve(template):
            current = http("GET", task_url + "?accessProfile=staff", human, headers=human_headers)
            return http("POST", task_url + "/task-grants?accessProfile=staff", human,
                        {"templateId":template,"templateVersion":"1"},
                        {**human_headers,"If-Match":f'"{current["revision"]}"',"Idempotency-Key":str(uuid.uuid4())})
        print("Casework source visibility and human task approval ready.", flush=True)
        messaging_url, messaging_runtime = self.deferred_appointment(bootstrap, resource, application, agent, approve,
            lambda: self.proposal_transition(owner, self.read_proposal(owner, submitted), "cancel"))
        self.reviewed_notice(bootstrap, resource, messaging_url, messaging_runtime)

    def authorization(self, exported, resource, scopes, **extra):
        return {"tokenEndpoint":exported["tokenEndpoint"], "clientAssertionAudience":exported["clientAssertionAudience"],
                "clientId":Path(exported["clientIdFile"]).read_text().strip(),
                "signingKeyRef":"secret:file/" + Path(exported["assertionKeyFile"]).name,
                "resource":resource,"scopes":scopes, **extra}

    def runtime(self, keys, connections):
        return {"apiVersion":"id.registrystack.org/formats/coordinator/runtime/v1","kind":"CoordinatorRuntimeConfig",
                "secretProviders":{"file":{"root":str(keys)},"environment":{}},
                "database":{"runtimeUrlRef":"secret:env/COORDINATOR_TEST_DATABASE_URL"},
                "namespace":"coordinator_" + uuid.uuid4().hex,"connections":connections}

    def isolated_database(self, variable, prefix):
        database = os.environ[variable]
        schema = prefix + uuid.uuid4().hex
        result = self.run_tool(["psql", "-X", "-v", "ON_ERROR_STOP=1", "-q"],
            input=f"CREATE SCHEMA {schema};\n".encode(), env=database_environment(database, self.env),
            capture_output=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError("disposable schema creation failed")
        parts = urllib.parse.urlsplit(database)
        query = urllib.parse.parse_qsl(parts.query) + [("options", "-csearch_path=" + schema)]
        return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))

    def scheduling_service(self, owner, resource, day):
        project = write_scheduling(self.root / "scheduling", day)
        self.ctl("schedulingctl", "check", project)
        package = self.root / "scheduling-package"
        self.ctl("schedulingctl", "package", project, "--output", package)
        secrets = self.root / "scheduling-secrets"
        status = self.export(owner, "scheduling-status", secrets)
        private(secrets / "database", self.isolated_database("COORDINATOR_MESSAGING_TEST_DATABASE_URL", "coordinator_scheduling_"))
        private(secrets / "audit-key", uuid.uuid4().hex + uuid.uuid4().hex)
        private(secrets / "jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        port, = free_ports(1)
        url = f"http://127.0.0.1:{port}"
        runtime = self.root / "scheduling-runtime.yaml"
        private(runtime, {
            "apiVersion": "id.registrystack.org/formats/scheduling/runtime/v1alpha1", "kind": "SchedulingRuntimeConfig",
            "identity": {"databaseId": "coordinator-scheduling"}, "package": {"root": str(package)},
            "listener": {"bind": f"127.0.0.1:{port}", "tlsTermination": "development-loopback"},
            "secretProviders": {"file": {"root": str(secrets)}},
            "database": {"runtimeUrlRef": "secret:file/database", "migrationUrlRef": "secret:file/database", "transport": "loopback-plaintext"},
            "authentication": {"oidc": {"readsScope": "scheduling:read", "issuers": {"main": {
                "issuer": self.urls["issuer"], "audience": SCHEDULING_RESOURCE,
                "scopeClaim": "scope", "allowedClients": ["task-agent", "scheduling-reader"],
                "assertionIssuers": {"task-agent": [AUTHORITY]},
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"}}}}},
            "taskGrantStatus": [{"sourceIssuer": AUTHORITY, "baseUrl": self.urls["casework"],
                "tokenEndpoint": status["tokenEndpoint"], "clientAssertionAudience": status["clientAssertionAudience"],
                "clientId": Path(status["clientIdFile"]).read_text().strip(),
                "privateKeyRef": "secret:file/" + Path(status["assertionKeyFile"]).name, "statusResource": CASEWORK_RESOURCE}],
            "audit": {"destination": "file", "path": str(self.root / "audit/scheduling.ndjson"), "hashKeyRef": "secret:file/audit-key", "retentionDays": 90},
            "retention": {"receiptRetentionDays": 7},
        })
        self.ctl("schedulingctl", "apply", "--runtime-config", runtime)
        self.ctl("schedulingctl", "records", "apply", "--runtime-config", runtime,
                 project / "records.yaml")
        child = self.spawn("scheduling", runtime, "scheduling")
        self.ready(child, url, "/ready")
        return url, runtime

    def coordinator_deployment(self, owner, resource, agent, scheduling_url, messaging_url):
        keys = self.root / "coordinator-secrets"
        reader = self.export(owner, "application-reader", keys)
        catalogue = self.export(owner, "scheduling-reader", keys)
        booking = self.export(owner, "task-agent", keys)
        sender = self.export(owner, "case-system", keys)
        task = {"baseUrl": self.urls["casework"], "issuer": AUTHORITY, "subject": agent,
            "exchangeAudience": self.urls["issuer"], "bootstrapResource": CASEWORK_RESOURCE}
        return self.coordinator_service(owner, "deferred-appointment", keys, {
            "applications": {"type": "breg", "baseUrl": self.urls["breg"], "profile": "follow-up-reader",
                "authorization": self.authorization(reader, resource, ["records:get"])},
            "catalogue": {"type": "scheduling", "baseUrl": scheduling_url,
                "authorization": self.authorization(catalogue, SCHEDULING_RESOURCE, ["scheduling:read"])},
            "bookings": {"type": "scheduling", "baseUrl": scheduling_url,
                "authorization": self.authorization(booking, SCHEDULING_RESOURCE, ["scheduling:read", "scheduling:commit"], taskAuthority=task),
                "observationAuthorization": self.authorization(booking, SCHEDULING_RESOURCE, ["scheduling:read"])},
            "notices": {"type": "messaging", "baseUrl": messaging_url,
                "authorization": self.authorization(sender, sender["resource"], ["messaging:send"])},
        }, free_ports(1)[0], "coordinator-before-wait")

    def coordinator_service(self, owner, flow, keys, connections, port, label, additional_projects=(), primary_project=None):
        """Package maintained example flows, apply them with a split role, and serve them."""
        projects = [(flow, primary_project or REPO / "products/coordinator/examples" / flow), *additional_projects]
        workflows = {}
        for flow_id, project in projects:
            if flow_id.startswith("reviewed-notice"):
                bound_project = self.root / ("bound-" + flow_id)
                shutil.copytree(project, bound_project)
                bind_review_policy(bound_project, self.review_policy_binding)
                project = bound_project
            package = self.root / f"coordinator-{flow_id}-package"
            packaged = self.ctl("coordinatorctl", "package", project, "--output", package)
            workflows[flow_id] = {
                "package": {"root": str(package), "expectedDigest": packaged["packageDigest"]},
                "startingProfiles": ["coordinator-producer"],
                "operatorProfiles": ["coordinator-operator"],
                "recoveryProfiles": ["coordinator-operator"],
            }
        database = os.environ["COORDINATOR_TEST_DATABASE_URL"]
        role = "coordinator_native_" + uuid.uuid4().hex[:16]
        password = uuid.uuid4().hex + uuid.uuid4().hex
        # The owned disposable role is created through stdin, with no credential
        # in argv or a captured SQL echo. It cannot migrate or activate.
        environment = database_environment(database, self.env)
        environment["PGOPTIONS"] = PASSWORD_SETUP_PGOPTIONS
        result = self.run_tool(["psql", "-X", "-v", "ON_ERROR_STOP=1", "-q"],
            input=f"CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}';\n".encode(),
            env=environment, capture_output=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError("owned split Coordinator role creation failed; check disposable database privileges and connectivity")
        parts = urllib.parse.urlsplit(database)
        host = parts.hostname
        if ":" in host:
            host = "[" + host + "]"
        runtime_url = urllib.parse.urlunsplit(parts._replace(netloc=f"{role}:{password}@{host}:{parts.port or 5432}"))
        private(keys / "runtime-database", runtime_url)
        private(keys / "migration-database", database)
        private(keys / "jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        for key_name in ["state-key", "admission-key", "audit-key"]:
            value = b"\0" + os.urandom(31) if key_name == "state-key" else os.urandom(32)
            private(keys / key_name, value)
        config = self.runtime(keys, connections)
        config["database"] = {"runtimeUrlRef": "secret:file/runtime-database", "migrationUrlRef": "secret:file/migration-database", "transport": "loopback-plaintext"}
        config["deployment"] = {
            "databaseId": "coordinator-native-" + uuid.uuid4().hex,
            "runtimeRole": role,
            "operatorProfiles": ["coordinator-operator"],
            "recoveryProfiles": ["coordinator-operator"],
            "workflows": workflows,
            "listener": {"bind": f"127.0.0.1:{port}", "tlsTermination": "loopback-plaintext"},
            "authentication": {"issuers": {"main": {
                "issuer": self.urls["issuer"], "audience": COORDINATOR_RESOURCE, "scopeClaim": "scope",
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
                "allowedClients": "from-access-profiles"}},
                # Admission accepts only each client's own service subject.
                "accessProfiles": {
                    "coordinator-producer": {
                        "actsAs": "requester",
                        "requesterClients": ["coordinator-producer"],
                        "subjects": [subject(self.token("coordinator-producer"))],
                        "requiredScopes": ["coordinator:start"],
                    },
                    "coordinator-operator": {
                        "actsAs": "operator",
                        "requesterClients": ["coordinator-operator"],
                        "subjects": [subject(self.token("coordinator-operator"))],
                        "requiredScopes": ["coordinator:operate"],
                    },
                }},
            "auditFile": str(self.root / f"audit/coordinator-{flow}.ndjson"), "auditKeyRef": "secret:file/audit-key",
            "activeStateKey": 1, "stateKeys": {"1": {"keyRef": "secret:file/state-key"}}, "admissionKeyRef": "secret:file/admission-key",
        }
        runtime = self.root / f"coordinator-{flow}-runtime.yaml"
        private(runtime, config)
        self.ctl("coordinatorctl", "--runtime-config", runtime, "plan")
        applied = self.ctl("coordinatorctl", "--runtime-config", runtime, "apply")
        assert applied["activation"]["roleMode"] == "split", "serving role must not migrate or activate"
        assert [(item["workflow"], item["change"]) for item in applied["workflows"]] == sorted(
            (flow_id, "install") for flow_id, _ in projects)
        url = f"http://127.0.0.1:{port}"
        child = self.spawn("coordinator", runtime, label)
        self.ready(child, url)
        return runtime, url, child

    def deferred_appointment(self, owner, resource, application, agent, approve, revoke_source):
        day = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).date().isoformat()
        messaging_url, messaging_runtime = self.messaging_service(owner)
        scheduling_url, _ = self.scheduling_service(owner, resource, day)
        booking_proxy = LostResponseProxy(scheduling_url, "/v1/appointments")
        message_proxy = LostResponseProxy(messaging_url, "/v1/messages")
        self.proxies.extend([booking_proxy, message_proxy])
        runtime, url, worker = self.coordinator_deployment(owner, resource, agent, booking_proxy.url, message_proxy.url)
        expired_grant = approve("book-appointment-expiry-control")
        assert expired_grant["authorizationMode"] == "deferred"
        grant = approve("book-appointment")
        assert grant["authorizationMode"] == "deferred"
        if self.authority_preflight:
            # This real authority preflight diagnoses the fixture without allowing
            # Coordinator to consume an assertion or bearer supplied by its caller.
            bootstrap = self.token("task-agent")
            assertion = http("POST", self.urls["casework"] + f'/v1/task-grants/{grant["id"]}/assertion', bootstrap)
            encoded = assertion["assertion"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
            metadata = {key: claims.get(key) for key in ("iss", "sub", "aud", "scope", "registry_grant_id", "registry_grant_client", "registry_grant_resource", "registry_grant_exp")}
            private(self.root / "native-grant-preflight.json", metadata)
            assert claims["iss"] == AUTHORITY and claims["sub"] == agent and claims["aud"] == self.urls["issuer"]
            assert claims["registry_grant_id"] == grant["id"] and claims["registry_grant_exp"] == grant["expiresAt"]
            assert claims["registry_grant_client"] == "task-agent" and claims["registry_grant_resource"] == SCHEDULING_RESOURCE
            assert set(claims["scope"].split()) == {"scheduling:read", "scheduling:commit"}
            del bootstrap, assertion, claims
        approved_at = time.monotonic()
        due = stamp(self.wait_seconds)
        data = {"applicationId": application, "bookAfter": due, "searchStart": day + "T09:00:00Z",
            "searchEnd": day + "T17:00:00Z", "grant": {"id": grant["id"], "expiresAt": grant["expiresAt"]}}
        run = self.start(owner, url, "native-deferred-appointment", data)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            waiting = self.inspect(owner, url, run)
            if waiting["run"]["step"] == "due" and waiting["run"].get("nextDueAt"):
                break
            assert waiting["run"]["state"] == "running", "workflow failed before its persisted wait"
            time.sleep(0.1)
        else:
            raise AssertionError("workflow never persisted its wait")
        private(self.root / "persisted-wait.json", waiting)
        self.stop(worker)
        print(f"Coordinator persisted its wait and stopped. Waiting {self.wait_seconds}s before restart.", flush=True)
        until = dt.datetime.fromisoformat(due).timestamp()
        while time.time() < until:
            time.sleep(min(30, until - time.time()))
            print(f"Durable wait elapsed: {int(time.monotonic() - approved_at)}s.", flush=True)
        worker = self.spawn("coordinator", runtime, "coordinator-after-wait")
        self.ready(worker, url)
        result, reconciled = self.drive(owner, url, run)
        private(self.root / "native-outcome.json", result)
        private(self.root / "native-commit-observations.json", {"booking": booking_proxy.commands, "messaging": message_proxy.commands})
        assert result["run"]["outcome"] == "appointment-and-message-accepted", "deferred native flow did not complete"
        assert booking_proxy.lost and message_proxy.lost, "both committed responses must be lost deliberately"
        assert set(reconciled) == {"book", "notify"}, "read-only original receipt recovery must settle both effects"
        assert len({item["key"] for item in booking_proxy.commands}) == 1
        assert len({item["bodyHash"] for item in booking_proxy.commands}) == 1
        assert len({item["key"] for item in message_proxy.commands}) == 1
        assert len({item["bodyHash"] for item in message_proxy.commands}) == 1
        assert len(booking_proxy.commands) == len(message_proxy.commands) == 1, "receipt recovery must not resubmit effects"
        command = booking_proxy.commands[0]
        assert command["grantId"] == grant["id"] and command["grantExpiresAt"] == grant["expiresAt"]
        assert command["subject"] == agent and command["issuer"] == self.urls["issuer"]
        assert command["clientId"] == "task-agent" and command["audience"] == SCHEDULING_RESOURCE
        assert set(command["scopes"]) == {"scheduling:read", "scheduling:commit"}
        assert command["boundsHash"] == hashlib.sha256(json.dumps(grant["bounds"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert command["issuedAt"] >= dt.datetime.fromisoformat(due).timestamp() - 1, "booking credential must be issued after restart"
        assert command["issuedAt"] < command["accessTokenExpiresAt"] <= grant["expiresAt"], "fresh credentials cannot extend the original approval"
        approval_refusals = self.approval_refusals(owner, url, data, grant, expired_grant,
                                                  booking_proxy, message_proxy)
        messages = self.ctl("messagingctl", "messages", "list", "--runtime-config", messaging_runtime)
        assert len(messages["messages"]) == 1
        assert messages["messages"][0]["id"] == result["run"]["output"]["messageId"]
        connection = self.root / "scheduling-observation.json"
        agent_keys = self.root / "scheduling-observation-secrets"
        exported_agent = self.export(owner, "task-agent", agent_keys)
        private(connection, {"apiVersion": "id.registrystack.org/formats/platform/task-connection/v1alpha1",
            "kind": "PlatformTaskConnection", "caseworkUrl": self.urls["casework"],
            "tokenEndpoint": self.urls["issuer"] + "/oauth2/token", "clientAssertionAudience": self.urls["issuer"],
            "bootstrapResource": CASEWORK_RESOURCE,
            "secretProviders": {"file": {"root": str(agent_keys.resolve())}},
            "clients": {"task-agent": {"assertionKeyRef": "secret:file/" + Path(exported_agent["assertionKeyFile"]).name,
                "resource": SCHEDULING_RESOURCE, "scopes": ["scheduling:read", "scheduling:commit"]}}})
        # Native grant tooling acquires a fresh exact grant for authoritative
        # caller-owned listing, independently of Coordinator's local outcome.
        header = self.issuer_command("grant", self.issuer_root, connection, "task-agent", grant["id"])
        token_lines = Path(header).read_text().splitlines()
        token = next(line.removeprefix("Authorization: Bearer ") for line in token_lines if line.startswith("Authorization: Bearer "))
        appointments = http("GET", scheduling_url + "/v1/appointments?" + urllib.parse.urlencode({
            "externalReferenceProduct": "breg", "externalReferenceRecordType": "applications",
            "externalReferenceIdentifier": application}), token)
        assert len(appointments["items"]) == 1
        assert appointments["items"][0]["appointmentId"] == result["run"]["output"]["appointmentId"]
        # The same still-unexpired approval loses authority when its exact
        # source Proposal ceases to be reviewable. Recheck through real
        # Casework status before any additional Scheduling command.
        revoke_source()
        mutations = (len(booking_proxy.commands), len(message_proxy.commands))
        refused_run = self.start(owner, url, "native-current-source-no-longer-reviewable", {**data, "bookAfter": stamp(-1)})
        refused, reconciled_again = self.drive(owner, url, refused_run)
        assert refused["run"]["state"] == "failed" and refused["run"]["failureCode"] == "credential-refused"
        assert not reconciled_again and (len(booking_proxy.commands), len(message_proxy.commands)) == mutations
        approval_refusals.append({"control": "current-source-no-longer-reviewable", "state": "failed",
            "failureCode": "credential-refused", "additionalProductMutations": 0})
        private(self.root / "native-approval-refusals.json", approval_refusals)
        elapsed = int(time.monotonic() - approved_at)
        proof = {"proofBoundary": "native_postgres_and_services" if self.wait_seconds >= 901 else "short_smoke_only",
            "actualApprovalElapsedSeconds": elapsed, "configuredWaitSeconds": self.wait_seconds, "authorityPreflight": self.authority_preflight,
            "workerRestart": True, "freshBookingIssuedAt": command["issuedAt"], "originalGrantDeadline": grant["expiresAt"],
            "freshBookingExpiresAt": command["accessTokenExpiresAt"], "approvalRefusals": approval_refusals,
            "bookingAuthority": {key: command[key] for key in ("issuer", "subject", "clientId", "audience", "scopes", "boundsHash")},
            "appointments": len(appointments["items"]), "acceptedMessages": len(messages["messages"]),
            "bookingResponseLost": True, "messageResponseLost": True, "readOnlyReconciliations": reconciled,
            "run": result["run"], "deliveryProven": False,
            "startedAt": self.started_at, "completedAt": stamp(),
            "sourceDigestAtStart": self.source_at_start, "sourceDigestAtEnd": source_digest(),
            "binarySha256": self.binary_digests, "librarySha256": self.library_digests, "buildProvenance": self.build_provenance,
            "runtimeSha256": {str(path.relative_to(self.root)): file_digest(path)
                for path in self.root.rglob("*runtime*") if path.is_file() and path.suffix in (".json", ".yaml")},
            "reviewRequiredAfterSourceChanges": True}
        private(self.root / "native-deferred-proof.json", proof)
        print("Deferred appointment and accepted notice recovered original receipts after response loss.", flush=True)
        return messaging_url, messaging_runtime

    def approval_refusals(self, owner, url, positive_input, grant, expired_grant,
                         booking_proxy, message_proxy):
        # These are actual Casework approvals and native Coordinator requests.
        # The short-lived approval is distinct from the positive journey's grant.
        while time.time() <= expired_grant["expiresAt"]:
            time.sleep(0.1)
        controls = [
            ("expired-original-approval", {"id": expired_grant["id"], "expiresAt": expired_grant["expiresAt"]}),
            ("unknown-approval", {"id": str(uuid.uuid4()), "expiresAt": grant["expiresAt"]}),
            ("mismatched-original-deadline", {"id": grant["id"], "expiresAt": grant["expiresAt"] + 1}),
        ]
        before = (len(booking_proxy.commands), len(message_proxy.commands))
        results = []
        for label, reference in controls:
            data = {**positive_input, "bookAfter": stamp(-1), "grant": reference}
            run = self.start(owner, url, label, data)
            outcome, reconciled = self.drive(owner, url, run)
            assert outcome["run"]["state"] == "failed", "invalid approval must definitely refuse"
            assert outcome["run"]["step"] == "book"
            assert outcome["run"]["failureCode"] == "credential-refused"
            assert not outcome["run"].get("uncertain") and not reconciled
            assert (len(booking_proxy.commands), len(message_proxy.commands)) == before, "invalid approval cannot reach an effect"
            results.append({"control": label, "grantId": reference["id"],
                "suppliedApprovalDeadline": reference["expiresAt"],
                "originalApprovalDeadline": expired_grant["expiresAt"] if label == "expired-original-approval" else grant["expiresAt"],
                "state": outcome["run"]["state"], "step": outcome["run"]["step"],
                "failureCode": outcome["run"]["failureCode"], "additionalProductMutations": 0,
                "reconciliations": reconciled})
        private(self.root / "native-approval-refusals.json", results)
        print("Expired, unknown, and mismatched approvals refused without product effects.", flush=True)
        return results

    def docker(self, *args, stdin=None, redact=None, create_cidfile=None):
        """Run one Docker command, keeping its output with any credential redacted."""
        self.log_index += 1
        binding = docker_binding(container_receipts(self.root, self.invocation))
        command, environment = verified_docker(binding, self.env)
        launch = create_cidfile.parent if create_cidfile is not None else None
        receipt = container_create_receipt(self.invocation, launch, binding) if launch is not None else None
        result = self.run_tool([*command, *map(str, args)], input=stdin, env=environment,
                               capture_output=True, timeout=120)
        output = result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
        if redact:
            secrets_to_redact = (redact,) if isinstance(redact, str) else redact
            for secret in secrets_to_redact:
                if secret:
                    output = output.replace(secret, "<redacted>")
        log = self.root / "logs" / f"command-{self.log_index:03d}.txt"
        private(log, output)
        if result.returncode != 0:
            if launch is not None:
                # The engine must still prove absence before cleanup can proceed.
                try:
                    create_cidfile.lstat()
                except FileNotFoundError:
                    if container_create_receipt(self.invocation, launch, binding) == receipt:
                        verified_docker(binding, self.env)
                        durable_json(launch / "create-failed", receipt)
            raise RuntimeError(f"docker {args[0]} failed; inspect private {log}")
        return result.stdout

    def docker_password_setup(self, container, statements, *, redact):
        self.docker("exec", "--env", f"PGOPTIONS={PASSWORD_SETUP_PGOPTIONS}", "-i", container,
                    "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
                    stdin=statements.encode(), redact=redact)

    def pin_docker(self):
        receipts = container_receipts(self.root, self.invocation)
        engine = receipts / "engine"
        wrapper = self.bin / "docker"
        if not owned_directory(receipts) or not owned_directory(self.bin):
            raise RuntimeError("missing or invalid Docker ownership directory")
        if not engine.exists() and not engine.is_symlink():
            if any(receipts.iterdir()) or wrapper.exists() or wrapper.is_symlink():
                raise RuntimeError("missing Docker engine ownership receipt")
            durable_json(engine, discover_docker(self.env))
        return delegated_docker_environment(self.root, self.invocation, self.env)

    def docker_launch_options(self):
        self.pin_docker()
        return ["--pull", self.pull_policy, "--label", "org.registrystack.journey=coordinator-real-services",
                "--label", f"{DOCKER_INVOCATION_LABEL}={self.invocation}"]

    def messaging_image_options(self, tool):
        return ["--platform", "linux/amd64", "--network", "host",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--mount", f"type=bind,source={self.root},target={self.root}",
                "--env", "REGISTRY_STACK_POSTURE=development",
                "--entrypoint", "/usr/local/bin/" + tool, self.messaging_image]

    def create_container(self, name, *options):
        launch_options = self.docker_launch_options()
        cidfile = container_launch(container_receipts(self.root, self.invocation), name)
        output = self.docker("create", "--name", container_name(self.invocation, name),
                             *launch_options, "--cidfile", cidfile, *options, create_cidfile=cidfile)
        container = cidfile.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container) or output.strip() != container.encode():
            raise RuntimeError("Docker did not record an exact container identity")
        return container

    def tls_database(self, name, *, superuser=False):
        """Own one TLS PostgreSQL database for a runtime that refuses plaintext.

        Returns its URL, the root certificate that signed its server
        certificate, and its immutable container ID.
        """
        tls = self.root / f"{name}-tls"
        tls.mkdir(mode=0o700)
        private(tls / "openssl.cnf", DATABASE_TLS)
        def openssl(*args):
            result = self.run_tool(["openssl", *map(str, args)], env=self.env, capture_output=True, timeout=30)
            if result.returncode != 0:
                raise RuntimeError(f"openssl {args[0]} failed for the journey database certificate")
        for key in ("root.key", "server.key"):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", tls / key)
        openssl("req", "-new", "-x509", "-key", tls / "root.key", "-out", tls / "root.pem", "-days", "2",
                "-config", tls / "openssl.cnf", "-extensions", "root", "-subj", "/CN=Coordinator journey database root")
        openssl("req", "-new", "-key", tls / "server.key", "-out", tls / "server.csr",
                "-config", tls / "openssl.cnf", "-subj", "/CN=localhost")
        openssl("x509", "-req", "-in", tls / "server.csr", "-CA", tls / "root.pem", "-CAkey", tls / "root.key",
                "-set_serial", "0x" + secrets.token_hex(16), "-days", "2",
                "-extfile", tls / "openssl.cnf", "-extensions", "server", "-out", tls / "server.pem")
        port, = free_ports(1, published=True)
        postgres_password = secrets.token_hex(32)
        private(tls / "postgres.env", "POSTGRES_USER=postgres\nPOSTGRES_PASSWORD="
                + postgres_password + "\nPOSTGRES_DB=postgres\n")
        container = self.create_container(
            name, "--publish", f"127.0.0.1:{port}:5432", "--env-file", tls / "postgres.env", POSTGRES_IMAGE,
        )
        for source in ("server.pem", "server.key"):
            self.docker("cp", tls / source, f"{container}:/tmp/journey-{source}")
        self.docker("start", container)
        deadline = time.monotonic() + 60
        binding = docker_binding(container_receipts(self.root, self.invocation))
        while True:
            command, environment = verified_docker(binding, self.env)
            result = self.run_tool([*command, "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                   env=environment, capture_output=True, timeout=30)
            if result.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("the journey database did not become ready")
            time.sleep(0.5)
        self.docker("exec", "--user", "root", container, "chown", "postgres:postgres",
                    "/tmp/journey-server.pem", "/tmp/journey-server.key")
        self.docker("exec", "--user", "root", container, "chmod", "600", "/tmp/journey-server.key")
        role = "casework_review"
        password = secrets.token_hex(32)
        # The superuser works over the container's local socket. The role's
        # password reaches psql through stdin only. The setup connection limits
        # server statement logging, and the command log redacts the password.
        statements = ("ALTER SYSTEM SET ssl = 'on';\n"
                      "ALTER SYSTEM SET ssl_cert_file = '/tmp/journey-server.pem';\n"
                      "ALTER SYSTEM SET ssl_key_file = '/tmp/journey-server.key';\n"
                      "SELECT pg_reload_conf();\n"
                      f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}';\n"
                      f"CREATE DATABASE casework OWNER {role};\n")
        self.docker_password_setup(container, statements, redact=password)
        deadline = time.monotonic() + 30
        while self.docker("exec", container, "psql", "-X", "-A", "-t", "-U", "postgres", "-c", "SHOW ssl").strip() != b"on":
            if time.monotonic() >= deadline:
                raise RuntimeError("the journey database did not enable TLS")
            time.sleep(0.2)
        username, credential = ("postgres", postgres_password) if superuser else (role, password)
        return (f"postgresql://{username}:{credential}@127.0.0.1:{port}/casework",
                (tls / "root.pem").read_text(), container)

    def mailpit(self):
        """Start the pinned local SMTP sink and return its SMTP port and API."""
        smtp_port, api_port = free_ports(2, published=True)
        container = self.create_container("mailpit", "--publish", f"127.0.0.1:{smtp_port}:1025",
                                          "--publish", f"127.0.0.1:{api_port}:8025", MAILPIT_IMAGE)
        self.docker("start", container)
        api = f"http://127.0.0.1:{api_port}"
        deadline = time.monotonic() + 60
        while True:
            try:
                with urllib.request.urlopen(api + "/readyz", timeout=1) as response:
                    if response.status == 200:
                        break
            except (OSError, urllib.error.URLError):
                # Connection failures are expected while the owned container starts.
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("Mailpit did not become ready")
            time.sleep(0.2)
        return smtp_port, api

    def mailpit_messages(self):
        if not self.mailpit_url:
            raise RuntimeError("Mailpit must be started before its mailbox is read")
        with urllib.request.urlopen(self.mailpit_url + "/api/v1/messages", timeout=10) as response:
            return json.load(response)["messages"]

    def review_casework(self, owner, resource, port, completion_url, keys):
        """Serve a Casework whose review producer's completions reach the Coordinator."""
        project = write_review_casework(self.root / "review-casework", self.urls)
        checked = self.ctl("caseworkctl", "check", project)
        self.review_policy_binding = next(binding for binding in checked["policyBindings"] if binding["id"] == "application-review")
        package = self.root / "review-casework-package"
        self.ctl("caseworkctl", "package", project, "--output", package)
        database, root_certificate, _ = self.tls_database("review-casework-database")
        private(keys / "casework-database", database)
        private(keys / "casework-database-root.pem", root_certificate)
        private(keys / "casework-audit-key", secrets.token_hex(32))
        private(keys / "casework-jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        url = f"http://127.0.0.1:{port}"
        runtime = self.root / "review-casework-runtime.yaml"
        private(runtime, {
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1", "kind": "CaseworkRuntimeConfig",
            "identity": {"databaseId": "coordinator-review-casework"}, "package": {"root": str(package)},
            "listener": {"bind": f"127.0.0.1:{port}", "tlsTermination": "development-loopback",
                         "networkExposure": "private-address"},
            "secretProviders": {"file": {"root": str(keys)}},
            "database": {"runtimeUrlRef": "secret:file/casework-database", "migrationUrlRef": "secret:file/casework-database",
                         "caBundleRef": "secret:file/casework-database-root.pem"},
            "authentication": {"oidc": {"issuers": {"main": {"issuer": self.urls["issuer"], "audience": resource,
                "allowedClients": ["review-producer", "staff", "administrator"],
                "jwksSource": {"type": "static", "documentRef": "secret:file/casework-jwks"}}}}},
            "audit": {"path": str(self.root / "audit/review-casework.ndjson"), "hashKeyRef": "secret:file/casework-audit-key", "retentionDays": 90},
            "contextProviders": {},
            "destinations": {"hooks": {"coordinator": {
                "url": completion_url, "hmacSha256KeyRef": REVIEW_COMPLETION_KEY_REF,
                "attemptTimeoutMilliseconds": 5000, "maximumAttempts": 10}}},
        })
        self.ctl("caseworkctl", "apply", "--runtime-config", runtime)
        child = self.spawn("casework", runtime, "review-casework")
        self.ready(child, url)
        administrator = self.token("administrator")
        directory = http("GET", url + "/v1/directory?accessProfile=administrator", administrator)
        http("POST", url + "/v1/directory/bootstrap?accessProfile=administrator", administrator,
             {"teamId": "reviewers", "queueId": "applications", "supervisors": [],
              "staff": [{"issuer": self.urls["issuer"], "subject": CASEWORK_PRINCIPALS["staff"]}]},
             {"If-Match": f'"{directory["revision"]}"', "Idempotency-Key": str(uuid.uuid4())})
        return url

    def reviewed_notice(self, owner, resource, messaging_url, messaging_runtime):
        """Run the reviewed BReg to Casework to BReg to Messaging journey.

        The fallback result read is 900 seconds away, so a run that settles
        within the fixture deadline was woken by Casework's completion event.
        """
        coordinator_port, casework_port = free_ports(2)
        keys = self.root / "coordinator-review-secrets"
        completion_key = secrets.token_hex(32).encode("ascii")
        private(keys / "reviewed-notice-completion-key", completion_key)
        receiver = f"http://127.0.0.1:{coordinator_port}/v1/review-completions"
        casework_url = self.review_casework(owner, CASEWORK_RESOURCE, casework_port, receiver, keys)
        reviewer = self.export(owner, "review-producer", keys)
        assert reviewer["resource"] == CASEWORK_RESOURCE, "the review producer must request the Casework audience"
        reader = self.export(owner, "application-reader", keys)
        sender = self.export(owner, "case-system", keys)
        production_project = REPO / "products/coordinator/examples/reviewed-notice"
        short_timeout_project = self.root / "reviewed-notice-short-timeout"
        short_review_project(production_project, short_timeout_project, 2)
        runtime, url, worker = self.coordinator_service(owner, "reviewed-notice", keys, {
            "applications": {"type": "breg", "baseUrl": self.urls["breg"],
                "profile": "follow-up-reader",
                "authorization": self.authorization(reader, resource, ["records:get"])},
            "review": {"type": "casework-review-producer", "baseUrl": casework_url, "profile": "coordinator-producer",
                "producer": "coordinator", "authorization": self.authorization(reviewer, CASEWORK_RESOURCE, ["casework:review"]),
                "completion": {"recipientBinding": "coordinator-v1", "hmacSha256KeyRef": "secret:file/reviewed-notice-completion-key"},
                "resultCheckSeconds": 900},
            "notices": {"type": "messaging", "baseUrl": messaging_url,
                "authorization": self.authorization(sender, sender["resource"], ["messaging:send"])},
        }, coordinator_port, "coordinator-reviewed-notice",
            [("reviewed-notice-short-timeout", short_timeout_project)])
        sent_before = {item["id"] for item in self.ctl("messagingctl", "messages", "list", "--runtime-config", messaging_runtime)["messages"]}
        mailbox_before = {item["ID"] for item in self.mailpit_messages()}

        seed = self.token("seed-client")
        def create_application(label):
            response = http("POST", self.urls["breg"] + "/v1/records/applications?accessProfile=seeder", seed, {
                "data": {"tenant": "tenant-a", "applicantName": f"{label.title()} Applicant",
                    "benefitProgram": "housing-support", "requestedAmount": 1200,
                    "email": f"{label}@example.invalid", "noticeAllowed": True,
                    "appointmentAllowed": True}},
                {"Idempotency-Key": str(uuid.uuid4())}, (201,))
            return response["data"]["recordId"]

        runs = {}
        for outcome in ("approve", "reject", "changed", "permission-gone", "operator-cancel"):
            application = create_application(outcome)
            data = self.reviewed_notice_input(owner, application)
            runs[outcome] = (application, self.start(
                owner, url, "native-reviewed-notice-" + outcome, data, "reviewed-notice"))
        deadline = time.monotonic() + 60
        for _, run in runs.values():
            while (status := self.inspect(owner, url, run)["run"])["step"] != "await-review":
                assert status["state"] == "running", f"a reviewed-notice run stopped before its wait ({status['failureCode']})"
                if time.monotonic() >= deadline:
                    raise RuntimeError("a reviewed-notice run never reached its wait")
                time.sleep(0.2)
            assert status["state"] == "running"
        print("Reviewed-notice runs submitted current BReg applications and wait for review.", flush=True)

        # The test-owned copy shortens only this one wait. The maintained
        # package above retains the production fourteen-day deadline.
        timeout_application = create_application("timeout")
        timeout_data = self.reviewed_notice_input(owner, timeout_application)
        timeout_run = self.start(owner, url, "native-reviewed-notice-timeout",
                                 timeout_data, "reviewed-notice-short-timeout")
        deadline = time.monotonic() + 30
        while (timeout_status := self.inspect(owner, url, timeout_run)["run"])["step"] != "await-review":
            assert timeout_status["state"] == "running"
            if time.monotonic() >= deadline:
                raise RuntimeError("the short-timeout run never reached its review wait")
            time.sleep(0.05)
        timeout_started = time.monotonic()
        timeout_status, _ = self.drive(owner, url, timeout_run)
        timeout_elapsed = time.monotonic() - timeout_started
        assert timeout_status["run"]["outcome"] == "review-timeout-withdrawn"
        assert timeout_elapsed >= 1.5, "the short-timeout package did not wait on the actual clock"
        runs["timeout"] = (timeout_application, timeout_run)

        # Current BReg state changes after the reviewed snapshot. Approval must
        # reread it and suppress both notices.
        self.patch_application(owner, runs["changed"][0], "requestedAmount", 1400)
        self.patch_application(owner, runs["permission-gone"][0], "noticeAllowed", False)

        # Operator cancellation owns a separate withdrawal route. Once it
        # settles, Casework must not retain an open review for that run.
        operator_run = runs["operator-cancel"][1]
        self.operator_request(owner, "POST", url + f"/v1/runs/{operator_run}/cancel",
                              {"reasonCode": "request-withdrawn"})
        operator_status, _ = self.drive(owner, url, operator_run)
        assert operator_status["run"]["outcome"] == "review-operator-withdrawn"

        # Restart after the waits are durable. The later completion events wake
        # the new worker, which still performs the authoritative result reads.
        self.stop(worker)
        worker = self.spawn("coordinator", runtime, "coordinator-reviewed-notice-restarted")
        self.ready(worker, url)

        staff = self.token("staff")
        page = http("GET", casework_url + "/v1/review-tasks?queue=applications&limit=25&accessProfile=staff", staff)
        tasks = [item for item in page["items"] if item["state"] == "open"]
        assert len(tasks) == len(runs) - 2, "timeout and operator cancellation must close their reviews"
        decided_at = time.monotonic()
        for item in tasks:
            task_url = casework_url + "/v1/review-tasks/" + item["taskId"]
            http("POST", task_url + "/claim?accessProfile=staff", staff, headers={"If-Match": f'"{item["revision"]}"',
                 "Idempotency-Key": str(uuid.uuid4())})
            context = http("GET", task_url + "/context?accessProfile=staff", staff)
            outcome = next(name for name, (application, _) in runs.items()
                           if application == context["requesterReference"])
            assert set(context["context"]["snapshot"]) == {
                "applicantName", "benefitProgram", "requestedAmount"}
            body = ({"decision": {"type": "reject", "outcome": "missing-evidence"}}
                    if outcome == "reject" else {"decision": {"type": "approve", "outcome": "approved"}})
            current = http("GET", task_url + "?accessProfile=staff", staff)
            http("POST", task_url + "/decisions?accessProfile=staff", staff, body, {"If-Match": f'"{current["revision"]}"',
                 "Idempotency-Key": str(uuid.uuid4())}, (204,))
        settled = {"operator-cancel": operator_status["run"], "timeout": timeout_status["run"]}
        deadline = time.monotonic() + 120
        while len(settled) < len(runs):
            if time.monotonic() >= deadline:
                raise RuntimeError("a completion event did not wake its run before the fallback read")
            for outcome, (_, run) in runs.items():
                status = self.inspect(owner, url, run)["run"]
                if outcome not in settled and status["state"] != "running":
                    settled[outcome] = status
            time.sleep(0.25)
        elapsed = int(time.monotonic() - decided_at)
        expected = {
            "approve": "notice-accepted",
            "reject": "review-rejected",
            "changed": "application-changed",
            "permission-gone": "notice-permission-gone",
            "operator-cancel": "review-operator-withdrawn",
            "timeout": "review-timeout-withdrawn",
        }
        for outcome, name in expected.items():
            assert (settled[outcome]["state"], settled[outcome]["outcome"]) == ("finished", name)
        approved = settled["approve"]
        sent = [item["id"] for item in self.ctl("messagingctl", "messages", "list", "--runtime-config", messaging_runtime)["messages"]
                if item["id"] not in sent_before]
        assert sent == [approved["output"]["messageId"]], "only the approved review may send a notice"
        deadline = time.monotonic() + 30
        delivered = []
        while not delivered:
            delivered = [item for item in self.mailpit_messages() if item["ID"] not in mailbox_before]
            assert len(delivered) <= 1, "suppressed review outcomes must not deliver mail"
            if time.monotonic() >= deadline:
                raise RuntimeError("the accepted notice did not reach local Mailpit")
            if not delivered:
                time.sleep(0.2)
        assert delivered[0]["To"][0]["Address"] == "approve@example.invalid"
        assert delivered[0]["Subject"] == "Application approved"
        open_after = http("GET", casework_url + "/v1/review-tasks?queue=applications&limit=25&accessProfile=staff",
                          staff)
        assert not [item for item in open_after["items"] if item["state"] == "open"]
        # The live receiver refuses an inauthentic event and acknowledges an
        # authentic one for a request it does not know, so the answer reveals
        # nothing about which requests exist.
        event = {"type": "review.completed", "eventId": str(uuid.uuid4()), "requestId": str(uuid.uuid4()),
                 "resultId": str(uuid.uuid4()), "completedAt": stamp()}
        refusals = {}
        signer_spec = importlib.util.spec_from_file_location(
            "breg_webhook_signer", REPO / "products/breg/examples/webhook-receiver/sign_delivery.py")
        signer = importlib.util.module_from_spec(signer_spec)
        signer_spec.loader.exec_module(signer)
        body = json.dumps(event).encode()
        timestamp = int(time.time())
        for label, key, binding, expected in (
                ("wrongSignature", bytes(32), "coordinator-v1", 401),
                ("wrongRecipientBinding", completion_key, "synthetic-other-recipient", 401),
                ("unknownRequest", completion_key, "coordinator-v1", 204)):
            http("POST", receiver, body=body, headers={
                "registry-recipient-binding": binding,
                "webhook-id": event["eventId"],
                "webhook-timestamp": str(timestamp),
                "webhook-signature": signer.webhook_signature([key], event["eventId"], timestamp, body),
            }, expected=(expected,))
            refusals[label] = expected
        private(self.root / "native-reviewed-notice-proof.json", {
            "proofBoundary": "native_breg_casework_breg_and_messaging",
            "runs": {outcome: {key: status[key] for key in ("state", "step", "outcome", "failureCode")}
                     for outcome, status in settled.items()},
            "decisionToSettledSeconds": elapsed, "resultCheckSeconds": 900,
            "workerRestartWhileWaiting": True,
            "productionTimeoutSeconds": 1209600,
            "testTimeoutSeconds": 2,
            "actualTimeoutElapsedSeconds": timeout_elapsed,
            "reviewedNoticeStarterSha256": self.reviewed_notice_starter_digest,
            "receiver": refusals, "acceptedNotices": len(sent), "localMailboxNotices": len(delivered),
            "deliveryProven": True,
        })
        print(f"Casework completion events woke the restarted worker within {elapsed}s; only the unchanged approval sent its notice.", flush=True)

    def messaging_service(self, owner, loopback_plaintext=True, trusted_root_certificate=None):
        project = write_messaging(self.root / "messaging")
        package = self.root / "messaging-package"
        self.ctl("messagingctl", "package", project, "--output", package)
        keys = self.root / "coordinator-secrets"
        self.export(owner, "application-reader", keys)
        sender = self.export(owner, "case-system", keys)
        assert sender["resource"] == "urn:example:messaging", "client export must use registered Messaging resource"
        secret = self.root / "messaging-secrets"
        database = os.environ["COORDINATOR_MESSAGING_TEST_DATABASE_URL"]
        parts = urllib.parse.urlsplit(database)
        query = urllib.parse.parse_qsl(parts.query)
        pg_env = database_environment(database, self.env)
        schema = "coordinator_messaging_" + uuid.uuid4().hex
        result = self.run_tool(["psql", "-X", "-v", "ON_ERROR_STOP=1", "-q", "-c", f"CREATE SCHEMA {schema}"],
                               env=pg_env, capture_output=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError("disposable Messaging schema creation failed")
        query.append(("options", "-csearch_path=" + schema))
        private(secret / "database", urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query))))
        if trusted_root_certificate is not None:
            private(secret / "database-root.pem", trusted_root_certificate)
        private(secret / "audit-key", uuid.uuid4().hex + uuid.uuid4().hex)
        private(secret / "jwks", http("GET", self.urls["issuer"] + "/oauth2/jwks"))
        smtp_port, self.mailpit_url = self.mailpit()
        listener = socket.socket()
        listener.bind(("127.0.0.1",0))
        port = listener.getsockname()[1]
        listener.close()
        runtime = self.root / "messaging-runtime.yaml"
        database_config = {"runtimeUrlRef":"secret:file/database","migrationUrlRef":"secret:file/database"}
        if loopback_plaintext:
            database_config["transport"] = "loopback-plaintext"
        if trusted_root_certificate is not None:
            database_config["caBundleRef"] = "secret:file/database-root.pem"
        private(runtime, {"apiVersion":"id.registrystack.org/formats/messaging/runtime/v1alpha1","kind":"MessagingRuntimeConfig",
            "identity":{"databaseId":"coordinator-messaging"},"package":{"root":str(package)},
            "listener":{"bind":f"127.0.0.1:{port}","tlsTermination":"development-loopback"},
            "secretProviders":{"file":{"root":str(secret)}},
            "database": database_config,
            "authentication":{"oidc":{"issuers":{"main":{"issuer":self.urls["issuer"],"audience":"urn:example:messaging",
                "scopeClaim":"scope","allowedClients":["case-system"],"jwksSource":{"type":"static","documentRef":"secret:file/jwks"}}}}},
            "providers":{"mail-relay":{"type":"smtp","host":"127.0.0.1","port":smtp_port,
                "tls":"loopback-plaintext"}},
            "audit":{"destination":"file","path":str(self.root / "audit/messaging.ndjson"),"hashKeyRef":"secret:file/audit-key", "retentionDays": 90}})
        self.ctl("messagingctl", "apply", "--runtime-config", runtime)
        child = self.spawn("messaging", runtime, "messaging")
        for _ in range(100):
            if child.poll() is not None:
                raise RuntimeError("Messaging exited; inspect its private log")
            try:
                socket.create_connection(("127.0.0.1",port),timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("Messaging did not become ready; inspect its private log")
        return f"http://127.0.0.1:{port}", runtime

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--prepare", type=Path, metavar="NEW_DIRECTORY",
        help="Build and freeze the native services, rstack, the journey helpers and a build manifest, then exit")
    preparation.add_argument("--bin-dir", type=Path,
        help="Use existing native binaries without rebuilding; defaults to Cargo's target_directory/debug")
    parser.add_argument("--authority-preflight", action="store_true", help="Diagnostic real assertion check before the workflow; omitted for first-call proof")
    parser.add_argument("--build-manifest", type=Path, help="Private source and binary digest evidence from the native build")
    parser.add_argument("--work-dir", type=Path, help="New owner-only directory for retained private diagnostics")
    parser.add_argument("--wait-seconds", type=int, default=961,
                        help="Actual durable wait in seconds (1 to 1800, default 961). Below 901 is a smoke check only")
    args = parser.parse_args()
    os.umask(0o077)
    if args.prepare:
        if args.build_manifest or args.work_dir:
            parser.error("--prepare cannot be combined with --build-manifest or --work-dir")
        prepare_native(args.prepare)
        return
    if not 1 <= args.wait_seconds <= 1800:
        parser.error("--wait-seconds must be between 1 and 1800")
    database_keys = ("COORDINATOR_TEST_DATABASE_URL", "COORDINATOR_MESSAGING_TEST_DATABASE_URL")
    for key in database_keys:
        if not os.environ.get(key):
            parser.error(f"set {key} to a disposable local database")
        try:
            database = urllib.parse.urlsplit(os.environ[key])
            local = database.hostname == "localhost" or ipaddress.ip_address(database.hostname).is_loopback
            valid = database.scheme in ("postgres", "postgresql") and local and bool(database.path.strip("/"))
        except ValueError:
            valid = False
        if not valid:
            parser.error(f"{key} must identify a disposable database on loopback")
    if os.environ[database_keys[0]] == os.environ[database_keys[1]]:
        parser.error("use distinct disposable database URLs")
    if args.bin_dir is None:
        args.bin_dir = Path(cargo_metadata(os.environ)["target_directory"]) / "debug"
    root = args.work_dir
    if root:
        root = root.parent.resolve() / root.name
        root.mkdir(mode=0o700)
    else:
        root = Path(tempfile.mkdtemp(prefix="coordinator-real-services-", dir=Path(tempfile.gettempdir()).resolve()))
    print(f"Private journey state: {root}", flush=True)
    journey = Journey(root, args.bin_dir.resolve(), args.wait_seconds, args.build_manifest, args.authority_preflight)
    success = False
    try:
        journey.run()
        success = True
    finally:
        journey.cleanup(success)
    print("Native service journey passed. Owned dev containers removed; private diagnostics retained.", flush=True)


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--run-image-tool":
        try:
            run_image_tool(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            sys.exit("owned Messaging tool could not start on the journey's original local Docker engine")
    if len(sys.argv) >= 3 and sys.argv[1] == "--owned-docker":
        try:
            run_owned_docker(Path(sys.argv[2]), sys.argv[3:])
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            sys.exit("owned Docker command refused; verify the journey's original local Docker engine")
    main()
