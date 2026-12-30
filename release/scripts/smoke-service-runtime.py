#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Start the verified Linux candidate on disposable, loopback-only fixtures."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time

import release_roster

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "products/flow/integration"))
from services import PLATFORM, Owners, database, exchange  # noqa: E402


class ProbeError(RuntimeError):
    """A bounded failure with no fixture contents."""


def require_executable(path):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"missing executable {path.name}")


def image_id(value):
    if not re.fullmatch("sha256:[0-9a-f]{64}", value) or value == "sha256:" + "0" * 64:
        raise ValueError("expected the verified local Docker image ID")
    return value


def docker(*args, env=None):
    # Do not log inspect documents, runtime logs, or ephemeral fixture values.
    result = subprocess.run(["docker", *args], env=env, text=True, capture_output=True, timeout=60, check=False)
    if result.returncode:
        raise ProbeError(f"docker {args[0]} failed with status {result.returncode}")
    return result.stdout.strip()


def container_command(image, root, product, name, env):
    # Use the caller's non-root UID to read owner-only project files. All
    # listeners, including the disposable TLS databases, bind to loopback.
    return [
        "docker", "run", "--pull=never", "--network=host", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--log-driver=none",
        f"--name={name}", f"--label=registry-stack.runtime-probe={name}",
        f"--user={os.getuid()}:{os.getgid()}", "--tmpfs=/tmp:rw,nosuid,nodev",
        f"--mount=type=bind,src={root},dst={root}", f"--workdir={root}",
        *(f"--env={key}" for key in env), image_id(image), product,
    ]


def check_state(product, state, *, running):
    if state["Running"] != running or state["ExitCode"] != 0:
        stage = "startup" if running else "shutdown"
        raise ProbeError(f"{product} failed {stage} (exit {state['ExitCode']})")


def inspect(name, product, *, running):
    state = docker("inspect", "--type=container", "--format={{json .State}}", name)
    check_state(product, json.loads(state), running=running)


@contextmanager
def container_name(product):
    name = f"stack-probe-{product}-{secrets.token_hex(12)}"
    try:
        yield name
    finally:
        owned = docker("ps", "--all", "--quiet", "--no-trunc",
                       "--filter", f"label=registry-stack.runtime-probe={name}")
        if owned:
            docker("rm", "--force", owned)


@contextmanager
def start(image, root, product, args, env, origin):
    """Run a single already-provisioned fixture until it is ready, then stop it."""
    print(f"Starting {product}", flush=True)
    with container_name(product) as name:
        command = container_command(image, root, product, name, env)
        docker("run", "--detach", *command[2:], *args, env=os.environ | env)
        deadline = time.monotonic() + 60
        while True:
            inspect(name, product, running=True)
            try:
                status, _, _ = exchange(origin, "/ready", expected=(200, 503))
                if status == 200:
                    break
            except OSError:
                # The process can be running before the socket is bound.
                if time.monotonic() >= deadline:
                    raise ProbeError(f"{product} never opened its listener") from None
            if time.monotonic() >= deadline:
                raise ProbeError(f"{product} never became ready")
            time.sleep(0.25)
        try:
            yield
        finally:
            docker("stop", "--timeout=20", name)
            inspect(name, product, running=False)
        print(f"{product} ready and stopped", flush=True)


def runtime_wrapper(path, binary, command):
    # rstack dev provisions each project with the real local tools, including
    # the dual-purpose Document Generation binary. Only serve enters Docker.
    path.write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        'if [[ "${1:-}" == serve || "${1:-}" == --runtime-config ]]; then\n'
        f'  exec {shlex.join(command)} "$@"\n'
        'fi\n'
        f'exec {shlex.quote(str(binary))} "$@"\n'
    )
    path.chmod(0o700)


STARTERS = ("casework", "documents", "document-generation", "notifications", "booking", "evidence", "discovery")


def runtime_name(product):
    return "registry-document-generation" if product == "document-generation" else product


def prepare_starter(source, product):
    from projects import read, write

    if product == "evidence":
        # Like the platform's posture probe, list definitions without a source
        # register or an interactive request.
        plan = read(source / "dev.yaml")
        del plan["sourceMocks"], plan["askOnStart"]
        write(source / "dev.yaml", plan)
        journeys = read(source / plan["journeyFile"])
        step = {"id": "list", "product": "evidence", "as": "caller", "method": "GET",
                "path": "/v1/evidence-definitions", "expect": {"status": 200}}
        journeys["journeys"] = [{"id": "list-definitions", "steps": [step]}]
        write(source / plan["journeyFile"], journeys)
    elif product == "notifications":
        # The SMS journey uses the run's own HTTP gateway. Exclude SMTP so
        # rstack does not need an additional Mailpit image.
        model = read(source / "notifications.yaml")
        del model["providers"]["mail-relay"], model["senderProfiles"]["transactional"]
        model["accessProfiles"]["case-notices"].update(
            senderProfiles=["reminders-sms"], templates=["appointment-reminder-sms"])
        write(source / "notifications.yaml", model)


@contextmanager
def owner(image, root, binaries, db, source, product):
    """Let rstack supervise one attached Docker client and forward SIGTERM."""
    print(f"Starting {product}", flush=True)
    state = root / "runs"
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "RSTACK_DEV_STATE_DIR": str(state), **db}
    binary = runtime_name(product)
    prefix = "RSTACK_" + product.upper().replace("-", "_")
    with container_name(binary) as name:
        command = container_command(image, root, binary, name, {"REGISTRY_STACK_POSTURE": "development"})
        wrapper = root / binary
        runtime_wrapper(wrapper, binaries / binary, command)
        env[prefix + "_BIN"] = str(wrapper)
        if binary != "registry-document-generation":
            env[prefix + "CTL_BIN"] = str(binaries / (binary + "ctl"))
        try:
            service = Owners(source, binaries, env)
            if set(service.origins) != {product}:
                raise ProbeError("unexpected set of serving products")
            inspect(name, product, running=True)
            service.request(product, "/ready")
            yield service
        finally:
            for run in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", run.name)
            PLATFORM["nothing_left_behind"](state)
        inspect(name, product, running=False)
        print(f"{product} ready and stopped", flush=True)


def flow(image, root, binaries, pg):
    import hosted
    from projects import project, write

    address = f"127.0.0.1:{PLATFORM['port']()}"
    origin = "http://" + address
    fixture, state, cluster = root / "source", root / "flow", root / "database"
    for path in (fixture, state, cluster):
        path.mkdir(mode=0o700)
    source = project(fixture, "submission", origin, binaries)
    with database(cluster, pg) as db, owner(image, fixture, binaries, db, source, "breg") as service:
        # Flow owns a different database from the register that emits its hooks.
        with tempfile.TemporaryDirectory() as work, database(Path(work), pg) as store:
            env = dict(JWKS=hosted.operator()["JWKS"], DATABASE=store["RSTACK_DEV_DATABASE_URL"],
                       CA=Path(store["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
            model = ROOT / "products/flow" / hosted.PROJECTS["submission"]
            build = hosted.run([binaries / "flow", "build", model, "--output", state / "package",
                                "--format", "json"], env)
            config, roles, _ = hosted.installation("submission", service, model, env, None)
            write(state / "installation.yaml", config)
            write(state / "runtime.yaml", hosted.runtime(state, build["digest"], address))
            write(state / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                               kind="RStackService", roles=roles))
            args = ["--posture", "development", "--runtime", str(state / "runtime.yaml"),
                    "--installation", str(state / "installation.yaml")]
            command = [binaries / "flow-host", *args]
            hosted.run(command + ["migrate"], env)
            plan = hosted.run(command + ["plan"], env)
            hosted.run(command + ["apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor"], env)
            with start(image, state, "flow-host", [*args, "serve"], env, origin):
                exchange(origin, "/v1/capabilities", expected=(401,))


def probe(image, binaries, pg):
    import service_tls_probe

    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        flow(image, root, binaries, pg)
    for product in STARTERS:
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as cluster:
            root = Path(work)
            source = root / "service"
            tool, *args = PLATFORM["PRODUCTION_STARTERS"][product]
            PLATFORM["checked"](binaries / tool, *args, source)
            prepare_starter(source, product)
            with database(Path(cluster), pg) as db, owner(image, root, binaries, db, source, product):
                print(f"{product} starter journeys passed", flush=True)
    service_tls_probe.probe(image, binaries, pg, start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=image_id, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--rstack", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or os.getuid() == 0:
        parser.error("run with assertions enabled as a non-root user")
    commands = set().union(*release_roster.SERVICE_COMMANDS.values())
    try:
        for path in (args.rstack, args.postgres_bin_dir / "initdb", args.postgres_bin_dir / "pg_ctl"):
            require_executable(path)
        for binary in sorted(commands):
            require_executable(args.bin_dir / binary)
    except ValueError as error:
        parser.error(str(error))
    # Resolve a manifest ID to its local config ID before running any services.
    image = image_id(docker("image", "inspect", "--format={{.Id}}", args.image))
    with tempfile.TemporaryDirectory() as work:
        binaries = Path(work)
        for binary in commands:
            (binaries / binary).symlink_to(args.bin_dir.resolve() / binary)
        (binaries / "rstack").symlink_to(args.rstack.resolve(strict=True))
        probe(image, binaries, args.postgres_bin_dir.resolve(strict=True))


if __name__ == "__main__":
    try:
        main()
    except ProbeError as error:
        sys.exit(f"Service readiness probe failed: {error}")
    except (OSError, RuntimeError, ValueError, AssertionError, subprocess.SubprocessError) as error:
        # Fixture errors can contain private paths and synthetic credentials.
        sys.exit(f"Service readiness probe failed ({type(error).__name__})")
