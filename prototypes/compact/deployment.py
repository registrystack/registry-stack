# SPDX-License-Identifier: Apache-2.0
"""Inspect or run the compact experiment on a single Unix host with disposable inputs."""

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import sys
import time

import functions_host

# How long a stopping child may drain before it is killed. A BReg runtime may
# configure a grace of up to 300 seconds and the host waits longer than its
# slowest member, so this leaves room above both. Evidence has no limit of its
# own, so a longer evaluation ends here.
STOP_SECONDS = 360
# How long the children keep after a second stop request. They ignore a
# repeated signal, so only this development launcher can cut them short.
HURRIED_STOP_SECONDS = 10


class Refused(RuntimeError):
    """A safe diagnostic that can be returned to the operator."""


def child_env():
    posture = os.environ.get("REGISTRY_STACK_POSTURE")
    if posture is not None and posture != "development":
        raise Refused("conflicting posture, only development is supported")
    env = {"REGISTRY_STACK_POSTURE": "development"}
    if sys.platform == "darwin" and "DYLD_FALLBACK_LIBRARY_PATH" in os.environ:
        # A local Cargo build may need its private AWS-LC runtime library.
        env["DYLD_FALLBACK_LIBRARY_PATH"] = os.environ["DYLD_FALLBACK_LIBRARY_PATH"]
    return env


def file_digest(path):
    with path.open("rb") as reader:
        return "sha256:" + hashlib.file_digest(reader, "sha256").hexdigest()


def digest(data):
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def groups(products, layout):
    names = tuple(sorted(products))
    if not names or len(names) != len(set(names)):
        raise Refused("expected one assignment per product")
    if layout == "compact":
        return [names]
    if layout == "isolated":
        rest = tuple(p for p in names if p != "evidence")
        return ([rest] if rest else []) + (
            [("evidence",)] if "evidence" in names else []
        )
    if layout not in ("standalone", "split"):
        raise Refused("unknown placement")
    return [(p,) for p in names]


def runtimes(arguments):
    files = {}
    unique = set()
    for product, raw in arguments:
        path = Path(raw)
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or not path.is_file()
        ):
            raise Refused("use an absolute regular runtime file without symlinks")
        info = path.stat()
        identity = (info.st_dev, info.st_ino)
        if identity in unique or product in files:
            raise Refused("duplicate runtime assignment")
        unique.add(identity)
        files[product] = path
    return files


@contextmanager
def locked_runtime(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused("expected regular runtime file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another owner holds the runtime file") from None
        yield fd
    finally:
        os.close(fd)


@contextmanager
def ownership(paths):
    # Cooperating local supervisors share these immutable runtime files. A
    # child inherits only its own locks, including if its supervisor is lost.
    with ExitStack() as stack:
        yield {
            path: stack.enter_context(locked_runtime(path)) for path in sorted(paths)
        }


def runtime_args(files, members):
    return [part for p in members for part in ("--runtime", p, files[p])]


def command(bins, service, files, layout, members, functions):
    if layout == "standalone":
        (name,) = members
        args = ["--posture", "development", "--runtime-config", files[name]]
        if name == "evidence":
            args.insert(0, "serve")
        elif name in ("casework", "messaging"):
            args.append("serve")
        return [bins / name, *args]
    return [
        bins / "registry-compact",
        "--development",
        service,
        *(["--external-functions"] if functions else []),
        *(item for name in members for item in ("--only", name)),
        *runtime_args(files, members),
    ]


def inspect(bins, service, files):
    host = bins / "registry-compact"
    result = subprocess.run(
        [
            host,
            "--inspect",
            "--development",
            service,
            *runtime_args(files, sorted(files)),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=child_env(),
        timeout=45,
        check=False,
    )
    if result.returncode:
        # A refusal is the text the product's own server would print, which can
        # take several lines. Anything else, such as a panic, was never
        # written for an operator.
        prefix = b"registry-compact stopped: "
        if result.returncode == 1 and result.stderr.startswith(prefix):
            raise Refused(result.stderr[len(prefix) :].decode().strip())
        raise Refused("runtime inspection failed")
    plan = json.loads(result.stdout)
    if plan["posture"] != "development" or set(plan["products"]) != set(files):
        raise Refused("supply one runtime per product declared in service.yaml")
    if plan["declarationDigest"] != file_digest(service).removeprefix("sha256:"):
        raise Refused("service.yaml changed during inspection")
    return plan


def prepare(args, files):
    bins = args.binaries.resolve(strict=True)
    service = args.development.absolute()
    if service.name != "service.yaml" or service.is_symlink() or not service.is_file():
        raise Refused("expected service.yaml")
    plan = inspect(bins, service, files)
    functions = plan["functions"]
    if functions:
        if functions != ["digest-application"] or not plan["functionPort"]:
            raise Refused(
                "expected the Coordinator-only digest-application and a local digester binding"
            )
        plan["host"] = functions_host.review(service, plan["functionPort"])
        if plan["host"]["declarationDigest"] != plan["declarationDigest"]:
            raise Refused("function declaration changed")
    plan.update(
        layout=args.layout,
        inspectorDigest=file_digest(bins / "registry-compact"),
        launcherDigest=file_digest(Path(__file__)),
        inputsDigest=digest({p: str(path) for p, path in files.items()}),
        units={},
    )
    commands = {}
    for members in groups(files, args.layout):
        unit = "+".join(members)
        cmd = command(bins, service, files, args.layout, members, bool(functions))
        commands[unit] = cmd
        plan["units"][unit] = {
            "members": list(members),
            "executableDigest": plan["inspectorDigest"]
            if args.layout != "standalone"
            else file_digest(cmd[0]),
        }
    plan["digest"] = digest(plan)
    return plan, commands


def address(value):
    host, port = value.rsplit(":", 1)
    addr = ipaddress.ip_address(host.strip("[]"))
    if not addr.is_loopback or not 0 < int(port) < 65536:
        raise Refused("invalid development listener")
    return str(addr), int(port)


def check_ports(sockets):
    # Hold the full set concurrently for the check. The native servers own
    # the actual bind. A local racing process can still cause startup failure.
    with ExitStack() as stack:
        for value in sockets:
            host, port = address(value)
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            sock = stack.enter_context(socket.socket(family))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                sock.listen()
            except OSError:
                raise Refused("listener in use, stop its current owner first") from None


def ready(listener):
    client = HTTPConnection(*address(listener), timeout=0.5)
    try:
        client.request("GET", "/ready")
        return client.getresponse().status == 200
    except (OSError, HTTPException):
        return False
    finally:
        client.close()


@contextmanager
def children(stops):
    """Stop the children on the way out. `stops` grows with every request."""
    running = {}
    try:
        yield running
    finally:
        for process in running.values():
            if process.poll() is None:
                process.terminate()
        # A failed child can begin this without any request.
        requests = min(len(stops), 1)
        deadline = time.monotonic() + STOP_SECONDS
        failed = []
        left = dict(running)
        while left:
            if len(stops) > requests:
                requests = float("inf")
                deadline = time.monotonic() + HURRIED_STOP_SECONDS
                for process in left.values():
                    process.terminate()
            for unit, process in tuple(left.items()):
                try:
                    code = process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    if time.monotonic() < deadline:
                        continue
                    process.kill()
                    code = process.wait()
                del left[unit]
                if code:
                    failed.append(unit)
        if failed and sys.exc_info()[0] is None:
            raise Refused("unclean shutdown of " + ", ".join(failed))


def supervise(processes, waiting, stopping):
    deadline = time.monotonic() + 45
    announced = False
    while not stopping():
        for name, process in processes.items():
            if process.poll() is not None:
                raise Refused(name + " stopped unexpectedly")
        if waiting:
            waiting = {name: bind for name, bind in waiting.items() if not ready(bind)}
            if waiting and time.monotonic() > deadline:
                raise Refused("readiness timed out for " + ", ".join(waiting))
        if not waiting and not announced:
            print(
                "Ready on loopback for " + ", ".join(processes),
                file=sys.stderr,
                flush=True,
            )
            announced = True
        time.sleep(0.1)


def read_key(fd, stopping, timeout=10):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while not stopping():
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refused("Functions key pipe timed out before EOF")
        if select.select([fd], [], [], min(left, 0.1))[0]:
            block = os.read(fd, 257 - len(data))
            if not block:
                return bytes(data)
            data.extend(block)
            if len(data) > 256:
                raise Refused("invalid Functions key size")
    raise Refused("Functions startup cancelled")


def run(args, files):
    stops = []

    def stopping():
        return bool(stops)

    signal.signal(signal.SIGTERM, lambda *_: stops.append(None))
    signal.signal(signal.SIGINT, lambda *_: stops.append(None))
    with ExitStack() as stack:
        chosen = [
            p
            for group in groups(files, args.layout)
            if args.unit in (None, "+".join(group))
            for p in group
        ]
        held = stack.enter_context(ownership([files[p] for p in chosen]))
        plan, commands = prepare(args, files)
        if args.approved != plan["digest"]:
            raise Refused("inputs or placement changed, review a new plan")
        node = bool(plan["functions"]) and args.unit in (None, "functions")
        if not chosen and not node:
            raise Refused("select a unit from the reviewed plan")
        products = {p: plan["products"][p] for p in chosen}
        listeners = [
            bind for settings in products.values() for bind in settings["listeners"]
        ]
        if node:
            listeners.append("127.0.0.1:" + str(plan["functionPort"]))
        check_ports(listeners)
        processes = {}
        if node:
            if sys.stdin.isatty():
                raise Refused(
                    "supply the development Functions key on a private stdin pipe"
                )
            key = read_key(sys.stdin.fileno(), stopping)
            if stopping():
                return
            processes["functions"] = stack.enter_context(
                functions_host.start(args.development, plan["host"], key)
            )
        # Recheck the approved bytes after any slow Functions build. Operators
        # must keep the staged tree immutable, including external secret files.
        if file_digest(args.development) != "sha256:" + plan["declarationDigest"]:
            raise Refused("service.yaml changed after inspection")
        for name, settings in products.items():
            if file_digest(files[name]) != settings[
                "runtimeDigest"
            ] or not os.path.samestat(os.fstat(held[files[name]]), files[name].stat()):
                raise Refused("runtime changed after inspection")
        selected = {
            unit: cmd for unit, cmd in commands.items() if args.unit in (None, unit)
        }
        hashes = {cmd[0]: None for cmd in selected.values()}
        for path in hashes:
            hashes[path] = file_digest(path)
        for unit, cmd in selected.items():
            if hashes[cmd[0]] != plan["units"][unit]["executableDigest"]:
                raise Refused("executable changed after inspection")
        running = stack.enter_context(children(stops))
        for unit, cmd in selected.items():
            if stopping():
                return
            running[unit] = subprocess.Popen(
                cmd,
                start_new_session=True,
                env=child_env(),
                stdin=subprocess.DEVNULL,
                pass_fds=tuple(
                    held[files[name]] for name in plan["units"][unit]["members"]
                ),
            )
        processes.update(running)
        supervise(
            processes,
            {p: data["listeners"][0] for p, data in products.items()},
            stopping,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("plan", "run"))
    parser.add_argument(
        "--development", type=Path, required=True, metavar="SERVICE.YAML"
    )
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument(
        "--layout",
        choices=("standalone", "split", "isolated", "compact"),
        default="compact",
    )
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument(
        "--runtime", action="append", nargs=2, metavar=("PRODUCT", "FILE")
    )
    inputs.add_argument(
        "--runtimes",
        type=Path,
        help="directory with one PRODUCT/runtime.yaml per product",
    )
    parser.add_argument("--approved", help="digest from plan")
    parser.add_argument(
        "--unit", help="run a single reviewed process group or functions"
    )
    args = parser.parse_args()
    if (args.action == "run") != bool(args.approved) or (
        args.action == "plan" and args.unit
    ):
        parser.error("use --approved DIGEST and optional --unit NAME with run only")
    os.umask(0o077)
    child_env()
    pairs = args.runtime
    if args.runtimes:
        pairs = [
            (path.parent.name, path)
            for path in sorted(args.runtimes.absolute().glob("*/runtime.yaml"))
        ]
    files = runtimes(pairs)
    if args.action == "plan":
        plan, _ = prepare(args, files)
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        run(args, files)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(f"Installation refused: {error}")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit(
            "Installation refused: check the service, trusted binaries and private runtime files"
        )
