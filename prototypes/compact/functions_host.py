# SPDX-License-Identifier: Apache-2.0
"""Review and run the repository's Coordinator-only development digest function."""

from contextlib import contextmanager
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile


SCRIPT = Path(__file__).resolve().with_name("functions.mjs")
REPO = SCRIPT.parents[2]


def node_executable():
    """Resolve the Node binary behind the caller's PATH entry.

    That entry may be a version manager's shim, which works only with the
    caller's HOME and would be hashed in place of Node.
    """
    found = shutil.which("node")
    if not found:
        raise RuntimeError("Run with Node 24 on the path")
    try:
        resolved = subprocess.run(
            [found, "-p", "process.execPath"],
            # Loader options could run other code before the answer.
            env={k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            text=True,
            timeout=20,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError("Cannot run the Node on the path, use Node 24") from None
    node = Path(resolved.stdout.removesuffix("\n"))
    if not node.is_absolute() or node.name != "node" or not node.is_file():
        raise RuntimeError("Cannot find the Node executable behind the path")
    return node


def environment(root):
    return {
        "HOME": str(root),
        "TMPDIR": str(root),
        "PATH": str(node_executable().parent),
    }


def _digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def build(root, service, port, env, *, expected=None):
    if type(port) is not int or not 1 <= port <= 65535:
        raise RuntimeError("Choose a valid Functions listener port")
    try:
        node = Path(env["PATH"]) / "node"
        inputs = {
            "port": port,
            "nodeDigest": _digest(node),
            "scriptDigest": _digest(SCRIPT),
            "bridgeDigest": _digest(Path(__file__)),
            "previewHostDigest": _digest(REPO / "clients/typescript/preview/host.mjs"),
            "referenceHostDigest": _digest(
                REPO / "deploy/examples/business-registration/host.mjs"
            ),
            "declarationDigest": _digest(service),
        }
        if expected is not None and any(
            expected.get(k) != v for k, v in inputs.items()
        ):
            raise RuntimeError("Functions inputs changed after review")
        built = subprocess.run(
            [node, SCRIPT, "build", root, service.absolute()],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=60,
        )
        manifest = json.loads((root / "bundle/manifest.json").read_bytes())
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError(
            "Cannot build the reviewed digest-application function. Check Node 24, "
            "client dependencies, source files and Coordinator-only callers."
        ) from None
    if manifest.get("declarationDigest") != inputs["declarationDigest"]:
        raise RuntimeError("Functions declaration changed during build")
    if not re.fullmatch(rb"[0-9a-f]{64}\n", built.stdout):
        raise RuntimeError("Invalid Functions build digest")
    result = {**inputs, "bundleDigest": built.stdout.strip().decode("ascii")}
    if expected is not None and expected != result:
        raise RuntimeError("Functions bundle changed after review")
    return result


def review(service: Path, port: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="functions-") as directory:
        root = Path(directory)
        return build(root, service, port, environment(root))


@contextmanager
def start(service: Path, expected: dict, key: bytes):
    with tempfile.TemporaryDirectory(prefix="functions-") as directory:
        root = Path(directory)
        env = environment(root)
        plan = build(root, service, expected.get("port"), env, expected=expected)
        with serve(root, plan, key, env) as child:
            yield child


@contextmanager
def serve(root, plan, key, env):
    """Serve one freshly built bundle, signalling readiness only after binding."""
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,256}", key):
        raise RuntimeError("Invalid development Coordinator key")
    try:
        child = subprocess.Popen(
            [
                Path(env["PATH"]) / "node",
                SCRIPT,
                "serve",
                root / "bundle",
                plan["bundleDigest"],
                str(plan["port"]),
            ],
            cwd=root,
            env=env,
            start_new_session=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        raise RuntimeError("Cannot start the development Functions host") from None
    finished = False
    try:
        with child.stdout:
            try:
                # Only the per-run development key crosses the child stdin pipe.
                with child.stdin as pipe:
                    pipe.write(key)
            except BrokenPipeError:
                raise RuntimeError("Functions host failed to start") from None
            # A probe of the port alone could reach a different process.
            if not select.select([child.stdout], [], [], 20)[0]:
                raise RuntimeError("Functions host startup timed out")
            if child.stdout.readline(7) != b"ready\n" or child.poll() is not None:
                raise RuntimeError("Functions host failed to start")
        yield child
        if child.poll() is not None:
            raise RuntimeError("Functions host stopped unexpectedly")
        finished = True
    finally:
        if child.poll() is None:
            child.terminate()
            problem = None
            try:
                if child.wait(timeout=15) != 0:
                    problem = "Functions host did not stop cleanly"
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                problem = "Functions host did not drain"
            # A child that failed to start can still be exiting here. Never let
            # its stop replace the failure that is already on its way out.
            if problem and finished:
                raise RuntimeError(problem)
