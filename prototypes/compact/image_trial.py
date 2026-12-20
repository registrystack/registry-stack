# SPDX-License-Identifier: Apache-2.0
"""Probe one local image in a disposable, network-disabled development fixture.

All candidate processes share synthetic credentials and writable audit files.
This checks the image and HTTP behavior, not isolation between products.
"""

import argparse
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import re
import select
import subprocess
import sys
import time
from unittest.mock import patch
from uuid import uuid4

import bench
from database import cluster
from qualify import closed, wrong_caller

LAYOUTS = ("split", "compact", "isolated")
BINS = Path("/bins")
POSTGRES = Path("/var/lib/postgresql/data")
RUN = [
    "run",
    "--rm",
    "--pull=never",
    "--log-driver=none",
    "--user=999:999",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
]


def commands(fixtures, layout):
    # Strip only the executable. Docker must supply the real image entrypoint.
    return [
        list(map(str, command[1:]))
        for command in bench.launches(BINS, fixtures, layout)
    ]


def inside(layouts):
    # bench.environment normally puts db and the service in the same directory.
    # Give the test cluster its own volume, never mounted by a candidate.
    with (
        patch.object(bench, "cluster", lambda _: cluster(POSTGRES)),
        bench.environment(BINS, bench.PRODUCTS, peer=True) as (fixtures, _),
    ):
        for layout in layouts:
            closed(fixtures)
            print(json.dumps(commands(fixtures, layout)), flush=True)
            if input() != "probe":
                raise RuntimeError("expected started candidates")
            deadline = time.monotonic() + 45
            while not all(bench.probe(f.ready) for f in fixtures.values()):
                if time.monotonic() >= deadline:
                    raise RuntimeError("image listeners failed to open")
                time.sleep(0.1)
            for fixture in fixtures.values():
                fixture.request()
                fixture.verify()
            wrong_caller(fixtures["breg"], fixtures["coordinator"])
            fixtures["coordinator"].handoff()
            print(json.dumps("verified"), flush=True)
            if input() != "stopped":
                raise RuntimeError("expected stopped candidates")
            closed(fixtures)


def fixture_command(name, image, binaries, python_home, *layouts):
    repo = Path(__file__).resolve().parents[2]
    mounts = {
        "/bins": binaries,
        "/py": python_home,
        "/deps": python_home.parent / "lib",
    }
    for directory in (
        "prototypes/compact",
        "products/breg/examples/minimal",
        "products/casework/examples/standalone-decision",
        "products/coordinator/examples/record-lookup",
        "products/messaging/examples/starter",
    ):
        mounts[f"/src/{directory}"] = repo / directory
    return [
        *RUN,
        "-i",
        "--init",
        "--name",
        name,
        "--network=none",
        "--shm-size=512m",
        "--workdir=/src",
        "--mount",
        f"type=volume,dst={POSTGRES}",
        "--mount",
        "type=volume,dst=/tmp",
        *(
            item
            for dst, src in mounts.items()
            for item in ("--mount", f"type=bind,src={src},dst={dst},readonly")
        ),
        "-e",
        "HOME=/tmp",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "PYTHONPATH=/deps",
        "--entrypoint=/py/bin/python3.13",
        image,
        "-B",
        "prototypes/compact/image_trial.py",
        "--inside",
        *layouts,
    ]


def candidate_command(name, volume, image, args):
    match = re.fullmatch(r"/tmp/(compact-[a-z0-9_]+)/service\.yaml", args[1])
    if not match or args[0] != "--development":
        raise ValueError("expected private synthetic service inputs")
    directory = match[1]
    return [
        *RUN,
        "-d",
        "--read-only",
        f"--network=container:{name}",
        "--mount",
        f"type=volume,src={volume},dst=/tmp/{directory},volume-subpath={directory},volume-nocopy",
        image,
        *args,
    ]


def docker(*args):
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=90
    )
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


@contextmanager
def candidates(name, volume, image, launches):
    with ExitStack() as cleanup:
        for args in launches:
            container = docker(*candidate_command(name, volume, image, args))
            cleanup.callback(docker, "stop", "--time=30", container)
        yield


def receive(worker, stage):
    if select.select([worker.stdout], [], [], 300)[0]:
        try:
            return json.loads(worker.stdout.readline())
        except ValueError:
            pass
    raise RuntimeError(f"fixture failed during {stage}")


def run(args):
    name = "compact-fixture-" + uuid4().hex
    homes = {
        path.resolve().parents[1] for path in args.python_root.glob("*/bin/python3.13")
    }
    if len(homes) != 1:
        raise ValueError(
            "expected one Linux Python 3.13 installation under --python-root"
        )
    command = fixture_command(
        name, args.fixture_image, args.binaries.resolve(), homes.pop(), *args.layout
    )
    with subprocess.Popen(
        ["docker", *command],
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as worker:
        try:
            for layout in args.layout:
                launches = receive(worker, f"{layout} preparation")
                volume = docker(
                    "inspect",
                    "--format",
                    '{{range .Mounts}}{{if eq .Destination "/tmp"}}{{.Name}}{{end}}{{end}}',
                    name,
                )
                if not re.fullmatch("[0-9a-f]{64}", volume):
                    raise RuntimeError("missing private fixture volume")
                with candidates(name, volume, args.image, launches):
                    print("probe", file=worker.stdin, flush=True)
                    if receive(worker, f"{layout} checks") != "verified":
                        raise RuntimeError("expected checks for all five products")
                print("stopped", file=worker.stdin, flush=True)
                print(
                    f"{layout}: all five products verified in {len(launches)} "
                    + ("container" if len(launches) == 1 else "containers"),
                    flush=True,
                )
        finally:
            worker.stdin.close()
            try:
                worker.wait(timeout=60)
            except subprocess.TimeoutExpired:
                docker("stop", "--time=30", name)
                raise
        if worker.returncode:
            raise RuntimeError("fixture shutdown failed")


def image_id(value):
    if not re.fullmatch("sha256:[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("pass the full local Docker image ID")
    return value


if __name__ == "__main__":
    if sys.argv[1:2] == ["--inside"]:
        inside(sys.argv[2:])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--image", type=image_id, required=True)
        parser.add_argument("--fixture-image", type=image_id, required=True)
        parser.add_argument("--binaries", type=Path, required=True)
        parser.add_argument("--python-root", type=Path, required=True)
        parser.add_argument("--layout", nargs="+", choices=LAYOUTS, default=LAYOUTS)
        run(parser.parse_args())
