# SPDX-License-Identifier: Apache-2.0
"""Exercise the production Evidence image beside an isolated HTTPS register and test signer."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from uuid import uuid4

from image_trial import docker, image_id, receive
import production_permit as permit
from production_probe import REQUIREMENT, check_audit, exercise, probe, transit

RUN = [
    "run",
    "--rm",
    "--pull=never",
    "--log-driver=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
]


def exchange(message, expected):
    print(json.dumps(message), flush=True)
    if input() != expected:
        raise RuntimeError("unexpected image supervisor response")


def prepare_handoff(work):
    # Both servers already loaded their private keys. Move them into a private
    # tmpfs before the serving image is even created. Keep the public JWK.
    for key in ("test-key", "test-identity.pem"):
        shutil.move(work / key, Path("/fixture") / key)
    exchange(work.name, "probe")


def inside(work, binaries, config, address, issuer, source):
    with transit(work):
        prepare_handoff(work)
        protected, answers = exercise(None, address, issuer, work, binaries, source)
        exchange([answer[0] for answer in answers], "stopped")
    check_audit((work / "audit/evidence.jsonl").read_text(), protected, answers)


def check_verified(requirements, with_permit):
    expected = [REQUIREMENT]
    if with_permit:
        expected.extend([permit.REQUIREMENT, permit.REQUIREMENT])
    if requirements != expected:
        raise RuntimeError("Missing signed Evidence answers")


def serving_command(name, volume, image, directory):
    if not re.fullmatch(r"tmp[a-z0-9_]+", directory):
        raise ValueError("unexpected fixture directory")
    root = f"/tmp/{directory}"
    return [
        *RUN,
        f"--network=container:{name}",
        "--mount",
        f"type=volume,src={volume},dst={root},volume-subpath={directory},readonly",
        "--mount",
        f"type=volume,src={volume},dst={root}/audit,volume-subpath={directory}/audit,volume-nocopy",
        image,
        "evidence",
        "--runtime-config",
        f"{root}/candidate/runtime.yaml",
    ]


def fixture_command(name, network, args):
    root = args.python_root.resolve()
    homes = {p.resolve().parents[1] for p in root.glob("*/bin/python3.13")}
    if len(homes) != 1:
        raise ValueError(
            "expected one Linux Python 3.13 installation under --python-root"
        )
    repo = Path(__file__).resolve().parents[2]
    mounts = {
        "/bins/evidence": args.binaries.resolve() / "evidence",
        "/bins/evidencectl": args.binaries.resolve() / "evidencectl",
        "/py": homes.pop(),
        "/deps": root / "lib",
        "/src/prototypes/compact": repo / "prototypes/compact",
        "/src/products/evidence/examples/standalone": repo
        / "products/evidence/examples/standalone",
    }
    return [
        *RUN,
        "-i",
        "--init",
        "--name",
        name,
        "--network",
        network,
        "--user=65532:65532",
        "--tmpfs=/fixture:rw,uid=65532,gid=65532,mode=0700",
        "--mount",
        "type=volume,dst=/tmp",
        "--workdir=/src",
        *(
            part
            for target, source in mounts.items()
            for part in ("--mount", f"type=bind,src={source},dst={target},readonly")
        ),
        "-e",
        "HOME=/tmp",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "PYTHONPATH=/deps",
        "--entrypoint=/py/bin/python3.13",
        args.fixture_image,
        "-B",
        "prototypes/compact/production_image.py",
        "--inside",
    ]


def run(args):
    review = None
    if args.reviewed_notice_receipt:
        review = permit.from_receipt(
            json.loads(args.reviewed_notice_receipt.read_bytes()), args.image
        )
    name = "evidence-probe-" + uuid4().hex
    subnet = ["--subnet", args.subnet] if args.subnet else []
    with ExitStack() as cleanup:
        network = docker("network", "create", "--internal", *subnet, name)
        cleanup.callback(docker, "network", "rm", network)
        fixture = cleanup.enter_context(
            subprocess.Popen(
                ["docker", *fixture_command(name, network, args)],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        )
        try:
            print(json.dumps(review), file=fixture.stdin, flush=True)
            directory = receive(fixture, "Evidence package preparation")
            volume = docker(
                "inspect",
                "--format",
                '{{range .Mounts}}{{if eq .Destination "/tmp"}}{{.Name}}{{end}}{{end}}',
                name,
            )
            if not re.fullmatch("[0-9a-f]{64}", volume):
                raise RuntimeError("missing private fixture volume")
            command = serving_command(name, volume, args.image, directory)
            with subprocess.Popen(
                ["docker", *command[:1], "--name", name + "-service", *command[1:]],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as service:
                try:
                    print("probe", file=fixture.stdin, flush=True)
                    check_verified(
                        receive(fixture, "signed Evidence answers"), bool(review)
                    )
                finally:
                    if service.poll() is None:
                        docker("stop", "--time=20", name + "-service")
                if service.wait(timeout=30) != 0:
                    raise RuntimeError("Evidence failed to drain")
            print("stopped", file=fixture.stdin, flush=True)
        finally:
            fixture.stdin.close()
            try:
                fixture.wait(timeout=30)
            except subprocess.TimeoutExpired:
                docker("stop", "--time=20", name)
                raise
        if fixture.returncode:
            raise RuntimeError("Evidence audit or fixture teardown failed")
    if review:
        print(
            "Verified signed permit review from an offline journey receipt, synthetic rejection and permit grant denial."
        )
    print(
        "Signed Evidence, access and release audit, denials and clean shutdown verified."
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        probe(
            Path("/bins"),
            Path("/tmp"),
            socket.gethostbyname(socket.gethostname()),
            serve=inside,
            review=json.loads(input()),
        )
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--image", type=image_id, required=True)
        parser.add_argument("--fixture-image", type=image_id, required=True)
        parser.add_argument("--python-root", type=Path, required=True)
        parser.add_argument("--binaries", type=Path, required=True)
        parser.add_argument(
            "--subnet", help="An unused RFC 1918 subnet for the internal Docker network"
        )
        parser.add_argument(
            "--reviewed-notice-receipt",
            type=Path,
            help="Replay a completed disposable production journey against the same image",
        )
        run(parser.parse_args())
