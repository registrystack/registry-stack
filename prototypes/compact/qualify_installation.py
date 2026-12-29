# SPDX-License-Identifier: Apache-2.0
"""Check the reviewed operator path with real product runtimes and disposable data."""

from argparse import ArgumentParser
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys

import yaml

from bench import PRODUCTS, environment, launches, servers
from qualify import closed, wrong_caller

INSTALL = Path(__file__).resolve().with_name("deployment.py")


@contextmanager
def replace(path, contents):
    old = path.read_bytes()
    try:
        path.write_bytes(contents)
        yield
    finally:
        path.write_bytes(old)


def invoke(command, refuse=None):
    run = subprocess.run(command, capture_output=True, timeout=40, check=False)
    if refuse is not None:
        if run.returncode != 1 or refuse.encode() not in run.stderr or run.stdout:
            raise RuntimeError("Expected installation refusal: " + refuse)
        return None
    if run.returncode or run.stderr:
        # Native diagnostic payloads and runtime files are private.
        for prefix in (b"Installation refused: ", b"registry-compact stopped: "):
            if run.stderr.startswith(prefix):
                raise RuntimeError(run.stderr.decode().strip())
        raise RuntimeError("Expected a successful review of prepared inputs")
    return json.loads(run.stdout)


def cli(bins, fixtures, layout, action="plan", *options):
    return [
        sys.executable,
        INSTALL,
        action,
        "--development",
        fixtures.service,
        "--binaries",
        bins,
        "--layout",
        layout,
        *(
            arg
            for name, fixture in fixtures.items()
            for arg in ("--runtime", name, fixture.config)
        ),
        *options,
    ]


def qualify(bins):
    with environment(bins, PRODUCTS) as (fixtures, _):
        manifest = launches(bins, fixtures, "compact")[0]
        inspected = invoke([manifest[0], "--inspect", *manifest[1:]])
        assert sorted(inspected["products"]) == sorted(fixtures)
        for product in inspected["products"].values():
            assert product["packageDigest"] and product["runtimeDigest"]
        closed(fixtures)
        print("Four runtime inputs verified", flush=True)
        register = fixtures["breg"]
        service = fixtures.service
        runtime = register.config
        review = invoke(cli(bins, fixtures, "standalone"))
        for asset, reason in (
            (service.parent / "breg/directory/registry.yaml", "breg: package differs"),
            (
                service.parent / "casework/project/casework.yaml",
                "casework: package differs",
            ),
            (
                next((service.parent / "notifications/project/templates").rglob("*.j2")),
                "notifications: package differs",
            ),
            (
                fixtures["evidence"].config.parent.parent
                / "project/functions/derive-adult-status.rhai",
                "evidence: package differs",
            ),
        ):
            with replace(asset, asset.read_bytes() + b"\n"):
                invoke(cli(bins, fixtures, "standalone"), reason)
        closed(fixtures)
        bound = cli(bins, fixtures, "standalone", "run", "--approved", review["digest"])
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", int(register.bind.rsplit(":", 1)[-1])))
            occupied.listen()
            invoke(bound, "listener in use")
        closed(fixtures)
        with replace(runtime, runtime.read_bytes() + b"\n"):
            invoke(bound, "changed")
        with replace(service, service.read_bytes() + b"\n"):
            invoke(bound, "changed")
        invoke(
            cli(bins, fixtures, "split", "run", "--approved", review["digest"]),
            "changed",
        )
        for field, reason in (("listener", "listener"), ("audit", "audit")):
            copy = yaml.safe_load(runtime.read_bytes())
            key = "bind" if field == "listener" else "path"
            copy[field][key] = yaml.safe_load(fixtures["casework"].config.read_bytes())[
                field
            ][key]
            with replace(runtime, yaml.safe_dump(copy).encode()):
                invoke(cli(bins, fixtures, "standalone"), reason)
        closed(fixtures)
        print(
            "Placement, input drift and resource collisions rejected before startup",
            flush=True,
        )
        original = None
        one = yaml.safe_load(service.read_bytes())
        one["products"] = {"breg": one["products"]["breg"]}
        with replace(service, yaml.safe_dump(one).encode()):
            option = [
                "--development",
                service,
                "--binaries",
                bins,
                "--layout",
                "split",
                "--runtime",
                "breg",
                runtime,
            ]
            single = invoke([sys.executable, INSTALL, "plan", *option])
            assert set(single["units"]) == {"breg"} and "host" not in single
            with servers(
                [
                    [
                        sys.executable,
                        INSTALL,
                        "run",
                        *option,
                        "--approved",
                        single["digest"],
                    ]
                ],
                {"breg": register},
            ):
                register.verify()
                closed({p: f for p, f in fixtures.items() if p != "breg"})
        print("BReg alone opened no other product or Function listeners", flush=True)
        for layout in ("standalone", "split", "isolated"):
            plan = invoke(cli(bins, fixtures, layout))
            run = cli(bins, fixtures, layout, "run", "--approved", plan["digest"])
            peers = {p: f for p, f in fixtures.items() if p != "evidence"}
            units = [[*run, "--unit", u] for u in plan["units"] if u != "evidence"]
            issuer = {"evidence": fixtures["evidence"]}
            start = [*run, "--unit", "evidence"]
            with servers(units, peers) as (children, _):
                for _ in range(2):
                    closed(issuer)
                    with servers([start], issuer):
                        issuer["evidence"].request()
                        issuer["evidence"].verify()
                        invoke(start, "owner")
                    closed(issuer)
                    for peer in peers.values():
                        peer.request()
                        peer.verify()
                    assert all(child.poll() is None for child in children)
            closed(fixtures)
            print(layout, "restarted Evidence independently", flush=True)
        for layout in ("standalone", "split", "isolated", "compact", "standalone"):
            plan = invoke(cli(bins, fixtures, layout))
            run = cli(bins, fixtures, layout, "run", "--approved", plan["digest"])
            with servers([run], fixtures) as (_, ready_ms):
                invoke(run, "owner")
                for fixture in fixtures.values():
                    fixture.verify()
                wrong_caller(register, fixtures["casework"])
                current = register.record_id, register.revision_id
                if original is not None:
                    assert current == original
                original = current
            closed(fixtures)
            print(
                layout,
                "passed ownership, access and retained work checks",
                f"({ready_ms:.0f} ms to readiness)",
                flush=True,
            )


def qualify_native(bins):
    """Run each product from its own runtime in a fresh one-project tree."""
    for name in PRODUCTS:
        with environment(bins, (name,)) as (fixtures, _):
            service = fixtures.service
            fixture = fixtures[name]
            if name == "breg":
                # Check the conventional directory form in the operator guide.
                option = [
                    "--development",
                    service,
                    "--binaries",
                    bins,
                    "--runtimes",
                    service.parent,
                    "--layout",
                    "split",
                ]
                plan = invoke([sys.executable, INSTALL, "plan", *option])
                assert set(plan["products"]) == {name}
                with servers(
                    [
                        [
                            sys.executable,
                            INSTALL,
                            "run",
                            *option,
                            "--approved",
                            plan["digest"],
                        ]
                    ],
                    fixtures,
                ):
                    fixture.verify()
            # The disposable service was used during preparation only. Never
            # hand it, or even its path, to the existing product executable.
            service.rename(service.with_suffix(".saved"))
            assert not service.exists()
            assert all(
                not (service.parent / peer).exists()
                for peer in PRODUCTS
                if peer != name
            )
            with servers(launches(bins, fixtures, "standalone"), fixtures):
                fixture.verify()
            closed(fixtures)
            print(
                name,
                "passed from its own runtime without a service declaration",
                flush=True,
            )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument(
        "--native",
        action="store_const",
        dest="check",
        const=qualify_native,
        help="run standalone products without service.yaml",
    )
    parser.set_defaults(check=qualify)
    args = parser.parse_args()
    args.check(args.binaries.resolve())
