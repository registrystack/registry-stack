# SPDX-License-Identifier: Apache-2.0
"""End-to-end checks on the same synthetic databases across process changes."""

from argparse import ArgumentParser
from contextlib import closing
from http.client import HTTPConnection
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
from urllib.parse import urlsplit

import yaml

from bench import PRODUCTS, environment, launches, servers


def expect_refusal(command, reason, **extra_env):
    result = subprocess.run(
        command, env={**os.environ, **extra_env}, capture_output=True, timeout=40,
        check=False,
    )
    if (
        result.returncode != 1
        or f"registry-compact stopped: {reason}".encode() not in result.stderr
    ):
        raise RuntimeError("missing expected refusal: " + reason)


def wrong_caller(register, flow):
    with closing(HTTPConnection(flow.bind, timeout=5)) as client:
        client.request(
            "GET",
            f"/v1/runs/{flow.run_id}",
            headers={"Authorization": "Bearer " + register.token},
        )
        response = client.getresponse()
        data = response.read()
        if response.status != 401 or flow.run_id.encode() in data:
            raise RuntimeError("Coordinator did not safely refuse the register token")


def closed(fixtures):
    for name, fixture in fixtures.items():
        url = urlsplit(fixture.ready)
        try:
            with socket.create_connection((url.hostname, url.port), timeout=1):
                raise RuntimeError(f"{name} listener remained active")
        except ConnectionRefusedError:
            pass


class ExpectedExit(Exception):
    """The disposable compact child was deliberately stopped without draining."""


def qualify(bins):
    application = bins / "registry-compact"
    expect_refusal([application], "expected service.yaml")
    expect_refusal([application, "--development"], "expected service.yaml")
    expect_refusal([application, "--development", "dev.yaml"], "expected service.yaml")
    expect_refusal(
        [
            application,
            "--development",
            "service.yaml",
            "--runtime",
            "breg",
            "/a",
            "--runtime",
            "breg",
            "/b",
        ],
        "expected one absolute runtime file per product",
    )
    expect_refusal(
        [application, "--development", "service.yaml"],
        "platform.posture.conflict: ",
        REGISTRY_STACK_POSTURE="production",
    )
    print("Explicit assignment and posture checks passed", flush=True)
    with environment(bins, PRODUCTS, peer=True) as (fixtures, _):
        full = launches(bins, fixtures, "compact")
        expect_refusal(
            [*full[0], "--only", "unknown"], "product is not declared or selected"
        )
        expect_refusal(
            [*full[0], "--external-functions"], "no functions declared in service.yaml"
        )
        # In this private copy, a development-only product cannot authorize a listener.
        service = fixtures.service
        original = service.read_bytes()
        declaration = yaml.safe_load(original)
        moved = declaration["products"].pop("evidence")
        dev = service.with_name("dev.yaml")
        with dev.open("x") as stream:
            yaml.safe_dump({"products": {"evidence": moved}}, stream)
        try:
            service.write_text(yaml.safe_dump(declaration))
            expect_refusal(full[0], "product is not declared or selected")
        finally:
            dev.unlink()
            service.write_bytes(original)
        closed(fixtures)
        print("An Evidence entry in dev.yaml could not extend service.yaml", flush=True)
        with socket.socket() as conflict:
            conflict.bind(("127.0.0.1", urlsplit(fixtures["casework"].url).port))
            conflict.listen()
            trimmed = yaml.safe_load(original)
            trimmed["products"]["coordinator"]["projects"].pop("read-contact")
            try:
                service.write_text(yaml.safe_dump(trimmed))
                expect_refusal(
                    full[0], "coordinator: workflows differ from service.yaml"
                )
            finally:
                service.write_bytes(original)
            workflow = service.parent / "coordinator/workflow/workflow.yaml"
            contents = workflow.read_bytes()
            revised = yaml.safe_load(contents)
            revised["project"]["version"] = "2"
            try:
                workflow.write_text(yaml.safe_dump(revised))
                expect_refusal(
                    full[0], "coordinator: workflows differ from service.yaml"
                )
            finally:
                workflow.write_bytes(contents)
            print(
                "Stale Coordinator membership and definition refused before bind",
                flush=True,
            )
            expect_refusal(full[0], "casework: could not bind")
        closed(fixtures)
        print(
            "Bind conflict stopped the host before any product started",
            flush=True,
        )
        register = fixtures["breg"]
        flow = fixtures["coordinator"]
        single = yaml.safe_load(original)
        single["products"] = {"breg": single["products"]["breg"]}
        shutil.copyfile(register.config, service.parent / "breg/directory/runtime.yaml")
        try:
            service.write_text(yaml.safe_dump(single))
            with servers([[application, "--development", service]], {"breg": register}):
                register.verify()
                closed({p: f for p, f in fixtures.items() if p != "breg"})
        finally:
            service.write_bytes(original)
        print("BReg-only host left four other listeners closed", flush=True)
        original = None
        casework = fixtures["casework"]
        finished = False
        for layout in (
            "standalone",
            "compact",
            "crash",
            "isolated",
            "split",
            "finish",
            "standalone",
        ):
            if layout == "crash":
                try:
                    with servers(full, fixtures) as (children, _):
                        for fixture in fixtures.values():
                            fixture.verify()
                        (child,) = children
                        child.kill()
                        if child.wait(timeout=10) != -signal.SIGKILL:
                            raise RuntimeError("unexpected compact exit")
                        raise ExpectedExit
                except ExpectedExit:
                    closed(fixtures)
                    print("Hard stop closed all five listeners", flush=True)
                continue
            placement = "compact" if layout == "finish" else layout
            with servers(launches(bins, fixtures, placement), fixtures):
                for fixture in fixtures.values():
                    if finished and fixture is casework:
                        casework.verify_finished()
                    else:
                        fixture.verify()
                wrong_caller(register, flow)
                flow.handoff()
                if layout == "finish":
                    casework.finish()
                    finished = True
                current = (register.record_id, flow.run_id)
                if original is not None and current != original:
                    raise RuntimeError("durable work changed identity")
                original = current
            closed(fixtures)
            print(
                placement,
                "passed all five checks, wrong caller refusal and peer read",
                flush=True,
            )
        print(
            "Standalone recovered the exact answer to the original review", flush=True
        )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", required=True, type=Path)
    qualify(parser.parse_args().binaries.resolve())
