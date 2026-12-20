# SPDX-License-Identifier: Apache-2.0
"""Exercise a real Coordinator workflow with its separate development function host."""

from argparse import ArgumentParser
from contextlib import closing, contextmanager
from http.client import HTTPConnection
import json
import os
import sys
from pathlib import Path
import secrets
import shutil
import tempfile
import time

from bench import (
    PRODUCTS,
    deployment,
    environment,
    order,
    postgres_memory,
    readings,
    sample,
    servers,
)
from common import free_port

sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "deploy/examples/service-runtime")
)
import functions_host


def host_environment(root):
    return functions_host.environment(root, shutil.which("node"))


def startup(port):
    with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
        conn.request("POST", "/functions/digest-application", body=b"{}")
        if conn.getresponse().status != 401:
            raise RuntimeError(
                "The function host must refuse a missing Coordinator key"
            )


@contextmanager
def host(root, service, port, key):
    # Each trial runs its freshly built sample once, without a separate review.
    env = host_environment(root)
    plan = functions_host.build(root, service, port, env)
    with functions_host.serve(root, plan, key.encode("ascii"), env) as child:
        startup(port)
        yield child


def run(bins, pairs, cycles):
    os.umask(0o077)
    for pair in range(pairs):
        for layout in order(["standalone", "compact"], pair):
            port = free_port()
            key = secrets.token_urlsafe(32)
            connection = (f"http://127.0.0.1:{port}/", key)
            with tempfile.TemporaryDirectory(prefix="functions-") as folder:
                with (
                    environment(
                        bins, PRODUCTS, function=connection, seed_layout=layout
                    ) as (fixtures, (_, db_pid)),
                    host(Path(folder), fixtures.service, port, key) as node,
                ):
                    commands, _, workers = deployment(
                        bins, [fixtures], layout, 10, None
                    )
                    with servers(commands, fixtures, workers) as (children, _):
                        flow = fixtures["coordinator"]
                        # Each probe includes a start, poll, exact answer, idempotent
                        # replay and original timer check. No bare JS timing claims.
                        for _ in range(cycles):
                            flow.digest()
                        for fixture in fixtures.values():
                            fixture.verify()
                        time.sleep(1)
                        services = readings(children)
                        functions = sample(node.pid)
                        result = {
                            "pair": pair + 1,
                            "layout": layout,
                            "successful_workflows": cycles,
                            "platform": sys.platform,
                            "rust_processes": len(children),
                            "rust_memory": services["memory"],
                            "functions_memory": functions["memory"],
                            "total_memory": services["memory"] + functions["memory"],
                            "postgres_memory": postgres_memory(db_pid)
                            if sys.platform.startswith("linux")
                            else None,
                        }
                print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", required=True, type=Path)
    parser.add_argument("--pairs", type=int, default=1)
    parser.add_argument("--cycles", type=int, default=3)
    args = parser.parse_args()
    if min(args.pairs, args.cycles) < 1:
        parser.error("Use positive sizes")
    run(args.binaries.resolve(), args.pairs, args.cycles)
