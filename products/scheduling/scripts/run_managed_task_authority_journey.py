#!/usr/bin/env python3
"""Run the managed Scheduling task-authority journey and refuse a vacuous pass.

The ThunderID own-provider journey, with a managed Scheduling runtime, binds one
task agent to one Casework assertion issuer through `rstack dev`. Its hook step
checks four outcomes in order and stops the run with a harness failure if any
differs:

- an exchanged bearer whose issuer binding is absent or wrong: 401 at
  `token-assertion-issuer`;
- an ordinary hold without a task grant: 403 at `task-grant-missing`;
- a hold and confirm under the exact grant: 201 and 201, with the signed
  confirmed appointment received by the run's hook sink;
- a write after the task authority stops: 503 `service.unavailable`.

A zero exit alone does not prove those checks ran. This script also requires
the strict ThunderID run record, a `pass` row for every journey step of the
Scheduling cell (so the hook step is neither skipped nor unexercised), the files
only the managed controls write, a clean cleanup, and no container left under
the run's prefix.

Usage:
  run_managed_task_authority_journey.py --bin-dir DIR --out DIR
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
JOURNEYS = ROOT / "products/platform/journeys"
TABLE = JOURNEYS / "expected-failures-thunderid.yaml"
JOURNEY = "own-provider-thunderid"
PRODUCT = "scheduling"

# Written only by the managed branch of the composed Scheduling check: the
# unbound and wrong-authority controls, the bound run, and its projected live
# Casework status binding.
MANAGED_EVIDENCE = (
    "unbound-scheduling.json",
    "wrong-authority-scheduling.json",
    "managed-scheduling.json",
    "managed-status-binding.json",
)


def journey_steps() -> list[str]:
    table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
    return list(table["journeys"][JOURNEY]["steps"])


def journey_command(bin_dir: Path, out: Path) -> list[str]:
    return [
        str(JOURNEYS / "own-provider.sh"),
        "--issuer", "thunderid",
        "--product", PRODUCT,
        "--scheduling-runtime", "managed",
        "--bin-dir", str(bin_dir),
        "--expected", str(TABLE),
        "--strict",
        "--out", str(out),
    ]


def docker_containers(names: list[str]) -> list[str]:
    """Return those of NAMES that still exist as containers."""
    remaining = []
    for name in names:
        listed = subprocess.run(
            ["docker", "ps", "--all", "--filter", f"name=^{name}$", "--format", "{{.Names}}"],
            check=True, capture_output=True, text=True,
        )
        remaining.extend(line for line in listed.stdout.splitlines() if line)
    return remaining


def verify(out: Path, containers: Callable[[list[str]], list[str]] = docker_containers) -> list[str]:
    """Return every reason the run in OUT does not prove the four outcomes."""
    problems: list[str] = []
    try:
        record = json.loads((out / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return [f"no readable run record: {error}"]

    expected = {
        "journey": JOURNEY,
        "strict": True,
        "products": [PRODUCT],
        "exitStatus": 0,
        "harnessFailure": None,
    }
    for key, value in expected.items():
        if record.get(key) != value:
            problems.append(f"run record {key} is {record.get(key)!r}, not {value!r}")
    if record.get("cleanup", {}).get("failures") != []:
        problems.append(f"cleanup reported failures: {record.get('cleanup')!r}")
    if record.get("leftovers") != []:
        problems.append(f"cleanup left resources: {record.get('leftovers')!r}")

    try:
        with (out / "cells.tsv").open(encoding="utf-8", newline="") as handle:
            rows = [row for row in csv.DictReader(handle, delimiter="\t") if row["product"] == PRODUCT]
    except (OSError, KeyError) as error:
        rows = []
        problems.append(f"no readable cell rows: {error}")
    for step in journey_steps():
        outcomes = [row["outcome"] for row in rows if row["step"] == step]
        if outcomes != ["pass"]:
            problems.append(f"step {step} recorded {outcomes or 'nothing'}, not one pass")

    composed = out / "work" / PRODUCT / "composed"
    for name in MANAGED_EVIDENCE:
        path = composed / name
        if not path.is_file() or path.stat().st_size == 0:
            problems.append(f"managed control evidence {name} is missing")

    # The containers this run started. The name prefix is shared by every
    # journey run on a host, so only the recorded names are checked.
    try:
        started = [
            name for name in (out / "containers.txt").read_text(encoding="utf-8").splitlines() if name
        ]
    except OSError as error:
        started = []
        problems.append(f"no readable container list: {error}")
    if not started and not problems:
        problems.append("the run recorded no container, so it did not start its PostgreSQL")
    remaining = containers(started) if started else []
    if remaining:
        problems.append(f"containers remain after the run: {', '.join(remaining)}")
    return problems


def main(
    argv: list[str] | None = None,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    containers: Callable[[list[str]], list[str]] = docker_containers,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin-dir", type=Path, required=True, help="directory of the built binaries")
    parser.add_argument("--out", type=Path, required=True, help="new run directory")
    arguments = parser.parse_args(argv)

    status = run(journey_command(arguments.bin_dir, arguments.out), check=False).returncode
    problems = verify(arguments.out, containers=containers)
    if status != 0:
        problems.insert(0, f"the journey exited with status {status}")
    for problem in problems:
        print(f"managed Scheduling task-authority journey: {problem}", file=sys.stderr)
    if problems:
        return 1
    print("managed Scheduling task-authority journey: all four outcomes verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
