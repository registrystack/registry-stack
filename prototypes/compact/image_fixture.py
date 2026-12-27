# SPDX-License-Identifier: Apache-2.0
"""Shared Docker helpers for disposable service image checks."""

import argparse
import json
import re
import select
import subprocess


def docker(*args, timeout=90):
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def receive(worker, stage):
    if select.select([worker.stdout], [], [], 300)[0]:
        try:
            return json.loads(worker.stdout.readline())
        except ValueError:
            pass
    raise RuntimeError(f"fixture failed during {stage}")


def python_home(root):
    homes = {p.resolve().parents[1] for p in root.glob("*/bin/python3.13")}
    if len(homes) != 1:
        raise ValueError(
            "expected one Linux Python 3.13 installation under --python-root"
        )
    return homes.pop()


def image_id(value):
    if not re.fullmatch("sha256:[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("pass the full local Docker image ID")
    return value
