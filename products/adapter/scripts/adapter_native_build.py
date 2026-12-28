# SPDX-License-Identifier: Apache-2.0
"""Build the exact native BReg executables and select their runtime library."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[3]
_cargo_spec = importlib.util.spec_from_file_location("cargo_runtime_library_path", REPO / "scripts/cargo_runtime_library_path.py")
cargo_runtime = importlib.util.module_from_spec(_cargo_spec)
_cargo_spec.loader.exec_module(cargo_runtime)


def cargo_metadata(environment):
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=REPO, env=environment))


def cargo_build(command, log_path, environment):
    with log_path.open("w") as log:
        result = subprocess.run(command, cwd=REPO, env=environment, stdout=log, check=False)
    lines = log_path.read_text().splitlines()
    if result.returncode:
        # Cargo's JSON stream contains rendered rustc diagnostics. Replay them
        # before a temporary build directory can be removed by its owner.
        sys.stderr.write(cargo_runtime.rendered_diagnostics(lines))
        raise SystemExit("native Cargo build failed; see compiler diagnostics above")
    return [json.loads(line) for line in lines if line.strip()]


def exact_fips_library(messages):
    directory = cargo_runtime.resolve_aws_lc_fips_artifacts(
        [json.dumps(message) for message in messages])
    build = next(message for message in messages if message.get("reason") == "build-script-executed"
        and "aws-lc-fips-sys@" in message.get("package_id", ""))
    library = next(name.removeprefix("dylib=") for name in build["linked_libs"]
        if name.startswith("dylib=aws_lc_fips_") and name.endswith("_crypto"))
    return directory / ("lib" + library + ".dylib")
