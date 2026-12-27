#!/usr/bin/env python3
"""Run a Cargo CI command for a JSON package list without shell interpolation.

`clippy` checks CI_RUST_PACKAGES with one command. `test` runs each entry of
CI_RUST_RUNS, the parts that ci_changes.py gives a rust-tests job. The parts
share one target directory. A part that fails does not stop the next one, and
the job fails at the end with the name of every part that failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from collections.abc import Iterable, Mapping
from typing import Any

from rust_tests import feature_closure


PACKAGE_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
FEATURE_NAME = re.compile(r"^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
TARGET_NAME = re.compile(r"^(?:lib|test:[A-Za-z0-9_-]+)$")
RUN_KEYS = {"name", "packages", "features", "only", "skip"}


def package_args(raw_packages: str) -> list[str]:
    return package_flags(json.loads(raw_packages), "CI_RUST_PACKAGES")


def package_flags(packages: Any, source: str) -> list[str]:
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"{source} must be a non-empty JSON array")
    if not all(
        isinstance(package, str) and PACKAGE_NAME.fullmatch(package)
        for package in packages
    ):
        raise ValueError(f"{source} contains an invalid Cargo package name")
    return [argument for package in packages for argument in ("-p", package)]


def command_args(command: str, packages: list[str], all_features: bool) -> list[str]:
    args = ["cargo", command, "--locked"]
    if command == "clippy":
        args.append("--all-targets")
    args.extend(packages)
    if all_features:
        args.append("--all-features")
    if command == "clippy":
        args.extend(("--", "-D", "warnings"))
    return args


def remaining_target_flags(
    metadata: Mapping[str, Any], package: str, features: Iterable[str], skip: Iterable[str]
) -> list[str]:
    """Name every target a plain `cargo test` of the package builds, but `skip`.

    Doctests need their own command, so `doctested` reports them apart.
    """
    manifest = next(entry for entry in metadata["packages"] if entry["name"] == package)
    enabled = feature_closure(
        manifest["features"],
        {feature.split("/", 1)[1] for feature in features if feature.startswith(f"{package}/")},
        default_features=True,
    )
    unused = set(skip)
    flags = ["--bins", "--examples"]
    for target in manifest["targets"]:
        kind = target["kind"][0]
        if kind == "test":
            name = f"test:{target['name']}"
        elif kind in ("example", "bin", "custom-build"):
            continue
        else:
            name = "lib"
        if name in unused:
            unused.discard(name)
            continue
        if target["test"] and enabled.issuperset(target.get("required-features") or ()):
            flags.extend(["--lib"] if name == "lib" else ["--test", target["name"]])
    if unused:
        raise ValueError(f"{package} has no target {sorted(unused)} to skip")
    return flags


def doctested(metadata: Mapping[str, Any], package: str) -> bool:
    manifest = next(entry for entry in metadata["packages"] if entry["name"] == package)
    return any(target["doctest"] for target in manifest["targets"])


def test_commands(
    run: Mapping[str, Any], all_features: bool, metadata: Mapping[str, Any]
) -> list[list[str]]:
    """Return the Cargo commands of one part."""
    if not isinstance(run, Mapping) or set(run) != RUN_KEYS:
        raise ValueError("CI_RUST_RUNS contains an incomplete run")
    packages = package_flags(run["packages"], "CI_RUST_RUNS")
    if not all(FEATURE_NAME.fullmatch(feature) for feature in run["features"]):
        raise ValueError("CI_RUST_RUNS contains an invalid Cargo feature")
    if not all(TARGET_NAME.fullmatch(target) for target in (*run["only"], *run["skip"])):
        raise ValueError("CI_RUST_RUNS contains an invalid Cargo target")
    base = command_args("test", packages, all_features)
    if run["features"]:
        base.extend(("--features", ",".join(run["features"])))
    if not run["only"] and not run["skip"]:
        return [base]
    if len(run["packages"]) != 1 or (run["only"] and run["skip"]):
        raise ValueError("CI_RUST_RUNS may name targets of one package, to run or to skip")
    if run["only"]:
        flags = [
            flag
            for target in run["only"]
            for flag in (["--lib"] if target == "lib" else ["--test", target.split(":", 1)[1]])
        ]
        return [[*base, *flags]]
    package = run["packages"][0]
    commands = [[*base, *remaining_target_flags(metadata, package, run["features"], run["skip"])]]
    if doctested(metadata, package):
        commands.append([*base, "--doc"])
    return commands


def run_tests(raw_runs: str, all_features: bool) -> list[str]:
    runs = json.loads(raw_runs)
    if not isinstance(runs, list) or not runs:
        raise ValueError("CI_RUST_RUNS must be a non-empty JSON array")
    metadata = json.loads(
        subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True, capture_output=True, text=True,
        ).stdout
    )
    # Read every run before the first one starts.
    planned = [(run["name"], test_commands(run, all_features, metadata)) for run in runs]
    results = []
    for name, commands in planned:
        print(f"::group::Rust tests ({name})", flush=True)
        started = time.monotonic()
        passed = True
        for command in commands:
            print("+", *command, flush=True)
            passed = subprocess.run(command, check=False).returncode == 0 and passed
        print("::endgroup::", flush=True)
        results.append((name, passed, time.monotonic() - started))
    for name, passed, seconds in results:
        print(f"{'passed' if passed else 'FAILED'}  {name}  {seconds:.0f} s", flush=True)
    return [name for name, passed, _ in results if not passed]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("clippy", "test"))
    args = parser.parse_args()

    raw_all_features = os.environ.get("CI_RUST_ALL_FEATURES", "false")
    if raw_all_features not in {"true", "false"}:
        raise ValueError("CI_RUST_ALL_FEATURES must be true or false")
    all_features = raw_all_features == "true"
    if args.command == "test":
        failed = run_tests(os.environ.get("CI_RUST_RUNS", "null"), all_features)
        if failed:
            print(f"::error::Rust tests failed: {', '.join(failed)}", flush=True)
            raise SystemExit(1)
        return
    packages = package_args(os.environ.get("CI_RUST_PACKAGES", ""))
    subprocess.run(
        command_args(args.command, packages, all_features),
        check=True,
    )


if __name__ == "__main__":
    main()
