#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile a private launcher alongside the product's opt-in wallet/Postgres test fixture."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[4]
CRATE = ROOT / "crates/registry-evidence-oid4vci"


def build(output):
    # Use the exact locked test dependency graph, including test-only features. Rust's
    # fixture types are module-private. Compose one additional test in a disposable
    # source tree without writing to the product, Cargo manifests or checkout.
    result = subprocess.run(
        ["cargo", "test", "--locked", "--no-run", "-p", CRATE.name, "--features", "postgres-test",
         "--test", "inji_interoperability", "--message-format=json"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE)
    package = tomllib.loads((CRATE / "Cargo.toml").read_text())
    names = {n.replace("-", "_"): n for n in [*package["dependencies"], *package["dev-dependencies"],
                                               CRATE.name]}
    versions = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["dependencies"]
    libs = {}
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact["reason"] != "compiler-artifact":
            continue
        name = artifact["target"]["name"]
        if name not in names:
            continue
        spec = versions.get(names[name], {})
        if isinstance(spec, dict) and "version" in spec and "@" in artifact["package_id"]:
            if not artifact["package_id"].split("@")[-1].startswith(spec["version"].lstrip("=")):
                continue
        for path in artifact["filenames"]:
            if path.endswith((".rlib", ".so", ".dylib")):
                libs[name] = Path(path)
    deps = libs["registry_evidence_oid4vci"].parent
    with tempfile.TemporaryDirectory(prefix="flow-wallet-") as temp:
        root = Path(temp)
        tests = root / CRATE.relative_to(ROOT) / "tests"
        (tests / "operations").mkdir(parents=True)
        (root / "products").symlink_to(ROOT / "products")
        for entry in ("inji_interoperability.rs", "store_support"):
            (tests / entry).symlink_to(CRATE / "tests" / entry)
        fixture = CRATE / "tests/operations/wallet.rs"
        control = Path(__file__).with_name("fixture.rs").resolve()
        (tests / "operations/wallet.rs").write_bytes(
            fixture.read_bytes() + ('\ninclude!(' + json.dumps(str(control)) + ');\n').encode())
        args = ["rustc", "--edition=2021", "--test", "--cfg", 'feature="postgres-test"',
                "-L", "dependency=" + str(deps), "-o", output, tests / "inji_interoperability.rs"]
        if sys.platform == "darwin":
            # The participant runs outside Cargo, just like the other local Flow binaries.
            sys.path.insert(0, str(ROOT / "scripts"))
            try:
                import build_flow_local
            finally:
                sys.path.pop(0)
            artifacts = build_flow_local.resolve_aws_lc_fips_artifacts(result.stdout.decode().splitlines())
            args.extend(["-L", f"native={artifacts}"])
        for name, path in libs.items():
            args.extend(["--extern", f"{name}={path}"])
        subprocess.run(args, cwd=ROOT, check=True,
                       env=dict(os.environ,
                                **{"CARGO_BIN_EXE_evidence-oid4vci": str(deps.parent / "evidence-oid4vci")}))
        if sys.platform == "darwin":
            build_flow_local.prepare(output, artifacts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    build(parser.parse_args().output.resolve())
