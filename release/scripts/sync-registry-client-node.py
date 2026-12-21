#!/usr/bin/env python3
"""Materialize the unified Node client facades from their owning bindings."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "crates" / "registry-stack-client-node"
COMPATIBILITY = ROOT / "crates" / "registry-stack-client" / "compatibility.json"
PRODUCTS = {
    "discovery": ROOT / "crates" / "registry-discovery-client-node",
    "evidence": ROOT / "crates" / "registry-evidence-client-node",
    "breg": ROOT / "crates" / "registry-breg-client-node",
    "casework": ROOT / "crates" / "registry-casework-client-node",
    "messaging": ROOT / "crates" / "registry-messaging-client-node",
    "scheduling": ROOT / "crates" / "registry-scheduling-client-node",
    "render": ROOT / "crates" / "registry-render-client-node",
    "coordinator": ROOT / "crates" / "registry-coordinator-client-node",
    "documents": ROOT / "crates" / "registry-documents-client-node",
}
# napi-rs platform package name to the Rust target triple it carries, following the
# convention swc, rolldown, and oxc use for their own platform package READMEs.
PLATFORM_TRIPLES = {
    "darwin-arm64": "aarch64-apple-darwin",
    "linux-arm64-gnu": "aarch64-unknown-linux-gnu",
    "linux-x64-gnu": "x86_64-unknown-linux-gnu",
}
PLATFORM_README = """# `@registrystack/client-node-{platform}`

This is the **{triple}** native binary package for
[`@registrystack/client-node`](https://www.npmjs.com/package/@registrystack/client-node).
It is installed automatically as an optional dependency of that package at the
same version. Do not depend on it directly. See
https://github.com/registrystack/registry-stack for details.
"""

LOADER_ONLY_DECLARATION = re.compile(
    rb"\n/\*\*(?:\n \*[^\n]*)+\n \*/\n"
    rb"export declare const __napiBindingTarget:[^\n]+\n"
)


def unified_index_declaration(source: Path) -> bytes:
    declaration = source.read_bytes()
    if b"export declare const __napiBindingTarget:" not in declaration:
        return declaration
    declaration, replacements = LOADER_ONLY_DECLARATION.subn(b"", declaration)
    if replacements != 1:
        raise ValueError(
            f"could not remove the generated loader-only declaration from {source}"
        )
    return declaration


def compatibility_metadata(version: str) -> bytes:
    metadata = json.loads(COMPATIBILITY.read_text(encoding="utf-8"))
    package = metadata.get("sdkPackage")
    if (
        metadata.get("schemaVersion") != "registry-stack.sdk-compatibility.v1"
        or not isinstance(package, dict)
        or package.get("name") != "registry-stack-client"
        or not isinstance(package.get("version"), str)
        or not isinstance(metadata.get("namespaces"), dict)
    ):
        raise ValueError(f"malformed SDK compatibility metadata: {COMPATIBILITY}")
    package["version"] = version
    return (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode()


def expected_files() -> dict[Path, bytes]:
    files: dict[Path, bytes] = {}
    license_text = (ROOT / "LICENSE").read_bytes()
    third_party_notices = (ROOT / "THIRD_PARTY_NOTICES").read_bytes()
    for destination in (
        TARGET,
        TARGET / "npm" / "darwin-arm64",
        TARGET / "npm" / "linux-arm64-gnu",
        TARGET / "npm" / "linux-x64-gnu",
        ROOT / "crates" / "registry-breg-client-node",
        ROOT / "crates" / "registry-casework-client-node",
        ROOT / "crates" / "registry-messaging-client-node",
        ROOT / "crates" / "registry-scheduling-client-node",
        ROOT / "crates" / "registry-coordinator-client-node",
        ROOT / "crates" / "registry-documents-client-node",
        ROOT / "crates" / "registry-render-client-node",
        ROOT / "crates" / "registry-breg-client-py",
        ROOT / "crates" / "registry-casework-client-py",
        ROOT / "crates" / "registry-messaging-client-py",
        ROOT / "crates" / "registry-scheduling-client-py",
        ROOT / "crates" / "registry-coordinator-client-py",
        ROOT / "crates" / "registry-render-client-py",
        ROOT / "crates" / "registry-stack-client-py",
    ):
        files[destination / "LICENSE"] = license_text
    # The root TARGET README is authored by hand; only the platform packages, which
    # npm always includes a README.md for regardless of `files`, get one generated.
    for platform, triple in PLATFORM_TRIPLES.items():
        files[TARGET / "npm" / platform / "README.md"] = PLATFORM_README.format(
            platform=platform, triple=triple
        ).encode()
        files[TARGET / "npm" / platform / "THIRD_PARTY_NOTICES"] = (
            third_party_notices
        )
    for product, source in PRODUCTS.items():
        destination = TARGET / product
        files[destination / "client.js"] = (source / "client.js").read_bytes()
        files[destination / "client.d.ts"] = (source / "client.d.ts").read_bytes()
        files[destination / "index.d.ts"] = unified_index_declaration(
            source / "index.d.ts"
        )
        files[destination / "index.js"] = (
            "'use strict';\n\n"
            f"module.exports = require('../native').load('{product}');\n"
        ).encode()
    package = json.loads((TARGET / "package.json").read_text(encoding="utf-8"))
    version = package.get("version")
    if not isinstance(version, str):
        raise ValueError(f"missing package version: {TARGET / 'package.json'}")
    files[TARGET / "compatibility.json"] = compatibility_metadata(version)
    return files


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    mismatches = []
    for path, expected in expected_files().items():
        if args.check:
            if not path.is_file() or path.read_bytes() != expected:
                mismatches.append(path.relative_to(ROOT))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(expected)
    if mismatches:
        for path in mismatches:
            print(f"generated Registry client facade is stale: {path}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
