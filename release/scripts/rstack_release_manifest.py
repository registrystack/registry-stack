#!/usr/bin/env python3
"""Print the rstack view of a release manifest built from the real inventory.

The payload names and kinds come from the release candidate's own payload
inventory for the version, and the components document from
`rstack_components.build_component_manifest`, exactly as the candidate builds
them. Only sizes, digests and the release identity are synthetic. The
registry-rstack tests parse this output, so a mismatch between the release
tooling and the rstack validator fails a pull request instead of a candidate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_candidate  # noqa: E402
import rstack_components  # noqa: E402


def sample_release_manifest(version: str) -> dict[str, Any]:
    inventory = release_candidate._release_payload_inventory(version)
    payloads = [
        {
            "name": name,
            "kind": kind,
            "size": index + 1,
            "sha256": hashlib.sha256(name.encode()).hexdigest(),
        }
        for index, (name, kind) in enumerate(sorted(inventory.items()))
    ]
    return {
        "schema_version": release_candidate.V3_SCHEMA_VERSION,
        "repository": "registrystack/registry-stack",
        "release": {
            "tag": f"v{version}",
            "version": version,
            "source_sha": "0" * 40,
            "release_id": "rehearsal",
        },
        "payloads": payloads,
        "components": rstack_components.build_component_manifest(version, payloads),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        document = sample_release_manifest(args.version)
    except ValueError as exc:
        parser.exit(2, f"rstack release manifest: {exc}\n")
    sys.stdout.write(json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
