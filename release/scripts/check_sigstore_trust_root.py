#!/usr/bin/env python3
"""Compare the Sigstore trust root compiled into rstack with the published one.

rstack checks release signatures offline, so it knows only the certificate
authorities, logs and time services in its own copy. When Sigstore changes its
trust root, or signs with a service that the copy does not name, the next
release needs the new copy before its signature uses that service.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
COMPILED_ROOT = ROOT / "crates/registry-rstack/sigstore/trusted_root.json"
REMEDY = (
    "Take the new copy as crates/registry-rstack/sigstore/README.md describes, and"
    " ship it in the next release."
)

# The services of the signing configuration, and where the trust root names them.
SERVICES = (
    ("rekorTlogUrls", "tlogs", "baseUrl"),
    ("caUrls", "certificateAuthorities", "uri"),
    ("tsaUrls", "timestampAuthorities", "uri"),
)


def errors(
    compiled: dict[str, Any], published: dict[str, Any], config: dict[str, Any]
) -> list[str]:
    found: list[str] = []
    changed = sorted(
        key
        for key in compiled.keys() | published.keys()
        if compiled.get(key) != published.get(key)
    )
    if changed:
        found.append(f"the published trust root differs in {', '.join(changed)}")
    for service, section, field in SERVICES:
        urls = [entry["url"] for entry in config.get(service, [])]
        if not urls:
            found.append(f"the signing configuration names no {service}")
        known = {entry[field] for entry in compiled[section]}
        found.extend(
            f"the signing configuration names {url}, which the compiled trust root"
            " does not know"
            for url in urls
            if url not in known
        )
    return found


def read_object(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_bytes())
    except ValueError as error:
        raise ValueError(f"{path} is not a JSON object: {error}") from error
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not a JSON object")
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published-root", type=Path, required=True)
    parser.add_argument("--signing-config", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        found = errors(
            read_object(COMPILED_ROOT),
            read_object(arguments.published_root),
            read_object(arguments.signing_config),
        )
    except ValueError as error:
        found = [str(error)]
    for error in found:
        print(f"error: {error}", file=sys.stderr)
    if found:
        print(REMEDY, file=sys.stderr)
        return 1
    print("The compiled Sigstore trust root is current.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
