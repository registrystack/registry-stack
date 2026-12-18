#!/usr/bin/env python3
"""Refuse image advisory baselines whose recorded source no longer builds the image.

Each exception in `release/security/<image>-advisory-baseline.json` names the
source revision its evidence was collected from. The baselines bind the
image's application layer, so any change to what goes into that layer after
the renewal makes the strict candidate check fail. This check finds that
with git alone, in seconds, before a candidate is requested: a baseline is
stale when anything under the release build inputs changed between its
recorded revision and the checkout. The inputs are one list for every image:
the shared toolchain and recipe files, the workspace crates outside their
`tests/` folders, the image recipes, and the Functions host folder. A change
there may or may not move a given layer, so a refusal means "renew", never
"the image changed". Every release renews, so over-counting costs nothing.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_candidate  # noqa: E402

# What a release image build reads: the toolchain, the locked dependency
# graph, the binary and image recipes, the files each image copies, the
# workspace crates, and the Functions host, whose recipe lives in its folder.
INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
    ".cargo",
    "LICENSE",
    "THIRD_PARTY_NOTICES",
    "crates",
    "deploy/examples/business-registration",
    "release/docker",
    "release/glibc-floor.env",
    "release/requirements/ziglang-0.12.1.txt",
    "release/scripts/build-release-binaries.sh",
    "release/scripts/build-release-image.sh",
    "release/scripts/install-runtime-packages.sh",
    "release/scripts/zig-glibc-compiler",
    "release/scripts/zig-glibc-toolchain.sh",
    ":(glob,exclude)**/tests/**",
)
REMEDY = (
    "Renew the advisory evidence: run the evidence-only release rehearsal, then"
    " `registry-release renew-advisory-baselines`, as release/OPERATIONS.md describes."
)


class SourceCheckError(RuntimeError):
    pass


def recorded_revisions(baseline: dict) -> set[str]:
    return {
        exception["exposure_assertion"]["reference_source_revision"]
        for exception in baseline.get("exceptions", [])
        if "reference_source_revision" in exception.get("exposure_assertion", {})
    }


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )


def stale_baselines(root: Path, images: set[str], *, head: str = "HEAD") -> list[str]:
    """Return one finding per image whose recorded source no longer builds it."""

    findings = []
    for image in sorted(images):
        path = release_candidate.advisory_baseline_path(root, image)
        baseline = json.loads(path.read_text(encoding="utf-8"))
        revisions = recorded_revisions(baseline)
        if not revisions:
            continue
        for revision in sorted(revisions):
            if _git(root, "cat-file", "-e", f"{revision}^{{commit}}").returncode != 0:
                findings.append(
                    f"{image}: recorded source {revision} is not in this checkout's history"
                )
                continue
            changed = _git(root, "diff", "--name-only", revision, head, "--", *INPUTS)
            if changed.returncode != 0:
                raise SourceCheckError(f"git diff failed for {image}: {changed.stderr.strip()}")
            paths = changed.stdout.split()
            if paths:
                shown = ", ".join(paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")
                findings.append(
                    f"{image}: its inputs changed after the recorded source {revision[:12]} ({shown})"
                )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--version", required=True)
    parser.add_argument("--unit")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        images = release_candidate.check_image_onboarding(root, args.version, unit=args.unit)
        findings = stale_baselines(root, images)
    except (release_candidate.CandidateError, SourceCheckError, OSError, ValueError) as exc:
        parser.exit(2, f"advisory baseline sources: {exc}\n")
    if findings:
        print("Advisory baselines are stale for this source:", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        print(REMEDY, file=sys.stderr)
        return 1
    print(f"advisory baseline sources current for {' '.join(sorted(images))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
