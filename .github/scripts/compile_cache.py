#!/usr/bin/env python3
"""Fill the compile cache of `RegistryStack CI` from the full runs of main.

Every Rust job of a full run ends with `finish`. It writes `uses.txt`, the
name and size of each object the job read or wrote, and `objects.tar`, the
objects it wrote. One job then runs `merge`. It ranks the objects by how many
jobs used them, keeps the most used ones within a size budget, and leaves the
result where the next `actions/cache/save` step finds it.

The budget exists because every job restores the whole blob. An object that one
job needs costs every other job its download.
"""

from __future__ import annotations

import argparse
import collections
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Callable, Iterable


ROOT = Path.home() / ".cache/registry-compile-cache"
OBJECT = re.compile(r"^[0-9a-f]{64}$")
USES_PREFIX = "compile-cache-uses-"
OBJECTS_PREFIX = "compile-cache-objects-"
BUDGET_MB = 1500


def objects_in(root: Path) -> dict[str, Path]:
    """The finished objects of a cache directory. sccache's temporary files are not objects."""
    return {
        path.name: path
        for path in root.glob("?/?/*")
        if OBJECT.fullmatch(path.name) and path.is_file()
    }


def object_path(root: Path, name: str) -> Path:
    if not OBJECT.fullmatch(name):
        raise ValueError(f"not a cache object name: {name!r}")
    return root / name[0] / name[1] / name


# --- finish -------------------------------------------------------------------


def export(objects: Path, started: Path, restored: Iterable[str], output: Path) -> tuple[int, int]:
    """Write uses.txt and objects.tar. sccache gives an object a new time on a hit and on a write."""
    since = started.stat().st_mtime_ns
    known = set(restored)
    used = {
        name: path for name, path in objects_in(objects).items() if path.stat().st_mtime_ns >= since
    }
    written = sorted(set(used) - known)
    output.mkdir(parents=True, exist_ok=True)
    (output / "uses.txt").write_text(
        "".join(f"{name} {used[name].stat().st_size}\n" for name in sorted(used)), encoding="utf-8"
    )
    if written:
        with tarfile.open(output / "objects.tar", "w") as archive:
            for name in written:
                archive.add(used[name], arcname=name, recursive=False)
    return len(used), len(written)


def finish(output: Path) -> None:
    wrapper = os.environ.get("RUSTC_WRAPPER", "")
    work = Path(os.environ["RUNNER_TEMP"]) / "compile-cache"
    if wrapper != str(work / "sccache"):
        print("This job ran without the compile cache.")
        return
    stats = subprocess.run(
        [wrapper, "--registry-compile-cache", "--show-stats"], capture_output=True, text=True, check=False
    )
    print(stats.stdout or stats.stderr)
    # Stopping the server waits for the objects it is still writing.
    subprocess.run([wrapper, "--registry-compile-cache", "--stop-server"], capture_output=True, check=False)
    if os.environ.get("COMPILE_CACHE_FILL") != "true":
        return
    restored = (work / "restored").read_text(encoding="utf-8").split()
    used, written = export(ROOT / "objects", work / "started", restored, output)
    print(f"Handing over {written} new objects of {used} used.")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        stream.write(f"export=true\nobjects={'true' if written else 'false'}\n")


# --- merge --------------------------------------------------------------------


def read_uses(directory: Path) -> dict[str, dict[str, int]]:
    """Object sizes by the job that used them, from one directory per artifact."""
    uses: dict[str, dict[str, int]] = {}
    for path in sorted(directory.glob(f"{USES_PREFIX}*/uses.txt")):
        sizes = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            name, size = line.split()
            if not OBJECT.fullmatch(name):
                raise ValueError(f"{path.parent.name} names an invalid object: {name!r}")
            sizes[name] = int(size)
        uses[path.parent.name.removeprefix(USES_PREFIX)] = sizes
    return uses


def rank(uses: dict[str, dict[str, int]], base: dict[str, int], complete: bool) -> list[tuple[str, int, int]]:
    """Every candidate as (name, size, jobs), most used first.

    A tie keeps what the cache already holds, so an unchanged main selects the
    same objects and saves nothing. When a job of the run did not succeed, its
    objects look unused, so nothing leaves the cache for that reason.
    """
    counts: collections.Counter[str] = collections.Counter()
    sizes = {} if complete else dict(base)
    for job in uses.values():
        counts.update(job.keys())
        for name, size in job.items():
            sizes[name] = max(size, sizes.get(name, 0))
    return [
        (name, sizes[name], counts[name])
        for name in sorted(sizes, key=lambda name: (-counts[name], name not in base, sizes[name], name))
    ]


def within_budget(ranked: list[tuple[str, int, int]], budget: int) -> list[str]:
    chosen, total = [], 0
    for name, size, _ in ranked:
        if total + size <= budget:
            chosen.append(name)
            total += size
    return chosen


def fetch_order(missing: set[str], uses: dict[str, dict[str, int]]) -> Iterable[str]:
    """The jobs to take objects from, each the one that covers most of what is still missing."""
    tried: set[str] = set()
    while missing:
        covers = {job: len(missing & sizes.keys()) for job, sizes in uses.items() if job not in tried}
        job = max(sorted(covers), key=covers.__getitem__, default=None)
        if job is None or not covers[job]:
            return
        tried.add(job)
        yield job


def take(archive: Path, missing: set[str], root: Path) -> None:
    """Move the wanted objects of one job into the cache and out of `missing`."""
    with tarfile.open(archive) as members:
        for member in members:
            if member.name not in missing or not member.isfile():
                continue
            target = object_path(root, member.name)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = members.extractfile(member)
            assert source is not None
            with source, open(target, "wb") as stream:
                shutil.copyfileobj(source, stream)
            missing.discard(member.name)


def coverage(ranked: list[tuple[str, int, int]]) -> list[tuple[int, int]]:
    """The share of all uses, in percent, that each budget in MB would serve."""
    total = sum(count for _, _, count in ranked) or 1
    rows = []
    for budget in (500, 750, 1000, 1250, 1500, 2000, 3000):
        chosen = set(within_budget(ranked, budget * 1_000_000))
        rows.append((budget, round(100 * sum(c for name, _, c in ranked if name in chosen) / total)))
    return rows


def merge(
    uses: dict[str, dict[str, int]],
    root: Path,
    budget: int,
    complete: bool,
    download: Callable[[str, Path], Path | None],
    summary: list[str],
) -> bool:
    """Update the cache directory. Return whether it is worth a new save."""
    if not uses:
        summary.append("No job handed over its uses, so the published compile cache stays.")
        return False
    held = objects_in(root)
    base = {name: path.stat().st_size for name, path in held.items()}
    ranked = rank(uses, base, complete)
    chosen = set(within_budget(ranked, budget))
    missing = chosen - base.keys()
    wanted = len(missing)
    for job in fetch_order(missing, uses):
        with tempfile.TemporaryDirectory() as scratch:
            archive = download(job, Path(scratch))
            if archive is not None:
                take(archive, missing, root)
    added = wanted - len(missing)
    for name in base.keys() - chosen:
        held[name].unlink()
    kept = objects_in(root)
    size = sum(path.stat().st_size for path in kept.values())
    summary.append(
        f"{len(uses)} jobs used {len(ranked)} distinct objects. The cache holds {len(kept)} of them"
        f" ({size / 1e6:.0f} MB): {added} added, {len(base.keys() - chosen)} dropped, {len(missing)} not found."
    )
    summary += ["", "| Budget (MB) | Uses served |", "|---:|---:|"]
    summary += [f"| {row} | {share}% |" for row, share in coverage(ranked)]
    if len(missing) * 20 > len(chosen):
        # The jobs restored a cache this job did not get. A save would hide the fuller one.
        summary.append("Too many objects were not found to publish this blob.")
        return False
    # Dropping alone frees little. The next addition carries it.
    return added > 0


def gh_download(job: str, directory: Path) -> Path | None:
    run, repository = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_REPOSITORY"]
    result = subprocess.run(
        ["gh", "run", "download", run, "--repo", repository, "--name", f"{OBJECTS_PREFIX}{job}", "--dir", str(directory)],
        capture_output=True, text=True, check=False,
    )
    archive = directory / "objects.tar"
    if result.returncode or not archive.is_file():
        # A job that only reused objects hands over none.
        print(f"No objects from {job}: {result.stderr.strip()}")
        return None
    return archive


def run_merge(uses_directory: Path) -> None:
    results = os.environ["RESULTS"].split()
    unfinished = [result for result in results if result != "success"]
    summary = ["### Compile cache"]
    if unfinished:
        summary.append(f"{len(unfinished)} of {len(results)} jobs did not succeed, so no object leaves for lack of use.")
    save = merge(
        read_uses(uses_directory), ROOT / "objects", BUDGET_MB * 1_000_000, bool(results) and not unfinished, gh_download, summary
    )
    summary += ["", "Saving a new blob." if save else "The published blob stays."]
    print("\n".join(summary))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
        stream.write("\n".join(summary) + "\n")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        stream.write(f"save={'true' if save else 'false'}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("finish").add_argument("--output", type=Path, required=True)
    commands.add_parser("merge").add_argument("--uses", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "finish":
        finish(args.output)
    else:
        run_merge(args.uses)
    return 0


if __name__ == "__main__":
    sys.exit(main())
