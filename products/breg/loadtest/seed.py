#!/usr/bin/env python3
"""Seed the load-test Registry with deterministic synthetic records.

Drives the public batch HTTP contract directly (POST /v1/records/{route}:batch
with an idempotency key per chunk), which is the same surface
`bregctl data import` uses, but with bounded parallelism so
hundred-thousand-record seeds finish in minutes instead of hours. Record ids
returned by the batch responses are captured so operator assignments can
reference real establishments and businesses, and so the k6 harness has an
id pool for point reads.

Every generated value is synthetic and derived from a fixed seed; nothing
here resembles a real business, person, or identifier.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any


AREAS = [
    "north-loadtest", "south-loadtest", "east-loadtest", "west-loadtest",
    "central-loadtest", "highland-loadtest", "coastal-loadtest", "delta-loadtest",
    "plateau-loadtest", "valley-loadtest", "basin-loadtest", "ridge-loadtest",
]
KINDS = ["production", "warehouse", "office"]
STATUSES = ["operating", "operating", "operating", "operating", "suspended", "closed"]
LANGUAGES = ["en", "en", "en", "es", "fr"]
RELATIONSHIPS = ["head-office", "regional-office", "branch", "depot", "other"]
BUSINESS_TYPES = ["private", "cooperative", "public-enterprise"]
NAME_ADJECTIVES = [
    "Northern", "Southern", "Eastern", "Western", "Central", "Coastal", "Inland",
    "Highland", "Meridian", "Riverside", "Lakeside", "Summit", "Harbor", "Meadow",
]
NAME_NOUNS = [
    "Fabrication", "Logistics", "Provisioning", "Milling", "Packaging", "Assembly",
    "Distribution", "Refrigeration", "Textiles", "Components", "Bottling", "Grading",
]
BATCH_ITEMS = 100
HEADER_REFRESH_SECONDS = 210
SEED_IN_PROGRESS = "seed-in-progress.json"


class SeedError(RuntimeError):
    pass


class DevTokenSource:
    """Fresh owner-only headers acquired through rstack dev."""

    def __init__(self, helper: Path, rstack: Path, run_id: str, state_dir: Path, client_id: str) -> None:
        self._helper = helper
        self._rstack = rstack
        self._run_id = run_id
        self._state_dir = state_dir
        self._client_id = client_id
        self._lock = threading.Lock()
        self._authorization = ""
        self._expires_at = 0.0

    def authorization(self) -> str:
        with self._lock:
            if time.monotonic() >= self._expires_at:
                self._refresh()
            return self._authorization

    def _refresh(self) -> None:
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    str(self._helper),
                    "header",
                    "--rstack",
                    str(self._rstack),
                    "--run-id",
                    self._run_id,
                    "--state-dir",
                    str(self._state_dir),
                    "--client",
                    self._client_id,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=45,
            )
            path = Path(result.stdout.strip())
            if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise SeedError("rstack dev token header is not an owner-only regular file")
            value = path.read_text(encoding="ascii").strip()
        except (OSError, subprocess.SubprocessError, UnicodeError) as error:
            raise SeedError("could not acquire a fresh rstack dev token") from error
        if not value.startswith("Authorization: Bearer ") or value.count(".") != 2:
            raise SeedError("rstack dev token header is malformed")
        self._authorization = value.split(": ", 1)[1]
        self._expires_at = time.monotonic() + HEADER_REFRESH_SECONDS


def canonical_body(items: list[dict[str, Any]]) -> bytes:
    return json.dumps(
        {"items": [{"operation": "create", "data": item} for item in items]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def post_batch(
    breg_url: str,
    route: str,
    items: list[dict[str, Any]],
    tokens: DevTokenSource,
    idempotency_suffix: str,
) -> list[dict[str, Any]]:
    body = canonical_body(items)
    request = urllib.request.Request(
        f"{breg_url}/v1/records/{route}:batch?accessProfile=business-operator",
        data=body,
        headers={
            "Authorization": tokens.authorization(),
            "Content-Type": "application/json",
            "Idempotency-Key": f"loadtest-seed-{route}-{idempotency_suffix}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            document = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:2000]
        raise SeedError(f"batch to {route} failed with {error.code}: {detail}") from error
    results = document.get("results")
    if not isinstance(results, list) or len(results) != len(items):
        raise SeedError(f"batch to {route} returned {len(results) if isinstance(results, list) else 'malformed'} results for {len(items)} items")
    return results


def record_id(result: Any) -> str:
    if not isinstance(result, dict):
        raise SeedError("batch result is not an object")
    for member in ("record", "data"):
        record = result.get(member)
        if isinstance(record, dict):
            identifier = record.get("recordId")
            if isinstance(identifier, str):
                return identifier
    for key in ("id", "recordId", "record_id"):
        value = result.get(key)
        if isinstance(value, str):
            return value
    raise SeedError(f"batch result carries no record identifier: {sorted(result)[:8]}")


def generate_businesses(count: int, rng: random.Random) -> list[dict[str, Any]]:
    return [
        {
            "businessCode": f"LT-B-{index:07d}",
            "localRegistrationNumber": index,
            "registeredName": f"{NAME_ADJECTIVES[index % len(NAME_ADJECTIVES)]} {NAME_NOUNS[(index // 7) % len(NAME_NOUNS)]} {index:05d}",
            "administrativeArea": AREAS[index % len(AREAS)],
            "businessType": BUSINESS_TYPES[index % len(BUSINESS_TYPES)],
        }
        for index in range(1, count + 1)
    ]


def generate_establishments(count: int, rng: random.Random) -> list[dict[str, Any]]:
    records = []
    for index in range(1, count + 1):
        opened_year = rng.randint(1960, 2025)
        records.append(
            {
                "establishmentCode": f"LT-E-{index:07d}",
                "siteName": f"{NAME_ADJECTIVES[index % len(NAME_ADJECTIVES)]} {NAME_NOUNS[(index // 11) % len(NAME_NOUNS)]} Site {index:06d}",
                "locality": AREAS[index % len(AREAS)],
                "openedOn": f"{opened_year:04d}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                "establishmentKind": KINDS[index % len(KINDS)],
                "operatingStatus": rng.choice(STATUSES),
                "preferredLanguage": rng.choice(LANGUAGES),
            }
        )
    return records


def generate_assignments(
    count: int,
    establishment_ids: list[str],
    business_ids: list[str],
    rng: random.Random,
) -> list[dict[str, Any]]:
    if count > len(establishment_ids):
        raise SeedError(
            f"cannot generate {count} non-overlapping assignments over "
            f"{len(establishment_ids)} establishments"
        )
    # One open-ended assignment per distinct establishment keeps the temporal
    # non-overlap constraint satisfied by construction.
    records = []
    for index, establishment in enumerate(rng.sample(establishment_ids, count), start=1):
        valid_year = rng.randint(1990, 2025)
        records.append(
            {
                "establishment": establishment,
                "business": rng.choice(business_ids),
                "relationship": RELATIONSHIPS[index % len(RELATIONSHIPS)],
                "validFrom": f"{valid_year:04d}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
            }
        )
    return records


def seed_entity(
    breg_url: str,
    route: str,
    records: list[dict[str, Any]],
    tokens: DevTokenSource,
    workers: int,
    label: str,
) -> list[str]:
    chunks = [
        (chunk_index, records[chunk_index * BATCH_ITEMS:(chunk_index + 1) * BATCH_ITEMS])
        for chunk_index in range((len(records) + BATCH_ITEMS - 1) // BATCH_ITEMS)
    ]
    ids: list[str] = [""] * len(records)
    started = time.monotonic()
    done = 0
    lock = threading.Lock()

    def run(chunk: tuple[int, list[dict[str, Any]]]) -> None:
        nonlocal done
        chunk_index, items = chunk
        results = post_batch(breg_url, route, items, tokens, f"{chunk_index:07d}")
        for offset, result in enumerate(results):
            ids[chunk_index * BATCH_ITEMS + offset] = record_id(result)
        with lock:
            done += len(items)
            if done % 5000 == 0 or done == len(records):
                elapsed = time.monotonic() - started
                rate = done / elapsed if elapsed > 0 else 0.0
                print(f"  {label}: {done}/{len(records)} ({rate:.0f} records/s)", flush=True)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for outcome in list(pool.map(run, chunks)):
            _ = outcome
    if any(not value for value in ids):
        raise SeedError(f"{label} left records without ids")
    return ids


def begin_seed(seed_dir: Path, identity: dict[str, Any]) -> None:
    """Record the seed parameters before the first batch request.

    Idempotency keys follow the route and chunk index, and the records follow
    --seed and --count, so a retry with the recorded parameters replays every
    committed batch and resumes. A retry with other parameters would leave the
    committed records behind, skewing reads and database size, so the marker
    refuses it until the id pools are recorded.
    """
    marker = seed_dir / SEED_IN_PROGRESS
    if not seed_dir.is_symlink() and marker.is_file():
        recorded = json.loads(marker.read_text(encoding="utf-8"))
        if recorded != identity:
            raise SeedError(
                f"an earlier seed at {seed_dir} did not complete with {json.dumps(recorded, sort_keys=True)}; "
                "rerun seed.py with those parameters to resume it, or run down.sh and start a fresh environment"
            )
        return
    if seed_dir.exists() or seed_dir.is_symlink():
        raise SeedError(f"seed evidence already exists at {seed_dir}; start a fresh environment to reseed")
    seed_dir.mkdir(mode=0o700)
    marker.write_text(json.dumps(identity, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed the load-test Registry")
    parser.add_argument("--count", type=int, default=100_000, help="establishments to seed")
    parser.add_argument("--seed", type=int, default=20260902, help="deterministic RNG seed")
    parser.add_argument("--workers", type=int, default=4, help="concurrent batch requests")
    parser.add_argument("--run-dir", type=Path, default=Path(__file__).resolve().parent / ".run")
    arguments = parser.parse_args()

    if arguments.count < 1:
        print("--count must be at least 1", file=sys.stderr)
        return 2
    env_path = arguments.run_dir / "env.json"
    if not env_path.is_file():
        print(f"no load-test environment at {env_path}; run up.sh first", file=sys.stderr)
        return 2
    repository = Path(__file__).resolve().parents[3]
    helper = Path(__file__).resolve().parent / "support/loadenv.py"
    try:
        described = subprocess.run(
            [sys.executable, str(helper), "describe", "--root", str(arguments.run_dir), "--repository", str(repository)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
    except subprocess.CalledProcessError as error:
        print(error.stderr.strip() or "load-test environment is not usable", file=sys.stderr)
        return 2
    breg_url, rstack, run_id, state_dir = described[:4]
    runtime_library_path = described[4] if len(described) > 4 else ""
    if runtime_library_path:
        existing = os.environ.get("DYLD_FALLBACK_LIBRARY_PATH")
        os.environ["DYLD_FALLBACK_LIBRARY_PATH"] = (
            f"{runtime_library_path}:{existing}" if existing else runtime_library_path
        )
    environment = {"breg_url": breg_url}
    tokens = DevTokenSource(helper, Path(rstack), run_id, Path(state_dir), "loadtest-driver")
    seed_dir = arguments.run_dir / "seed"
    try:
        begin_seed(seed_dir, {"establishments": arguments.count, "seed": arguments.seed})
    except (SeedError, OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    seed_summary = seed_dir / "seed-summary.json"
    seed_summary.unlink(missing_ok=True)
    rng = random.Random(arguments.seed)

    business_count = max(8, arguments.count // 50)
    assignment_count = arguments.count // 20
    print(f"Seeding {business_count} businesses, {arguments.count} establishments, {assignment_count} assignments")

    businesses = generate_businesses(business_count, rng)
    establishments = generate_establishments(arguments.count, rng)

    try:
        business_ids = seed_entity(
            environment["breg_url"], "businesses", businesses, tokens, arguments.workers, "businesses"
        )
        establishment_ids = seed_entity(
            environment["breg_url"], "establishments", establishments, tokens, arguments.workers, "establishments"
        )
        assignments = generate_assignments(assignment_count, establishment_ids, business_ids, rng)
        seed_entity(
            environment["breg_url"], "operator-assignments", assignments, tokens, arguments.workers, "assignments"
        )
    except SeedError as error:
        print(f"seeding failed: {error}", file=sys.stderr)
        return 1

    (seed_dir / "establishment-ids.txt").write_text(
        "".join(f"{identifier} {record['establishmentCode']}\n" for identifier, record in zip(establishment_ids, establishments, strict=True)),
        encoding="utf-8",
    )
    (seed_dir / "business-ids.txt").write_text(
        "".join(f"{identifier} {record['businessCode']}\n" for identifier, record in zip(business_ids, businesses, strict=True)),
        encoding="utf-8",
    )
    if arguments.count >= 100_000:
        print("Refreshing PostgreSQL planner statistics after the full-scale seed")
        try:
            subprocess.run(
                [str(Path(__file__).resolve().parent / "dbstats.sh"), "analyze"],
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"seeding completed, but ANALYZE failed: {error}", file=sys.stderr)
            return 1
    seed_summary.write_text(
        json.dumps(
            {
                "seed": arguments.seed,
                "establishments": arguments.count,
                "businesses": business_count,
                "assignments": assignment_count,
                "establishment_id_count": len(establishment_ids),
                "business_id_count": len(business_ids),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (seed_dir / SEED_IN_PROGRESS).unlink()
    print(f"Seeded and recorded id pools under {seed_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
