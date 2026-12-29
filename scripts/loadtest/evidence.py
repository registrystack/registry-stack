#!/usr/bin/env python3
"""Safe evidence capture and mechanical summaries for Registry Stack load tests.

Product harnesses under ``products/<product>/loadtest`` own their lifecycle and
workload; this module owns the product-neutral run manifest, the evidence
safety scan, and the result summaries they all write.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


ALLOWED_PARAMETERS = {
    "baselineDuration",
    "baselineOps",
    "duration",
    "flowOps",
    "followCursor",
    "offeredOps",
    "peakDuration",
    "peakOps",
    "rampDuration",
    "randomSeed",
    "rateOps",
    "recoveryDuration",
    "warmupDuration",
    "warmupOps",
}
BUILD_PROFILES = {"debug", "release"}
SAFE_SAMPLE_TAGS = {"status", "method", "name", "scenario", "expected_response"}
JWT_PATTERN = re.compile(rb"[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")
SQL_TEXT_PATTERN = re.compile(
    rb"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+.+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE,
)
FORBIDDEN_ARTIFACT_MARKERS = (
    b"Authorization:",
    b'"access_token"',
    b'"client_secret"',
    b'"requestBody"',
    b'"responseBody"',
)


class EvidenceError(RuntimeError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise EvidenceError(f"{path} must contain one JSON object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def _command_output(command: list[str]) -> str | None:
    try:
        result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    lines = (result.stdout or result.stderr).strip().splitlines()
    return lines[0] if lines else ""


def _git_metadata(repository: Path) -> dict[str, Any]:
    revision = _command_output(["git", "-C", str(repository), "rev-parse", "HEAD"])
    status = _command_output(["git", "-C", str(repository), "status", "--porcelain"])
    if not revision or status is None:
        raise EvidenceError(f"cannot resolve Git revision for {repository}")
    # Resolve the committed tree from that exact revision, even if HEAD moves.
    tree = _command_output(["git", "-C", str(repository), "rev-parse", f"{revision}^{{tree}}"])
    if not tree:
        raise EvidenceError(f"cannot resolve Git tree for {repository}")
    return {"revision": revision, "tree": tree, "dirty": bool(status)}


def _parameters(values: Iterable[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        name, separator, content = value.partition("=")
        if not separator or name not in ALLOWED_PARAMETERS or not content:
            raise EvidenceError(f"unsupported manifest parameter: {value}")
        result[name] = content
    return result


def _seed_counts(path: Path | None) -> dict[str, int]:
    """Keep only integer seed facts; strings could carry record identifiers."""
    if path is None:
        return {}
    seed = _json_object(path)
    return {
        key: value
        for key, value in sorted(seed.items())
        if isinstance(value, int) and not isinstance(value, bool) and re.fullmatch(r"[A-Za-z_]+", key)
    }


def create_manifest(arguments: argparse.Namespace) -> None:
    environment = _json_object(arguments.environment)
    configuration: dict[str, Any] = {"parameters": _parameters(arguments.parameter)}
    if "pool_max" in environment:
        configuration["poolMax"] = int(environment["pool_max"])
    build_profile = environment.get("build_profile")
    if build_profile is not None:
        if build_profile not in BUILD_PROFILES:
            raise EvidenceError("environment records an unknown build profile")
        configuration["buildProfile"] = build_profile
    manifest = {
        "schemaVersion": 1,
        "product": arguments.product,
        "profile": arguments.profile,
        "status": "running",
        "startedAt": _utc_now(),
        "git": _git_metadata(arguments.repository),
        "configuration": configuration,
        "seed": _seed_counts(arguments.seed_summary),
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "tools": {
            "k6": _command_output(["k6", "version"]),
            "docker": _command_output(["docker", "--version"]),
            "python": platform.python_version(),
        },
        "evidencePolicy": {
            "systemTags": sorted(SAFE_SAMPLE_TAGS),
            "excluded": [
                "bearer tokens",
                "client secrets",
                "cursor values",
                "request and response bodies",
                "record identifiers",
                "raw principals",
                "SQL text and bound values",
            ],
        },
    }
    if arguments.out.exists():
        raise EvidenceError(f"manifest already exists: {arguments.out}")
    _write_json(arguments.out, manifest)


def finish_manifest(arguments: argparse.Namespace) -> None:
    manifest = _json_object(arguments.path)
    if manifest.get("status") != "running":
        raise EvidenceError("only a running manifest can be finished")
    manifest["status"] = arguments.status
    manifest["finishedAt"] = _utc_now()
    manifest["exitCode"] = arguments.exit_code
    manifest["k6ExitCode"] = arguments.k6_exit_code
    _write_json(arguments.path, manifest)


def _metric_values(summary: dict[str, Any], name: str) -> dict[str, Any]:
    metric = summary.get("metrics", {}).get(name, {})
    values = metric.get("values", {}) if isinstance(metric, dict) else {}
    return values if isinstance(values, dict) else {}


def _quantile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return round(ordered[lower], 3)
    result = ordered[lower] * (upper - position) + ordered[upper] * (position - lower)
    return round(result, 3)


def _latency_summary(values: list[float]) -> dict[str, Any]:
    return {
        "count": len(values),
        "p50Ms": _quantile(values, 0.50),
        "p95Ms": _quantile(values, 0.95),
        "p99Ms": _quantile(values, 0.99),
        "maxMs": round(max(values), 3) if values else None,
    }


def _sample_seconds(value: Any) -> float | None:
    """Parse a k6 sample time; fractions beyond microseconds are dropped."""
    if not isinstance(value, str):
        return None
    trimmed = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(trimmed).timestamp()
    except ValueError:
        return None


def _sample_summary(path: Path) -> dict[str, Any]:
    latencies: dict[str, list[float]] = defaultdict(list)
    phase_latencies: dict[str, list[float]] = defaultdict(list)
    iteration_latencies: dict[str, list[float]] = defaultdict(list)
    phase_counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"operations": 0, "httpRequests": 0, "droppedOperations": 0, "failedRequests": 0, "timeouts504": 0}
    )
    phase_windows: dict[str, list[float]] = {}
    incomplete_windows: set[str] = set()
    statuses: dict[str, int] = defaultdict(int)
    allowed_tag_violation: str | None = None
    if not path.exists():
        return {
            "operations": {},
            "phaseResults": {},
            "statuses": {},
            "tagViolation": "samples file missing",
        }
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise EvidenceError(f"invalid k6 sample JSON at line {line_number}: {error}") from error
            if item.get("type") != "Point":
                continue
            data = item.get("data", {})
            tags = data.get("tags", {})
            if not isinstance(tags, dict):
                raise EvidenceError(f"k6 sample tags are not an object at line {line_number}")
            unexpected = set(tags) - SAFE_SAMPLE_TAGS
            if unexpected and allowed_tag_violation is None:
                allowed_tag_violation = f"line {line_number}: {sorted(unexpected)}"
            metric = item.get("metric")
            phase = str(tags.get("scenario", "unassigned"))
            if metric == "http_req_duration":
                value = float(data["value"])
                latencies[str(tags.get("name", "unnamed"))].append(value)
                phase_latencies[phase].append(value)
            elif metric == "iteration_duration" and "scenario" in tags:
                # A list with a continuation or a decision flow spans several
                # requests. Keep the entire client iteration separate from HTTP.
                iteration_latencies[phase].append(float(data["value"]))
            elif metric == "http_reqs":
                count = int(float(data.get("value", 0)))
                status = str(tags.get("status", "unknown"))
                statuses[status] += count
                phase_counts[phase]["httpRequests"] += count
                if status == "504":
                    phase_counts[phase]["timeouts504"] += count
            elif metric == "iterations":
                count = int(float(data.get("value", 0)))
                phase_counts[phase]["operations"] += count
                if count <= 0:
                    continue
                seconds = _sample_seconds(data.get("time"))
                if seconds is None:
                    incomplete_windows.add(phase)
                    continue
                window = phase_windows.setdefault(phase, [seconds, seconds])
                window[0] = min(window[0], seconds)
                window[1] = max(window[1], seconds)
            elif metric == "dropped_iterations":
                phase_counts[phase]["droppedOperations"] += int(float(data.get("value", 0)))
            elif metric == "http_req_failed":
                phase_counts[phase]["failedRequests"] += int(float(data.get("value", 0)))
    phases = {}
    for name in sorted(set(phase_latencies) | set(phase_counts) | set(iteration_latencies)):
        # The first completion starts the window. N completions span N - 1
        # intervals. Keep the microsecond precision of the parsed timestamps.
        first, last = phase_windows.get(name, (0.0, 0.0))
        window_seconds = round(last - first, 6)
        intervals = phase_counts[name]["operations"] - 1
        rate = None
        if intervals > 0 and window_seconds > 0 and name not in incomplete_windows:
            rate = round(intervals / window_seconds, 3)
        phases[name] = {
            **phase_counts[name],
            "windowSeconds": window_seconds,
            "operationsPerSecond": rate,
            "latency": _latency_summary(phase_latencies[name]),
            "iterationLatency": _latency_summary(iteration_latencies[name]),
        }
    return {
        "operations": {name: _latency_summary(values) for name, values in sorted(latencies.items())},
        "phaseResults": phases,
        "statuses": dict(sorted(statuses.items())),
        "tagViolation": allowed_tag_violation,
    }


def _db_wait_summary(path: Path | None) -> dict[str, Any]:
    peaks = {"lockWaiters": 0, "blockedBackends": 0}
    samples = 0
    if path is None or not path.exists():
        return {"samples": 0, **{f"{name}Peak": None for name in peaks}}
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise EvidenceError(f"invalid DB wait sample at line {line_number}: {error}") from error
            samples += 1
            if not isinstance(item, dict):
                raise EvidenceError(f"DB wait sample is not an object at line {line_number}")
            for name in ("lockWaiters", "blockedBackends"):
                if name not in item:
                    raise EvidenceError(f"DB wait sample lacks {name} at line {line_number}")
            if "reviewHistoryLockWaiters" in item:
                peaks.setdefault("reviewHistoryLockWaiters", 0)
            for name in peaks:
                value = item.get(name)
                if type(value) is not int or value < 0:
                    raise EvidenceError(f"invalid DB wait metric {name} at line {line_number}")
                peaks[name] = max(peaks[name], value)
    # A run shorter than the first sample observed nothing, which is not zero contention.
    return {"samples": samples, **{f"{name}Peak": value if samples else None for name, value in peaks.items()}}


def summarize(arguments: argparse.Namespace) -> bool:
    manifest = _json_object(arguments.manifest)
    summary = _json_object(arguments.k6_summary)
    sample_details = _sample_summary(arguments.samples)
    duration_ms = float(summary.get("state", {}).get("testRunDurationMs") or 0)
    duration_seconds = duration_ms / 1000 if duration_ms > 0 else None
    iterations = int(_metric_values(summary, "iterations").get("count", 0))
    http_requests = int(_metric_values(summary, "http_reqs").get("count", 0))
    dropped = int(_metric_values(summary, "dropped_iterations").get("count", 0))
    failed_rate = float(_metric_values(summary, "http_req_failed").get("rate", 0))
    thresholds: dict[str, dict[str, bool | None]] = {}
    thresholds_complete = True
    for metric_name, metric in summary.get("metrics", {}).items():
        if not isinstance(metric, dict) or "thresholds" not in metric:
            continue
        if not isinstance(metric["thresholds"], dict):
            thresholds_complete = False
            continue
        thresholds[metric_name] = {}
        for expression, detail in metric["thresholds"].items():
            ok = detail.get("ok") if isinstance(detail, dict) else None
            thresholds[metric_name][expression] = ok if isinstance(ok, bool) else None
    # Report a threshold verdict only for actual k6 evaluations. A missing
    # verdict fails the run without implying that a latency target was missed.
    outcomes = [ok for expressions in thresholds.values() for ok in expressions.values()]
    threshold_verdict = None
    if thresholds_complete and outcomes and None not in outcomes:
        threshold_verdict = "passed" if all(outcomes) else "failed"
    db_after = _json_object(arguments.db_after) if arguments.db_after and arguments.db_after.exists() else None
    safety = _json_object(arguments.safety) if arguments.safety.exists() else {"safe": False}
    db_waits = _db_wait_summary(arguments.db_waits)
    # A run that asked for wait samples is judged only when the sampler ran to
    # the end of the run.
    if arguments.db_waits is not None:
        db_waits["samplerExitCode"] = arguments.db_sampler_exit_code
    db_sampling_pass = arguments.db_waits is None or arguments.db_sampler_exit_code == 0
    result = {
        "schemaVersion": 1,
        "product": manifest.get("product"),
        "profile": manifest["profile"],
        "manifest": arguments.manifest.name,
        "durationSeconds": round(duration_seconds, 3) if duration_seconds is not None else None,
        "offered": manifest["configuration"]["parameters"],
        "achieved": {
            "operations": iterations,
            "operationsPerSecond": round(iterations / duration_seconds, 3) if duration_seconds else None,
            "httpRequests": http_requests,
            "httpRequestsPerSecond": round(http_requests / duration_seconds, 3) if duration_seconds else None,
            "droppedOperations": dropped,
            "failedRequestRate": round(failed_rate, 6),
            "timeouts504": sample_details["statuses"].get("504", 0),
        },
        "latency": {
            "overall": {
                "p50Ms": _metric_values(summary, "http_req_duration").get("med"),
                "p95Ms": _metric_values(summary, "http_req_duration").get("p(95)"),
                "p99Ms": _metric_values(summary, "http_req_duration").get("p(99)"),
                "maxMs": _metric_values(summary, "http_req_duration").get("max"),
            },
            "byOperation": sample_details["operations"],
        },
        "httpStatuses": sample_details["statuses"],
        "phases": sample_details["phaseResults"],
        "database": (
            {"snapshot": db_after, "waits": db_waits}
            if arguments.db_after or arguments.db_waits
            else None
        ),
        "thresholds": thresholds,
        "thresholdVerdict": threshold_verdict,
        "pass": (
            arguments.k6_exit_code == 0
            and safety.get("safe") is True
            and threshold_verdict == "passed"
            and dropped == 0
            and sample_details["tagViolation"] is None
            and db_sampling_pass
        ),
    }
    if sample_details["tagViolation"] is not None:
        result["unsafeSampleTags"] = sample_details["tagViolation"]
    _write_json(arguments.out, result)
    return result["pass"]


def aggregate_sweep(arguments: argparse.Namespace) -> bool:
    rows = []
    # Every held rate leaves a directory; one without a result (k6 crashed or
    # summarize failed) is a failed rate, never a silently skipped one.
    for directory in sorted(path for path in arguments.root.glob("rate-*") if path.is_dir()):
        path = directory / "result.json"
        if not path.is_file():
            rows.append(
                {
                    "offeredOperationsPerSecond": float(directory.name.removeprefix("rate-")),
                    "achievedOperationsPerSecond": None,
                    "httpRequestsPerSecond": None,
                    "droppedOperations": None,
                    "failedRequestRate": None,
                    "p95Ms": None,
                    "p99Ms": None,
                    "pass": False,
                    "missing": True,
                    "artifact": directory.name,
                }
            )
            continue
        result = _json_object(path)
        rate = float(result["offered"]["rateOps"])
        rows.append(
            {
                "offeredOperationsPerSecond": rate,
                "achievedOperationsPerSecond": result["achieved"]["operationsPerSecond"],
                "httpRequestsPerSecond": result["achieved"]["httpRequestsPerSecond"],
                "droppedOperations": result["achieved"]["droppedOperations"],
                "failedRequestRate": result["achieved"]["failedRequestRate"],
                "p95Ms": result["latency"]["overall"]["p95Ms"],
                "p99Ms": result["latency"]["overall"]["p99Ms"],
                "pass": result["pass"],
                "missing": False,
                "artifact": directory.name,
            }
        )
    rows.sort(key=lambda row: row["offeredOperationsPerSecond"])
    knee = next((row["offeredOperationsPerSecond"] for row in rows if not row["pass"]), None)
    passed = bool(rows) and all(row["pass"] is True for row in rows)
    _write_json(
        arguments.out,
        {"schemaVersion": 1, "profile": "sweep", "pass": passed, "firstFailingRate": knee, "rates": rows},
    )
    return passed


def assert_safe(arguments: argparse.Namespace) -> None:
    secrets = []
    for path in arguments.secret_file:
        value = path.read_bytes().strip()
        if value:
            secrets.append((path.name, value))
    seed_canaries = []
    for seed_pool in arguments.seed_pool:
        if not seed_pool.exists():
            continue
        for line in seed_pool.read_bytes().splitlines()[:20]:
            seed_canaries.extend(value for value in line.split()[:2] if value)
    violations = []
    for path in sorted(arguments.artifact_dir.rglob("*")):
        if not path.is_file():
            continue
        with path.open("rb") as handle:
            for line in handle:
                for name, secret in secrets:
                    if secret in line:
                        violations.append(f"{path.name} contains {name}")
                if JWT_PATTERN.search(line):
                    violations.append(f"{path.name} contains a compact-JWT-shaped value")
                if SQL_TEXT_PATTERN.search(line):
                    violations.append(f"{path.name} contains SQL text")
                for marker in FORBIDDEN_ARTIFACT_MARKERS:
                    if marker in line:
                        violations.append(f"{path.name} contains forbidden marker {marker.decode('ascii')}")
                if any(canary in line for canary in seed_canaries):
                    violations.append(f"{path.name} contains a seeded record identifier")
    sample_details = _sample_summary(arguments.samples)
    if sample_details["tagViolation"]:
        violations.append(f"k6 samples contain unsafe tags ({sample_details['tagViolation']})")
    report = {"safe": not violations, "checkedAt": _utc_now(), "violations": sorted(set(violations))}
    _write_json(arguments.out, report)
    if violations:
        raise EvidenceError("unsafe load-test evidence: " + "; ".join(sorted(set(violations))))


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)

    manifest = commands.add_parser("manifest")
    manifest.add_argument("--out", type=Path, required=True)
    manifest.add_argument("--repository", type=Path, required=True)
    manifest.add_argument("--environment", type=Path, required=True)
    manifest.add_argument("--seed-summary", type=Path)
    manifest.add_argument("--product", choices=("breg", "evidence", "casework"), required=True)
    manifest.add_argument("--profile", required=True)
    manifest.add_argument("--parameter", action="append", default=[])

    finish = commands.add_parser("finish")
    finish.add_argument("--path", type=Path, required=True)
    finish.add_argument("--status", choices=("passed", "failed"), required=True)
    finish.add_argument("--exit-code", type=int, required=True)
    finish.add_argument("--k6-exit-code", type=int, required=True)

    summary = commands.add_parser("summarize")
    summary.add_argument("--manifest", type=Path, required=True)
    summary.add_argument("--k6-summary", type=Path, required=True)
    summary.add_argument("--samples", type=Path, required=True)
    summary.add_argument("--db-after", type=Path)
    summary.add_argument("--db-waits", type=Path)
    summary.add_argument("--db-sampler-exit-code", type=int, default=0)
    summary.add_argument("--safety", type=Path, required=True)
    summary.add_argument("--k6-exit-code", type=int, required=True)
    summary.add_argument("--out", type=Path, required=True)

    aggregate = commands.add_parser("aggregate-sweep")
    aggregate.add_argument("--root", type=Path, required=True)
    aggregate.add_argument("--out", type=Path, required=True)

    safety = commands.add_parser("assert-safe")
    safety.add_argument("--artifact-dir", type=Path, required=True)
    safety.add_argument("--samples", type=Path, required=True)
    safety.add_argument("--secret-file", type=Path, action="append", default=[])
    safety.add_argument("--seed-pool", type=Path, action="append", default=[])
    safety.add_argument("--out", type=Path, required=True)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        if arguments.command == "manifest":
            create_manifest(arguments)
        elif arguments.command == "finish":
            finish_manifest(arguments)
        elif arguments.command == "summarize":
            return 0 if summarize(arguments) else 1
        elif arguments.command == "aggregate-sweep":
            return 0 if aggregate_sweep(arguments) else 1
        elif arguments.command == "assert-safe":
            assert_safe(arguments)
    except (EvidenceError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"load-test evidence error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
