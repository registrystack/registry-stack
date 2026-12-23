# SPDX-License-Identifier: Apache-2.0
"""Summarise one complete comparison from JSON lines on standard input."""

from collections import defaultdict
import json
from statistics import median
import sys

MIB = 1024**2


def index(rows):
    pairs = defaultdict(dict)
    conditions = set()
    for row in rows:
        pair = pairs[row["pair"]]
        if row["layout"] in pair:
            raise ValueError("duplicate trial")
        pair[row["layout"]] = row
        conditions.add(
            (
                tuple(
                    row.get(k)
                    for k in (
                        "requests",
                        "posture",
                        "clients",
                        "platform",
                        "target_requests_s",
                        "copies",
                        "warmup",
                        "idle_s",
                        "planned_pairs",
                        "worker_policy",
                        "worker_count",
                        "evidence_clients",
                        "reuse",
                    )
                ),
                tuple(sorted(row.get("latency_ms", {}))),
                tuple(row["planned_layouts"]),
            )
        )
    if (
        len(conditions) != 1
        or any(set(pair) != set(rows[0]["planned_layouts"]) for pair in pairs.values())
        or set(pairs) != set(range(1, rows[0]["planned_pairs"] + 1))
    ):
        raise ValueError("missing trials or unmatched settings")
    return pairs


def percent_changes(pairs, baseline, candidate, value):
    changes = [
        100 * (value(pair[candidate]) / value(pair[baseline]) - 1)
        for pair in pairs.values()
    ]
    return min(changes), median(changes), max(changes)


def loaded(row):
    if not row["memory_bytes"]:
        raise ValueError("no in-load memory samples, increase trial length")
    return row["memory_bytes"]


def measures():
    return {
        "memory MiB": lambda r: median(loaded(r)) / MIB,
        "sample max MiB": lambda r: max(loaded(r)) / MIB,
        "settled MiB": lambda r: r["settled"]["memory"] / MIB,
        "idle MiB": lambda r: r["before"]["memory"] / MIB,
        "first ops MiB": lambda r: r["first_ops"]["memory"] / MIB,
        "RSS MiB": lambda r: r["after"]["rss"] / MIB,
        "threads": lambda r: r["after"]["threads"],
        "pg sessions": lambda r: sum(r["database_sessions"].values()),
        "ready ms": lambda r: r["ready_ms"],
        "first ops ms": lambda r: r["first_ops_ms"],
        "stop ms": lambda r: r["stop_ms"],
        "requests/s": lambda r: r["requests_s"],
        "CPU ms/op": lambda r: r["cpu_ms_per_request"],
        "client cores": lambda r: r["client_cpu_s"] / r["elapsed_s"],
        **{
            f"p{q} ms": lambda r, q=q: r["latency_ms"]["all"][str(q)]
            for q in (50, 95, 99)
        },
    }


def describe(rows):
    pairs = index(rows)
    first = rows[0]
    layouts = list(pairs[1])
    print(
        f"{len(pairs)} blocks, {sum(r['requests'] for r in rows)} foreground operations, "
        f"{sum(r['extra_requests'] for r in rows)} extra Evidence operations, "
        f"workers {first['worker_policy']} {first['worker_count'] or ''}"
    )
    loads = [n for r in rows for n in r.get("load_average", ())]
    if loads:
        print(f"machine load average {min(loads):.1f} to {max(loads):.1f}")
    print("Medians by layout, then paired % changes (min, median, max)")
    print(
        f"{'Measure':<14}"
        + "".join(f"{name:>12}" for name in layouts)
        + "  "
        + "  ".join(
            f"{name:>10} to compact"
            for name in layouts
            if name != "compact" and "compact" in layouts
        )
    )
    metrics = measures()
    if "private" in first["settled"]:
        metrics["private MiB"] = lambda r: r["settled"]["private"] / MIB
        metrics["idle priv MiB"] = lambda r: r["before"]["private"] / MIB
    if first["settled_postgres_bytes"] is not None:
        metrics["pg MiB"] = lambda r: r["settled_postgres_bytes"] / MIB
        metrics["incl pg MiB"] = lambda r: (
            (r["settled_postgres_bytes"] + r["settled"]["memory"]) / MIB
        )
    if first["evidence_clients"]:
        metrics["extra ops/s"] = lambda r: r["extra_requests"] / r["elapsed_s"]
    if "peers" in first["latency_ms"]:
        metrics["peer p95"] = lambda r: r["latency_ms"]["peers"]["95"]
    for name in sorted(first["latency_ms"]):
        if name.startswith("0/") and first["copies"] == 1:
            metrics[name[2:] + " p95"] = lambda r, name=name: r["latency_ms"][name][
                "95"
            ]
    for title, value in metrics.items():
        line = f"{title:<14}" + "".join(
            f"{median(value(p[n]) for p in pairs.values()):12.2f}" for n in layouts
        )
        if "compact" in layouts:
            for n in layouts:
                if n != "compact":
                    if any(value(p[n]) == 0 for p in pairs.values()):
                        line += "                    n/a"
                    else:
                        line += "  " + " ".join(
                            f"{d:+6.1f}"
                            for d in percent_changes(pairs, n, "compact", value)
                        )
        print(line)


if __name__ == "__main__":
    describe([json.loads(line) for line in sys.stdin])
