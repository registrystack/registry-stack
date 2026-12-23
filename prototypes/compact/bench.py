# SPDX-License-Identifier: Apache-2.0
"""Local synthetic process comparison. Only aggregate measurements leave the fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import ctypes
import http.client
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from casework_fixture import casework_fixture
from database import cluster
from deployment import STOP_SECONDS
from evidence_fixture import evidence_fixture
from inventory import prepare_service
from messaging_fixture import messaging_fixture
from services import breg_fixture, coordinator_fixture, role, sql

PRODUCTS = ("breg", "casework", "coordinator", "messaging", "evidence")
LAYOUTS = ("standalone", "split", "compact", "isolated")


def percentile(values, percent):
    return sorted(values)[math.ceil(len(values) * percent / 100) - 1]


def sample(pid):
    """Memory in bytes, process CPU in seconds and OS thread count."""
    if sys.platform == "darwin":
        # sys/resource.h rusage_info_v2, proc_info.h proc_taskinfo
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        info = (ctypes.c_uint64 * 20)()
        task = (ctypes.c_int32 * 24)()
        if lib.proc_pid_rusage(pid, 2, ctypes.byref(info)) != 0:
            raise OSError(ctypes.get_errno(), "proc_pid_rusage")
        if lib.proc_pidinfo(
            pid, 4, 0, ctypes.byref(task), ctypes.sizeof(task)
        ) != ctypes.sizeof(task):
            raise OSError(ctypes.get_errno(), "proc_pidinfo")
        timebase = (ctypes.c_uint32 * 2)()
        if ctypes.CDLL(None).mach_timebase_info(ctypes.byref(timebase)):
            raise RuntimeError("no Mach timebase")
        return {
            "memory": info[9],
            "rss": info[8],
            "cpu": (info[2] + info[3]) * timebase[0] / timebase[1] / 1e9,
            "threads": task[21],
        }
    proc = Path("/proc") / str(pid)
    sizes = {
        parts[0]: 1024 * int(parts[1])
        for line in (proc / "smaps_rollup").read_text().splitlines()
        if (parts := line.split())[0]
        in ("Pss:", "Rss:", "Private_Clean:", "Private_Dirty:")
    }
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return {
        "memory": sizes["Pss:"],
        "rss": sizes["Rss:"],
        # Pages no other process maps, which ending this process would free.
        "private": sizes["Private_Clean:"] + sizes["Private_Dirty:"],
        "cpu": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
        "threads": int(fields[17]),
    }


def postgres_memory(pid):
    """Sum the disposable Linux postmaster and its direct backend processes."""
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    total = sample(pid)["memory"]
    for child in children:
        try:
            total += sample(int(child))["memory"]
        except (FileNotFoundError, ProcessLookupError):
            # A transient backend can exit between enumeration and sampling.
            continue
    return total


class PreparedService(dict):
    """A declaration and the prepared runtime inputs for one service."""

    def __init__(
        self,
        service,
        fixtures,
        *,
        external_functions=False,
        posture="development",
        database_ca=None,
    ):
        super().__init__(fixtures)
        self.service = service
        self.external_functions = external_functions
        self.posture = posture
        self.database_ca = database_ca

    def __eq__(self, other):
        return (
            isinstance(other, PreparedService)
            and self.service == other.service
            and self.external_functions == other.external_functions
            and self.posture == other.posture
            and self.database_ca == other.database_ca
            and super().__eq__(other)
        )

    def __ne__(self, other):
        return not self.__eq__(other)


def launches(bins, fixtures, layout):
    # Production is what every server runs without a flag.
    development = fixtures.posture == "development"

    def combined(names, *, select=True):
        return [
            bins / "registry-compact",
            *(["--development"] if development else []),
            fixtures.service,
            *(["--external-functions"] if fixtures.external_functions else []),
            *(arg for p in names if select for arg in ("--only", p)),
            *(arg for p in names for arg in ("--runtime", p, fixtures[p].config)),
        ]

    if layout == "compact":
        return [combined(fixtures, select=False)]
    if layout == "split":
        return [combined([p]) for p in fixtures]
    if layout == "isolated":
        return [
            combined([p for p in fixtures if p != "evidence"]),
            combined(["evidence"]),
        ]
    if layout != "standalone":
        raise ValueError("unknown layout")
    result = []
    for product, fixture in fixtures.items():
        args = ["--runtime-config", fixture.config]
        if development:
            args = ["--posture", "development", *args]
        if product == "evidence":
            args.insert(0, "serve")
        if product in ("messaging", "casework"):
            args.append("serve")
        result.append([bins / product, *args])
    return result


def probe(url):
    parsed = urlsplit(url)
    client = http.client.HTTPConnection(parsed.netloc, timeout=0.4)
    try:
        client.request("GET", parsed.path)
        response = client.getresponse()
        response.read()
        return response.status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        client.close()


def check(children):
    for child in children:
        if child.poll() is not None:
            raise RuntimeError(
                f"{Path(child.args[0]).name} exited prematurely ({child.returncode})"
            )


@contextmanager
def servers(commands, fixtures, workers=None):
    children = []
    clean = False
    try:
        start = time.monotonic()
        for index, command in enumerate(commands):
            env = os.environ.copy()
            env.pop("TOKIO_WORKER_THREADS", None)
            if workers is not None:
                env["TOKIO_WORKER_THREADS"] = str(workers[index])
            children.append(
                subprocess.Popen(
                    command,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
            )
        pending = dict(fixtures)
        while pending:
            check(children)
            pending = {p: f for p, f in pending.items() if not probe(f.ready)}
            if time.monotonic() - start > 45:
                raise RuntimeError("Not ready: " + ", ".join(pending))
            if pending:
                time.sleep(0.005)
        ready_ms = 1000 * (time.monotonic() - start)
        check(children)
        yield children, ready_ms
        check(children)
        clean = True
    finally:
        # Reap only direct children started by this trial, even on failed assertions.
        for child in children:
            if child.poll() is None:
                child.terminate()
        bad = []
        # A child can be the launcher, which stops its products and then the
        # Functions host. Killing it earlier would orphan them.
        deadline = time.monotonic() + STOP_SECONDS + 30
        for child in children:
            try:
                code = child.wait(timeout=max(deadline - time.monotonic(), 0))
            except subprocess.TimeoutExpired:
                child.kill()
                code = child.wait()
            if code != 0:
                bad.append((Path(child.args[0]).name, code))
        if clean and bad:
            raise RuntimeError(f"unexpected shutdown: {bad}")


def readings(children):
    check(children)
    rows = [sample(c.pid) for c in children]
    return {k: sum(row[k] for row in rows) for k in rows[0]}


def allocations(total, processes):
    count, extra = divmod(total, processes)
    return [count + (i < extra) for i in range(processes)]


def workload(fixtures, cycles, clients, rate=None):
    names = list(fixtures)
    first = time.monotonic_ns()

    def run(index):
        durations = {name: [] for name in fixtures}
        for i in range(index, cycles * len(names), clients):
            cycle, position = divmod(i, len(names))
            p = names[(cycle + position) % len(names)]
            start = time.monotonic_ns()
            if rate:
                # Count lateness, including queueing in the load generator.
                due = first + i * 1_000_000_000 // rate
                if due > start:
                    time.sleep((due - start) / 1e9)
                start = due
            fixtures[p].request()
            durations[p].append((time.monotonic_ns() - start) / 1e6)
        return durations

    with ThreadPoolExecutor(max_workers=clients) as workers:
        samples = list(workers.map(run, range(clients)))
    return {name: [t for sample in samples for t in sample[name]] for name in fixtures}


def deployment(bins, copies, layout, budget, per_process):
    fixtures = {}
    commands = []
    threads = []
    for i, copy in enumerate(copies):
        group = launches(bins, copy, layout)
        commands.extend(group)
        fixtures.update({f"{i}/{p}": f for p, f in copy.items()})
        if budget:
            threads.extend(allocations(budget, len(group)))
        elif per_process:
            threads.extend([per_process] * len(group))
    return commands, fixtures, threads or None


def order(layouts, pair):
    pivot = (pair // 2) % len(layouts)
    rotated = layouts[pivot:] + layouts[:pivot]
    return rotated[::-1] if pair % 2 else rotated


def observe(children, done):
    memory = []
    while not done.wait(0.1):
        size = readings(children)["memory"]
        memory.append((time.monotonic(), size))
    return memory


def during(samples, start, end):
    inside = [(when - start, size) for when, size in samples if start <= when <= end]
    return [t for t, _ in inside], [size for _, size in inside]


def exercise(fixtures, cycles, clients, rate, evidence_clients):
    if not evidence_clients:
        return workload(fixtures, cycles, clients, rate), 0
    stop = threading.Event()

    def sign():
        count = 0
        while not stop.is_set():
            fixtures["0/evidence"].request()
            count += 1
        return count

    with ThreadPoolExecutor(max_workers=evidence_clients) as pressure:
        extra = [pressure.submit(sign) for _ in range(evidence_clients)]
        try:
            times = workload(fixtures, cycles, clients, rate)
        finally:
            stop.set()
        return times, sum(job.result() for job in extra)


def latencies(timings):
    all_times = [t for values in timings.values() for t in values]
    groups = {**timings, "all": all_times}
    peers = [
        t
        for name, values in timings.items()
        if not name.endswith("/evidence")
        for t in values
    ]
    if peers and len(peers) < len(all_times):
        groups["peers"] = peers
    return {
        p: {str(n): percentile(ts, n) for n in [50, 95, 99]} for p, ts in groups.items()
    }


def trial(bins, copies, layout, args):
    # Other work on the machine distorts the timings, so record it.
    load = os.getloadavg()[0]
    commands, fixtures, threads = deployment(
        bins, [copy for copy, db in copies], layout, args.budget, args.threads
    )
    with servers(commands, fixtures, threads) as (children, startup):
        first = time.monotonic()
        with ThreadPoolExecutor(max_workers=len(fixtures)) as pool:
            list(pool.map(lambda f: f.request(), fixtures.values()))
        first_ops = startup + 1000 * (time.monotonic() - first)
        ready = readings(children)
        for fixture in fixtures.values():
            fixture.verify()
        workload(fixtures, args.warmup, args.clients)
        time.sleep(args.idle)
        done = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as recorder:
            before = readings(children)
            measurements = recorder.submit(observe, children, done)
            try:
                cpu = time.process_time()
                start = time.monotonic()
                timings, extra = exercise(
                    fixtures,
                    args.cycles,
                    args.clients,
                    args.rate,
                    args.evidence_clients,
                )
                end = time.monotonic()
                client_cpu = time.process_time() - cpu
            finally:
                done.set()
            after = readings(children)
            timestamps, memory = during(measurements.result(), start, end)
        elapsed = end - start
        time.sleep(args.idle)
        settled = readings(children)
        pg_memory = (
            sum(postgres_memory(pid) for _, (_, pid) in copies)
            if sys.platform.startswith("linux")
            else None
        )
        sessions = {}
        for copy, (db, _) in copies:
            rows = sql(
                db["breg"],
                "SELECT datname, count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid() GROUP BY datname;",
                ca=copy.database_ca,
            )
            for row in rows.splitlines():
                name, n = row.split("|")
                sessions[name] = sessions.get(name, 0) + int(n)
        for fixture in fixtures.values():
            fixture.verify()
        count = args.cycles * len(fixtures)
        if any(len(timings[p]) != args.cycles for p in fixtures):
            raise RuntimeError("missing operations")
        stop = time.monotonic()
    return {
        "layout": layout,
        "posture": copies[0][0].posture,
        "load_average": [load, os.getloadavg()[0]],
        "processes": len(commands),
        "workers_per_process": threads,
        "requests": count,
        "extra_requests": extra,
        "evidence_clients": args.evidence_clients,
        "target_requests_s": args.rate,
        "database_sessions": sessions,
        "settled_postgres_bytes": pg_memory,
        "copies": len(copies),
        "first_ops": ready,
        "first_ops_ms": first_ops,
        "memory_bytes": memory,
        "sample_times_s": timestamps,
        "ready_ms": startup,
        "stop_ms": (time.monotonic() - stop) * 1000,
        "before": before,
        "after": after,
        "settled": settled,
        "client_cpu_s": client_cpu,
        "elapsed_s": elapsed,
        "requests_s": count / elapsed,
        "cpu_ms_per_request": (after["cpu"] - before["cpu"]) * 1000 / (count + extra),
        "latency_ms": latencies(timings),
    }


@contextmanager
def environment(bins, products, *, peer=False, seed_layout="standalone", function=None):
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="compact-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        db, pid = stack.enter_context(cluster(root))
        fixtures = {}
        for p in products:
            directory = root / p
            directory.mkdir()
            if p == "breg":
                fixtures[p] = breg_fixture(directory, bins, db[p])
            elif p == "coordinator":
                kwargs = {"register": fixtures["breg"], "stack": stack} if peer else {}
                fixtures[p] = coordinator_fixture(
                    directory, bins, db[p], function=function, **kwargs
                )
            elif p == "casework":
                fixtures[p] = stack.enter_context(
                    casework_fixture(
                        directory, bins, db[p], role(db[p], "casework_runtime")
                    )
                )
            elif p == "messaging":
                fixtures[p] = stack.enter_context(
                    messaging_fixture(
                        directory, bins, db[p], role(db[p], "messaging_runtime")
                    )
                )
            else:
                fixtures[p] = stack.enter_context(evidence_fixture(directory, bins))
        service = prepare_service(
            root, fixtures, peer=peer, function=function is not None
        )
        fixtures = PreparedService(
            service, fixtures, external_functions=function is not None
        )
        # Seed the durable state once. Exclude setup and first-time dispatch from all trials.
        seed = launches(bins, fixtures, seed_layout)
        with servers(seed, fixtures):
            for fixture in fixtures.values():
                fixture.verify()
        yield fixtures, (db, pid)


def run(args, environment=environment):
    bins = args.binaries.resolve()

    def prepare(stack, layout):
        return [
            stack.enter_context(environment(bins, args.products, seed_layout=layout))
            for _ in range(args.copies)
        ]

    with ExitStack() as shared:
        reusable = prepare(shared, "standalone") if args.reuse else None
        for pair in range(args.pairs):
            for layout in order(args.layouts, pair):
                with ExitStack() as fresh:
                    copies = reusable or prepare(fresh, layout)
                    row = trial(bins, copies, layout, args)
                print(
                    json.dumps(
                        {
                            "pair": pair + 1,
                            "planned_pairs": args.pairs,
                            "planned_layouts": args.layouts,
                            "reuse": args.reuse,
                            "worker_policy": "budget"
                            if args.budget
                            else "per_process"
                            if args.threads
                            else "default",
                            "worker_count": args.budget or args.threads,
                            "platform": sys.platform,
                            "clients": args.clients,
                            "warmup": args.warmup,
                            "idle_s": args.idle,
                            **row,
                        }
                    ),
                    flush=True,
                )


def arguments(parser):
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--products", nargs="+", choices=PRODUCTS, default=PRODUCTS)
    parser.add_argument("--layouts", nargs="+", choices=LAYOUTS, default=LAYOUTS)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--copies", type=int, default=1)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--cycles", type=int, default=100)
    parser.add_argument("--idle", type=float, default=1)
    parser.add_argument("--clients", type=int, default=4)
    parser.add_argument(
        "--evidence-clients",
        type=int,
        default=0,
        help="Extra unpaced signing clients during a fixed-rate trial",
    )
    parser.add_argument(
        "--reuse", action="store_true", help="Reuse seeded databases across trials"
    )
    parser.add_argument(
        "--rate",
        type=int,
        help="Total requests per second, including queueing time in latency",
    )
    threads = parser.add_mutually_exclusive_group()
    threads.add_argument("--threads", type=int)
    threads.add_argument("--budget", type=int)
    args = parser.parse_args()
    if (
        min(args.clients, args.pairs, args.warmup, args.cycles, args.copies) < 1
        or len(set(args.layouts)) != len(args.layouts)
        or args.idle < 0
        or args.evidence_clients < 0
        or args.evidence_clients
        and (
            args.copies != 1
            or not args.rate
            or "evidence" not in args.products
            or len(args.products) < 2
        )
        or args.rate is not None
        and args.rate < 1
        or len(set(args.products)) != len(args.products)
        or args.threads is not None
        and args.threads < 1
        or args.budget is not None
        and args.budget < len(args.products)
        or "isolated" in args.layouts
        and ("evidence" not in args.products or len(args.products) < 2)
    ):
        parser.error("invalid sizes or placement")
    return args


if __name__ == "__main__":
    run(arguments(argparse.ArgumentParser(description=__doc__)))
