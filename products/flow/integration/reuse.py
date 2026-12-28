# SPDX-License-Identifier: Apache-2.0
"""Run the hosted single-office checks against one immutable executable set."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXECUTABLES = ("flow", "flow-host", "rstack", "breg", "bregctl", "casework", "caseworkctl",
               "documents", "documentsctl", "registry-render", "messaging", "messagingctl")


def manifest(folder):
    pins = {}
    for name in EXECUTABLES:
        path = folder / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"No installed executable for {name}")
        with path.open("rb") as binary:
            pins[name] = "sha256:" + hashlib.file_digest(binary, "sha256").hexdigest()
    return pins


def require_pins(folder, pins):
    observed = manifest(folder)
    changed = [name for name in pins if pins[name] != observed[name]]
    if changed:
        raise RuntimeError("Installed tools changed during the suite " + ", ".join(changed))


def evidence(text):
    """Whitelist public identifiers. Owner API replies and credentials stay local."""
    return dict(
        packages=re.findall(r"^Package (sha256:[a-f0-9]{64})$", text, re.M),
        plans=re.findall(r"^Plan (sha256:[a-f0-9]{64})$", text, re.M),
        receipts=re.findall(r"^Terminal receipt ([a-f0-9-]{36})$", text, re.M),
        refusals=re.findall(r"^Rejected [A-Za-z-]+ (flow\.[a-z.-]+)$", text, re.M),
    )


def cases(args):
    python = [sys.executable, "-u"]
    common = ["--bin-dir", args.bin_dir, "--postgres-bin-dir", args.postgres_bin_dir]
    both = [*common, "--flow-bin-dir", args.bin_dir]
    hosted = [*python, HERE / "hosted.py", *both]
    yield "authoring", [*python, "-m", "unittest", "discover", "-s", HERE]
    yield "publication", [*python, HERE / "publication.py", "--bin-dir", args.bin_dir]
    yield "catalogue", [*python, HERE / "catalogue.py", "--flow-bin-dir", args.bin_dir]
    for name in ("move", "submission", "move-pair", "permits", "documents", "offices", "inventory",
                 "stocktaking", "proposal-enquiry", "renewal", "renewal-class", "enquiry", "renewal-findings",
                 "renewal-business", "decision", "renewal-visits", "renewal-files"):
        yield name, [*hosted, name]
    yield "different-enquiry", [*hosted, "enquiry", "--different-enquiry"]
    yield "newer-filing", [*hosted, "renewal", "--newer-filing"]
    for name in ("move", "submission", "enquiry"):
        yield name + "-replay", [*hosted, name, "--replay"]
    for name in ("permits", "inventory"):
        yield name + "-recovery", [*hosted, name, "--recovery"]
    for name in ("permits", "offices", "documents", "renewal-visits", "renewal-files"):
        yield name + "-review-loss", [*hosted, name, "--review-recovery"]
    timed = [*hosted, "permits", "--timed"]
    yield "timed", timed
    yield "timed-review-loss", [*timed, "--review-recovery"]
    if args.expiry_clock:
        clock = [*timed, "--expiry-clock", args.expiry_clock]
        yield "expiry", clock
        yield "delayed-wake", [*clock, "--delayed-wake"]
        yield "overdue", [*clock, "--recover-overdue"]
    delivery = [*python, HERE / "delivery_runs.py", *both, "--case"]
    for name in ("letter", "mail", "sms", "archive", "grant", "combined"):
        yield name, [*delivery, name]
    yield "combined-loss", [*delivery, "combined", "--loss"]
    for name in ("failed", "cancelled", "delivery-expired", "unknown", "late-revoked"):
        variant = "combined" if name == "late-revoked" else "sms"
        yield name, [*delivery, variant, "--scenario", name]
    yield "register-modes", [*python, HERE / "test_register_modes.py", *common]
    issue = [*python, HERE / "issuance_runs.py", *both]
    yield "issuance", issue
    yield "issuance-loss", [*issue, "--loss"]
    for scenario in ("failed", "no-contact", "wrong-source", "wrong-recipient", "missing-time", "wrong-policy"):
        yield "issuance-" + scenario, [*issue, "--scenario", scenario]
    yield "issuance-archive", [*python, HERE / "issuance_archive.py", *both]
    for name in ("report", "signed", "office-exchange"):
        path = HERE.parents[1] / "casework/scripts" / (name + ("-journey.py" if name == "office-exchange" else "-file-journey.py"))
        yield name + "-files", [*python, path]
    if args.candidate:
        yield "independent", [*hosted, "enquiry", "--candidate", args.candidate,
                              "--expected-digest", args.expected_digest]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True, help="New, private directory for this run")
    parser.add_argument("--expiry-clock", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--expected-digest")
    parser.add_argument("--only", action="append", help="Run named checks only, marking the report partial")
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 5),
                        help="Parallel disposable installations. Each uses its own database and ports")
    args = parser.parse_args()
    if not __debug__ or os.environ.get("PYTHONOPTIMIZE"):
        parser.error("checks require Python assertions")
    if bool(args.candidate) != bool(args.expected_digest):
        parser.error("the candidate and the reviewed package digest are both required")
    if args.expected_digest and not re.fullmatch(r"sha256:[0-9a-f]{64}", args.expected_digest):
        parser.error("expected a SHA-256 package digest")
    for key in ("bin_dir", "postgres_bin_dir", "expiry_clock", "candidate"):
        if path := getattr(args, key):
            setattr(args, key, path.resolve(strict=True))
    runs = dict(cases(args))
    if args.only:
        if unknown := set(args.only) - set(runs):
            parser.error(f"unknown checks {sorted(unknown)}")
        runs = {name: runs[name] for name in args.only}
    env = dict(os.environ, FLOW_BIN_DIR=str(args.bin_dir), FLOW_PG_BIN=str(args.postgres_bin_dir),
               CASEWORK_JOURNEY_POSTGRES_BIN=str(args.postgres_bin_dir))
    for name in ("casework", "caseworkctl", "documents", "documentsctl"):
        env[name.upper()+"_BIN"] = str(args.bin_dir / name)
    os.umask(0o077)
    args.evidence.mkdir(mode=0o700)
    pins = manifest(args.bin_dir)
    (args.evidence / "executables.json").write_text(json.dumps(pins, sort_keys=True, indent=2) + "\n")
    partial = bool(args.only or not args.expiry_clock or not args.candidate)
    def execute(name, command):
        require_pins(args.bin_dir, pins)
        print("Running", name, flush=True)
        start = time.monotonic()
        log = args.evidence / (name + ".log")
        with log.open("xb") as stream:
            status = subprocess.run(command, env=env, stdout=stream, stderr=subprocess.STDOUT).returncode
        require_pins(args.bin_dir, pins)
        return dict(name=name, exitCode=status, seconds=round(time.monotonic() - start, 2),
                    logDigest="sha256:" + hashlib.sha256(log.read_bytes()).hexdigest(),
                    **evidence(log.read_text(errors="replace")))

    results = []
    with (args.evidence / "checks.jsonl").open("x") as ledger, ThreadPoolExecutor(args.jobs) as pool:
        pending = [pool.submit(execute, name, command) for name, command in runs.items()]
        for future in as_completed(pending):
            record = future.result()
            print(json.dumps(record, sort_keys=True), file=ledger, flush=True)
            print(record["name"], "passed" if record["exitCode"] == 0 else "failed", flush=True)
            results.append(record)
    require_pins(args.bin_dir, pins)
    failures = [r["name"] for r in results if r["exitCode"] != 0]
    summary = dict(partial=partial, checks=len(results), failed=failures, matchingExecutables=True)
    (args.evidence / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
