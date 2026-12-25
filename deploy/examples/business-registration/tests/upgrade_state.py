#!/usr/bin/env python3
"""Compare the state of a reviewed-notice host before and after an upgrade.

    upgrade_state.py record REFERENCE_CONFIG docker compose ARGS...
        prints the row count of every table and the length of every audit
        journal of the four products, as JSON
    upgrade_state.py compare BEFORE AFTER [--written] [--ended-waits N]
        fails and names each table and journal that lost something. With
        --written, each journal of a serving product must also have grown.
        N cases ended their wait in between, and Coordinator deletes those.
    upgrade_state.py coordinator-mode EXIT_CODE OUTPUT
        prints same-layout or new-layout, from what the plan of the new
        coordinatorctl answered about the namespace of the old release

The counting and the comparison are those of release/scripts/rehearse-upgrade.py.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[4]
DATABASES = ("applications", "review_casework", "review_coordinator", "notice_messaging")
PRODUCTS = ("breg", "casework", "coordinator", "messaging")
NEW_LAYOUT = "Another version created this namespace"


def release_rehearsal():
    path = REPO / "release/scripts/rehearse-upgrade.py"
    spec = importlib.util.spec_from_file_location("rehearse_upgrade", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ComposePostgres:
    """The one method that Postgres.row_counts of the release rehearsal needs."""

    def __init__(self, compose):
        self.compose = compose

    def sql(self, database, statement):
        command = [*self.compose, "exec", "-T", "--user", "postgres", "postgres", "psql", "--username", "postgres",
                   "--dbname", database, "--tuples-only", "--no-align", "--set", "ON_ERROR_STOP=1"]
        return subprocess.run(command, input=statement, text=True, check=True, stdout=subprocess.PIPE).stdout.strip()


def record(config, compose):
    rehearsal = release_rehearsal()
    postgres = ComposePostgres(compose)
    rows = {f"{database}: {table}": count for database in DATABASES
            for table, count in rehearsal.Postgres.row_counts(postgres, database).items()}
    audit = {}
    for product in PRODUCTS:
        directory = config / product / "audit"
        for name in sorted({path.name for path in directory.glob("*.jsonl")}):
            audit[f"{product}/{name}"] = rehearsal.audit_record_count(directory, name)
        if not audit.get(f"{product}/audit.jsonl"):
            raise SystemExit(f"error: {product} has no audit journal")
    return {"rows": rows, "audit": audit}


def losses(before, after, written, ended_waits=0):
    rehearsal = release_rehearsal()
    # Coordinator deletes the wait of a case when the wait ends.
    rows = {table: count + ended_waits * table.endswith(".completion_waits") for table, count in after["rows"].items()}
    found = rehearsal.row_count_losses(before["rows"], rows)
    # A tool's journal can be empty. record() refuses an empty one of a product.
    for journal, count in sorted((name, count) for name, count in before["audit"].items() if count):
        grown = int(written and journal.endswith("/audit.jsonl"))
        found += rehearsal.audit_stream_losses(journal, count, after["audit"].get(journal, 0), grown)
    return found


def coordinator_mode(code, output):
    if code == 0:
        return "same-layout"
    if NEW_LAYOUT in output:
        return "new-layout"
    raise SystemExit("error: the plan of the new coordinatorctl failed for another reason than a new layout")


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    recorded = commands.add_parser("record")
    recorded.add_argument("config", type=Path)
    recorded.add_argument("compose", nargs=argparse.REMAINDER)
    compared = commands.add_parser("compare")
    compared.add_argument("before", type=Path)
    compared.add_argument("after", type=Path)
    compared.add_argument("--written", action="store_true")
    compared.add_argument("--ended-waits", type=int, default=0)
    mode = commands.add_parser("coordinator-mode")
    mode.add_argument("code", type=int)
    mode.add_argument("output", type=Path)
    given = parser.parse_args(arguments)
    if given.command == "record":
        print(json.dumps(record(given.config, given.compose), indent=2, sort_keys=True))
    elif given.command == "coordinator-mode":
        print(coordinator_mode(given.code, given.output.read_text(encoding="utf-8")))
    else:
        found = losses(json.loads(given.before.read_text()), json.loads(given.after.read_text()), given.written,
                       given.ended_waits)
        for loss in found:
            print(f"lost: {loss}", file=sys.stderr)
        return int(bool(found))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
