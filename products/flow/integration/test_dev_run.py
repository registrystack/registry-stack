# SPDX-License-Identifier: Apache-2.0
"""Exercise rstack dev through the public launcher with disposable owners."""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

import psycopg

from dev_mapping import recipe
from hosted import POLICY, check_delivery
from permit_runs import check_issued, decide, inspection, pending
from permits import DAY, VENUE, counter_action
from projects import project, read, write
from receiver import wait_for
from reviews import staff_queue
from services import Owners, PLATFORM, STACK, database


def exercise(root, binaries, pg):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
    state = root / "runs"
    env["RSTACK_DEV_STATE_DIR"] = str(state)
    for name in ("breg", "bregctl", "casework", "caseworkctl", "flow", "flow-host"):
        env["RSTACK_" + name.upper().replace("-", "_") + "_BIN"] = str(binaries / name)
    # Reserve the destination in the owner's externalBreg fixture.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        source = project(root, "permits", f"http://127.0.0.1:{port}", binaries)
    service = read(source / "service.yaml")
    projects = service["products"]["flow"] = {"projects": {}}
    for name in ("quote", "permit", "renewal-sites"):
        shutil.copytree(STACK / "products/flow/examples" / name, source / name)
        projects["projects"][name] = {"path": name}
    write(source / "service.yaml", service)
    with database(root, pg) as settings:
        env.update(settings)
        try:
            owners = Owners(source, binaries, env)
            run = owners.run
            report = owners.dev("status", run)
            assert report["flows"] == owners.report["flows"]
            assert set(report["flows"]) == {"quote", "permit"}, report.get("unstartedFlows")
            [missing] = report["unstartedFlows"]
            assert missing["check"] == "passed" and "renewal-sites" in missing["message"]
            assert "owner" in missing["message"]
            assert report["flows"]["quote"]["role"] == "counter-intake"
            assert "role" not in report["flows"]["permit"]
            clients = read(state / run / "flow.quote/runtime.yaml")["clients"]
            assert clients == {"dev-caller": dict(role="counter-intake",
                                                   scopes={"flow:start": "start", "flow:status": "read-own"})}

            def call(*args, body=None):
                return subprocess.run(
                    [binaries / "rstack", "--install-root", root / "rstack-install", "dev", "flow", *args],
                    cwd=source, env=env, input=body, text=True, capture_output=True, timeout=90)

            def start():
                result = call("start", run, "quote", "quote", "--key", "estimate-1", body='{"level":3}')
                result.check_returncode()
                return json.loads(result.stdout)["run"]

            refused = call("start", run, "permit", "permit_issue", "--key", "manual", body="{}")
            assert refused.returncode != 0 and "machine caller" in refused.stderr
            admitted = start()
            assert start() == admitted

            def completed():
                result = call("status", run, "quote", admitted)
                result.check_returncode()
                return json.loads(result.stdout)["state"] == "completed"

            wait_for(completed, 90)
            print("Replayed quote", admitted, flush=True)
            staff_queue(owners, "permits", "permit-office", ["staff", "relief"])
            form = dict(venue=VENUE, day=DAY)
            record = counter_action(owners, "save_draft", form, "draft")["recordId"]
            counter_action(owners, "submit_application", dict(form, applicationId=record, socialLevel=3), "file")
            check_delivery(owners)
            # Event processes have no machine caller. Observe the disposable
            # ledger read-only without granting a developer read-all.
            address = urlsplit((state / run / "flow-permit-runtime-url").read_text())
            assert address.hostname == "127.0.0.1" and run in address.path
            with psycopg.connect(env["RSTACK_DEV_DATABASE_URL"], dbname=address.path[1:],
                                 sslmode="verify-full", sslrootcert=env["RSTACK_DEV_DATABASE_CA"],
                                 options="-c default_transaction_read_only=on") as db:
                def phase():
                    [row] = db.execute("SELECT run_id,state,outcome FROM registry_flow.flow_runs").fetchall()
                    return row

                wait_for(lambda: phase()[1] == "waiting", 90)
                tasks = wait_for(lambda: pending(owners), 90)
                decision = decide(owners, tasks, record, "higher", None, POLICY)
                wait_for(lambda: phase()[1] == "completed", 90)
                assert phase()[2] == "issued"
                print("Permit", *phase(), flush=True)
                [issued] = inspection(owners)
                check_issued([issued], record, "higher", decision, issued["recordId"])
        finally:
            for live in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", live.name)
            PLATFORM["nothing_left_behind"](state)
        for host in report["flows"].values():
            with socket.socket() as sock:
                assert sock.connect_ex(("127.0.0.1", urlsplit(host["origin"]).port)) != 0
        with psycopg.connect(env["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                             sslrootcert=env["RSTACK_DEV_DATABASE_CA"]) as db:
            for table, field in (("pg_database", "datname"), ("pg_roles", "rolname")):
                assert not db.execute(f"SELECT 1 FROM {table} WHERE {field} LIKE %s", ("%" + run + "%",)).fetchall()


class DevelopmentFlowTests(unittest.TestCase):
    def test_permit_and_quote(self):
        binaries = Path(os.environ["FLOW_BIN_DIR"]).resolve()
        pg = Path(os.environ["FLOW_PG_BIN"]).resolve()
        self.assertEqual(recipe(binaries), read(Path(__file__).with_name("dev-permit.json")))
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), binaries, pg)
