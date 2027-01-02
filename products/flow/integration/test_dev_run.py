# SPDX-License-Identifier: Apache-2.0
"""Exercise rstack dev through the public launcher with disposable owners."""

from copy import deepcopy
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

import jwt
import psycopg

from dev_mapping import recipe
from hosted import POLICY, check_delivery
from permit_runs import check_issued, decide, inspection, pending
from permits import DAY, VENUE, counter_action
from projects import project, read, write
from receiver import wait_for
from reviews import staff_queue
from services import Owners, PLATFORM, STACK, database


def exercise(root, binaries, pg, connected="permit", *, short_run=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
    state = root / "runs"
    env["RSTACK_DEV_STATE_DIR"] = str(state)
    for name in ("breg", "bregctl", "casework", "caseworkctl", "flow", "flow-host"):
        env["RSTACK_" + name.upper().replace("-", "_") + "_BIN"] = str(binaries / name)

    def call(*args, body=None):
        return subprocess.run(
            [binaries / "rstack", "--install-root", root / "rstack-install", "dev", "flow", *args],
            cwd=source, env=env, input=body, text=True, capture_output=True, timeout=90, check=False)

    # Reserve the destination in the owner's externalBreg fixture.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        source = project(root, "permits", f"http://127.0.0.1:{port}", binaries)
    service = read(source / "service.yaml")
    projects = service["products"]["flow"] = {"projects": {}}
    for name in ("quote", "permit", "renewal-sites"):
        shutil.copytree(STACK / "products/flow/examples" / name, source / name)
        projects["projects"][connected if name == "permit" else name] = {"path": name}
    dev = read(source / "dev.yaml")
    binding = read(Path(__file__).with_name("dev-permit.json"))
    if connected == "district":
        # Another package, project id and connection alias against the same owners.
        folder = source / "permit"
        for file in [folder / "flow.yaml", folder / "processes/issue.bpmn", *folder.glob("examples/*.json")]:
            file.write_text(file.read_text().replace("event_permits", "district_applications")
                            .replace("register.", "records.").replace("register:", "records:")
                            .replace("[register,", "[records,"))
        district = recipe(binaries, folder)
        assert district["expectedDigest"] != binding["expectedDigest"]
        district["providers"]["records"] = district["providers"].pop("register")
        district["hook"]["provider"] = "records"
        registers = service["products"]["breg"]["projects"]
        registers["filing-authority"] = registers.pop("breg")
        dev["audiences"]["filing-authority"] = dev["audiences"].pop("breg")
        district["providers"]["records"]["owner"] = "filing-authority"
        binding = district
    dev["bindings"]["flow"] = {connected: binding}
    if short_run:
        for name in ("second", "third"):
            shutil.copytree(source / "quote", source / name)
            projects["projects"][name] = {"path": name}
    elif connected == "permit":
        for invalid in ("stale", "wrong-role", "extra-scope", "bad-registry", "bad-schema"):
            shutil.copytree(source / "permit", source / invalid)
            projects["projects"][invalid] = {"path": invalid}
            candidate = dev["bindings"]["flow"][invalid] = deepcopy(binding)
            grant = candidate["providers"]["register"]["operations"]["read"]
            if invalid == "stale":
                candidate["expectedDigest"] = "sha256:" + "0" * 64
            elif invalid == "wrong-role":
                grant["role"] = "unlisted"
            elif invalid == "bad-registry":
                candidate["hook"]["registry"] = "other"
            elif invalid == "bad-schema":
                candidate["hook"]["schema"] = candidate["hook"]["schema"][:-64] + "0" * 64
            else:
                grant["scopes"].append("registry:events:issue")
    write(source / "dev.yaml", dev)
    write(source / "service.yaml", service)
    with database(root, pg) as settings:
        env.update(settings)
        try:
            if connected == "permit" and not short_run:
                checked = PLATFORM["dev"](binaries, env, source, "check", ".")
                assert {"bad-schema", "bad-registry"}.issubset(checked["unstartedFlows"])
                assert "permit" not in checked["unstartedFlows"]
            if short_run:
                ready = PLATFORM["dev"](binaries, env, source, "start", ".", "--ttl", "4s", "--no-watch")
                assert set(ready["flows"]) == {"permit", "quote", "second", "third"}
                assert_worker_expiry(state, ready)
                return
            owners = Owners(source, binaries, env)
            run = owners.run
            report = owners.dev("status", run)
            assert report["flows"] == owners.report["flows"]
            assert set(report["flows"]) == {"quote", connected}, report.get("unstartedFlows")
            skipped = {row["project"]: row for row in report["unstartedFlows"]}
            if connected == "permit":
                message = skipped.pop("stale")["message"]
                assert "package revision" in message
                for invalid in ("wrong-role", "extra-scope"):
                    message = skipped.pop(invalid)["message"]
                    assert "exact service role, profile and scopes" in message
                for invalid in ("bad-registry", "bad-schema"):
                    message = skipped.pop(invalid)["message"]
                    assert "BReg delivery" in message
            assert_worker_expiry(state, report)
            [missing] = skipped.values()
            assert missing["check"] == "passed" and "renewal-sites" in missing["message"]
            assert "owner" in missing["message"]
            assert report["flows"]["quote"]["role"] == "counter-intake"
            assert "role" not in report["flows"][connected]
            clients = read(state / run / "flow.quote/runtime.yaml")["clients"]
            assert clients == {"dev-caller": dict(role="counter-intake",
                                                   scopes={"flow:start": "start", "flow:status": "read-own"})}

            def start():
                result = call("start", run, "quote", "quote", "--key", "estimate-1", body='{"level":3}')
                result.check_returncode()
                return json.loads(result.stdout)["run"]

            refused = call("start", run, connected, "permit_issue", "--key", "manual", body="{}")
            assert refused.returncode != 0 and "machine caller" in refused.stderr
            admitted = start()
            assert start() == admitted
            conflict = call("start", run, "quote", "quote", "--key", "estimate-1", body='{"level":4}')
            assert conflict.returncode != 0 and "flow.request.conflict" in conflict.stderr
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
            address = urlsplit((state / run / f"flow-{connected}-runtime-url").read_text())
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
                print(connected, binding["expectedDigest"], *phase(), flush=True)
                [issued] = inspection(owners)
                check_issued([issued], record, "higher", decision, issued["recordId"])
        finally:
            for live in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", live.name)
            PLATFORM["nothing_left_behind"](state)
        for host in report["flows"].values():
            with socket.socket() as sock:
                assert sock.connect_ex(("127.0.0.1", urlsplit(host["origin"]).port)) != 0
        after_stop = call("status", run, "quote", admitted)
        assert after_stop.returncode != 0 and "no development run" in after_stop.stderr
        assert_removed(env, run)

        if connected == "district":
            return

        # A second service has no Casework and no owner connections for intake.
        source = root / "directory"
        shutil.copytree(STACK / "products/breg/examples/minimal", source)
        service = read(source / "service.yaml")
        entries = {"desk": "blank", "filings": "permit", "divided": "shared"}
        service["products"]["flow"] = {"projects": {k: {"path": v} for k, v in entries.items()}}
        for name in entries.values():
            shutil.copytree(STACK / "products/flow/examples" / name, source / name)
        write(source / "service.yaml", service)
        dev = read(source / "dev.yaml")
        dev["bindings"] = {"flow": {"filings": binding}}
        write(source / "dev.yaml", dev)
        schema = source / "blank/contracts/requests/request.schema.json"
        request = read(schema)
        request["properties"]["ticket"] = {"type": "integer", "minimum": 1, "maximum": 100}
        write(schema, request)
        config = source / "shared/flow.yaml"
        shared = read(config)
        shared["processes"]["amendment"]["callers"]["machine"]["roles"] = ["different-office"]
        write(config, shared)
        try:
            owners = Owners(source, binaries, env)
            run = owners.run
            report = owners.dev("status", run)
            assert set(report.get("flows", {})) == {"desk"}, report.get("unstartedFlows")
            assert report["flows"]["desk"]["role"] == "intake"
            missing = {x["project"]: x for x in report["unstartedFlows"]}
            assert set(missing) == {"filings", "divided"}
            assert missing["filings"]["check"] == missing["divided"]["check"] == "passed"
            assert "Missing owner casework" in missing["filings"]["message"]
            assert "common machine caller role" in missing["divided"]["message"]
            denied = call("start", run, "divided", "amendment", "--key", "wrong", body='{"level":3}')
            assert denied.returncode != 0 and "machine caller" in denied.stderr
            received = call("start", run, "desk", "request", "--key", "ticket-7", body='{"ticket":7}')
            received.check_returncode()
            ticket = json.loads(received.stdout)["run"]
            assert ticket != admitted
            wait_for(lambda: owners.dev("flow", "status", run, "desk", ticket)["state"] == "completed", 90)
            print("Intake", ticket, "completed", flush=True)
        finally:
            for live in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", live.name)
            PLATFORM["nothing_left_behind"](state)
        assert_removed(env, run)


def assert_worker_expiry(state, report):
    workers = list((state / report["run_id"]).glob("binding-*-token-*"))
    assert workers
    for worker in workers:
        claims = jwt.decode(worker.read_text(), options={"verify_signature": False})
        assert claims["exp"] == report["expires_at"], (claims["exp"], report["expires_at"])


def assert_removed(env, run):
    with psycopg.connect(env["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=env["RSTACK_DEV_DATABASE_CA"]) as db:
        for table, field in (("pg_database", "datname"), ("pg_roles", "rolname")):
            assert not db.execute(f"SELECT 1 FROM {table} WHERE {field} LIKE %s", ("%" + run + "%",)).fetchall()


class DevelopmentFlowTests(unittest.TestCase):
    def test_short_run(self):
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), Path(os.environ["FLOW_BIN_DIR"]).resolve(),
                     Path(os.environ["FLOW_PG_BIN"]).resolve(), short_run=True)

    def test_flow_only(self):
        binaries = Path(os.environ["FLOW_BIN_DIR"]).resolve()
        pg = Path(os.environ["FLOW_PG_BIN"]).resolve()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "service"
            source.mkdir()
            state = root / "runs"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
            env["RSTACK_DEV_STATE_DIR"] = str(state)
            for name in ("bregctl", "flow", "flow-host"):
                env["RSTACK_" + name.upper().replace("-", "_") + "_BIN"] = str(binaries / name)
            example = STACK / "products/breg/examples/minimal"
            service = read(example / "service.yaml")
            service.pop("roles")
            names = ("quote", "waiting-room")
            service["products"] = {"flow": {"projects": {name: {"path": name} for name in names}}}
            for name in names:
                shutil.copytree(STACK / "products/flow/examples" / name, source / name)
            write(source / "service.yaml", service)
            dev = read(example / "dev.yaml")
            dev.update(issuer="run", people={}, audiences={})
            write(source / "dev.yaml", dev)
            journeys = read(example / "dev-journeys.yaml")
            journeys["journeys"] = []
            write(source / dev["journeyFile"], journeys)
            PLATFORM["dev"](binaries, env, source, "check", ".")
            dev["bindings"] = {"flow": {"retired": read(Path(__file__).with_name("dev-permit.json"))}}
            write(source / "dev.yaml", dev)
            refusal = PLATFORM["dev"](binaries, env, source, "check", ".", expected=1)
            self.assertIn("/bindings/flow/retired", str(refusal))
            del dev["bindings"]
            write(source / "dev.yaml", dev)
            with database(root, pg) as settings:
                env.update(settings)
                try:
                    owners = Owners(source, binaries, env)
                    self.assertEqual(owners.origins, {})
                    self.assertEqual(set(owners.report.get("flows", {})), set(names), owners.report.get("unstartedFlows"))
                    site = read(state / owners.run / "flow.waiting-room/installation.yaml")
                    self.assertEqual(set(site["providers"]["office"]), {"provider", "contractRef", "expectedDigest"})
                    self.assertFalse(list((state / owners.run).glob("binding-*-token-*")))
                    for name, process, body in (("quote", "quote", '{"level":3}'),
                                                ("waiting-room", "accept", '{"finding":"blocked"}')):
                        result = subprocess.run(
                            [binaries / "rstack", "--install-root", root / "rstack-install", "dev", "flow",
                             "start", owners.run, name, process, "--key", "desk-1"],
                            cwd=source, env=env, input=body, text=True, capture_output=True, timeout=90, check=True)
                        ticket = json.loads(result.stdout)["run"]
                        wait_for(lambda: owners.dev("flow", "status", owners.run, name, ticket)["state"] == "completed", 90)
                finally:
                    for live in PLATFORM["live_runs"](state):
                        PLATFORM["dev"](binaries, env, source, "stop", live.name)
                    PLATFORM["nothing_left_behind"](state)
                assert_removed(env, owners.run)

    def test_permit_quote_and_local_intake(self):
        binaries = Path(os.environ["FLOW_BIN_DIR"]).resolve()
        pg = Path(os.environ["FLOW_PG_BIN"]).resolve()
        self.assertEqual(recipe(binaries), read(Path(__file__).with_name("dev-permit.json")))
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), binaries, pg)

    def test_district_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), Path(os.environ["FLOW_BIN_DIR"]).resolve(),
                     Path(os.environ["FLOW_PG_BIN"]).resolve(), "district")
