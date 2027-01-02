# SPDX-License-Identifier: Apache-2.0
"""Exercise installation and recovery of one named inspection booking.

Set FLOW_PG_BIN, FLOW_TEST_EXTERNAL_IP (existing private IPv4) and
FLOW_TEST_EXTERNAL_TLS (disposable ca.pem, server.pem and server.key for
that address). Run python3 -B direct_booking.py --flow-bin-dir FLOW_BIN.
Add --recovery for a partner that charges for each visit, gets one send and
can answer late. That run also kills the host and the partner.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import closing, contextmanager, ExitStack
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler
import json
import multiprocessing
import os
from pathlib import Path
import re
import secrets
import shutil
from socketserver import TCPServer
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from threading import Event, Thread

from python_service import interface
from receiver import unique_fields, wait_for

SOURCE = Path(__file__).resolve().with_suffix("")
PROVIDER = SOURCE / "contracts/providers/partner.inspection.json"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def grant(address):
    ip = interface(address)
    if ip.version != 4:
        raise ValueError("Select the approved private IPv4 interface")
    protocol = dict(lookupPath="/visits/by-request/{operationKey}",
                    settlementPath="/visits/by-request/{operationKey}/settle",
                    committedStatus=201, idPointer="/id",
                    retired=dict(pointer="/code", equals="key_retired"),
                    nonCommit=dict(pointer="/code", equals="slot_taken"))
    policy = dict(enabled=True, effect="write", destination="fixed", path="/visits", methods=["POST"],
                  recipient="district", purpose="check", verifiedFields=["visit"], protocol=protocol,
                  authentication="bearer", network="private", transport="verified-tls",
                  allowedPrivateCidrs=[f"{ip}/32"], caBundleRef="secret:env/BOOKING_CA",
                  connectTimeoutMilliseconds=500, attemptTimeoutMilliseconds=2000,
                  maximumRequestBytes=8192, maximumResponseBytes=2048, maximumRequestsPerMinute=60)
    return dict(role="booking-worker", profile="direct", tokenRef="secret:env/BOOKING_TOKEN",
                attemptTimeoutMilliseconds=2000, variants=[dict(settings=dict(version="1"), directHttp=policy)])


class Partner:
    """The office owns its reservations independently of the Flow database."""

    def __init__(self, path):
        self.path = path
        # Each charge gets a line here, apart from Flow and from the bookings. This
        # partner refuses a second purchase by itself and reads the file before it
        # charges, so one line proves that protection. That Flow sends a request
        # once is proved by the list of exchanges.
        self.bank = path.with_suffix(".charges")
        self.drop, self.miss, self.defer = set(), set(), set()
        self.deferred = {}
        self.handed, self.release = Event(), Event()
        self.release.set()
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS bookings (k TEXT PRIMARY KEY, digest TEXT NOT NULL, "
                       "application TEXT UNIQUE NOT NULL, visit TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS retired (k TEXT PRIMARY KEY, digest TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS claims (k TEXT PRIMARY KEY, digest TEXT NOT NULL, "
                       "application TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS faults (application TEXT PRIMARY KEY, fault TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS exchanges (n INTEGER PRIMARY KEY, k TEXT, action TEXT, "
                       "digest TEXT, status INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS rejections (n INTEGER PRIMARY KEY)")
            db.commit()

    @property
    def events(self):
        found = defaultdict(list)
        with closing(sqlite3.connect(self.path)) as db:
            for key, *event in db.execute("SELECT k, action, digest, status FROM exchanges ORDER BY n"):
                found[key].append(tuple(event))
        return found

    @property
    def rejected(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT count(*) FROM rejections").fetchone()[0]

    def reject(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO rejections DEFAULT VALUES")

    @property
    def charges(self):
        lines = self.bank.read_text().splitlines() if self.bank.exists() else []
        return Counter(json.loads(line) for line in lines)

    def charge(self, application):
        with self.bank.open("a") as bank:
            bank.write(json.dumps(application) + "\n")
            bank.flush()
            os.fsync(bank.fileno())

    def set_fault(self, application, name):
        """late: charge without a result or a reply. stall: the same, and keep the
        connection open. bare: refuse without the request key."""
        if name not in ("late", "stall", "bare"):
            raise ValueError("Unknown fault")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR REPLACE INTO faults VALUES (?,?)", (application, name))

    def faulty(self, application):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT fault FROM faults WHERE application=?", (application,)).fetchone()
            return row and row[0]

    def book(self, db, application):
        """Charge a claimed visit that has no charge yet, and keep its one result."""
        key, digest = db.execute("SELECT k, digest FROM claims WHERE application=?", (application,)).fetchone()
        prior = db.execute("SELECT visit FROM bookings WHERE k=?", (key,)).fetchone()
        if prior:
            return prior[0]
        if not self.charges[application]:
            self.charge(application)
        visit = "visit-" + str(db.execute("SELECT count(*)+1 FROM bookings").fetchone()[0])
        db.execute("INSERT INTO bookings VALUES (?,?,?,?)", (key, digest, application, visit))
        return visit

    def finish(self, application):
        """The result of a charged visit arrives in the office."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            return self.book(db, application)

    def record(self, key):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT digest, application, visit FROM bookings WHERE k=?", (key,)).fetchone()

    def send(self, key, digest, application):
        if not (DIGEST.fullmatch(key) and DIGEST.fullmatch(digest) and 1 <= len(application) <= 48):
            raise ValueError("Expected the original owner binding")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            closed = db.execute("SELECT digest FROM retired WHERE k=?", (key,)).fetchone()
            if closed:
                if closed != (digest,):
                    raise ValueError("Changed retired request")
                return 410, dict(requestKey=key, requestDigest=digest, code="key_retired")
            prior = db.execute("SELECT digest, application FROM claims WHERE k=?", (key,)).fetchone()
            if prior and prior != (digest, application):
                raise ValueError("Changed original request")
            if db.execute("SELECT 1 FROM claims WHERE application=?", (application,)).fetchone():
                return 409, dict(requestKey=key, code="slot_taken")
            db.execute("INSERT INTO claims VALUES (?,?,?)", (key, digest, application))
        # The claim is stored before any money moves, so no other key can buy this visit.
        if self.faulty(application) in ("late", "stall"):
            self.charge(application)
            return None
        return 201, dict(requestKey=key, id=self.finish(application))

    def settle(self, key, digest):
        # Serialize settlement and delivery on the same independent owner ledger.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT digest, application FROM claims WHERE k=?", (key,)).fetchone()
            if prior:
                if prior[0] != digest:
                    raise ValueError("Changed booking proof")
                return 200, dict(requestKey=key, id=self.book(db, prior[1]))
            db.execute("INSERT OR IGNORE INTO retired VALUES (?,?)", (key, digest))
            if db.execute("SELECT digest FROM retired WHERE k=?", (key,)).fetchone() != (digest,):
                raise ValueError("Changed retirement proof")
            return 410, dict(requestKey=key, requestDigest=digest, code="key_retired")

    def exchange(self, method, path, body, digest=None):
        if method == "POST" and path == "/visits":
            if set(body) != {"application", "requestKey"}:
                raise ValueError("Unexpected disclosure")
            action, key, application = "send", body["requestKey"], body["application"]
            if not (isinstance(key, str) and DIGEST.fullmatch(key)
                    and isinstance(digest, str) and DIGEST.fullmatch(digest)
                    and isinstance(application, str) and 1 <= len(application) <= 48):
                raise ValueError("Missing request correlation")
            # A delayed envelope has reached the office but has not booked anything.
            if application in self.defer:
                self.deferred[key] = (key, digest, application)
                result = None
            else:
                result = self.send(key, digest, application)
                fault = self.faulty(application)
                if fault == "bare" and result[0] == 409:
                    result[1].pop("requestKey")
                elif fault == "stall":
                    self.release.clear()
            if application in self.drop:
                self.drop.remove(application)
                result = None
        else:
            match = re.fullmatch(r"/visits/by-request/(sha256:[a-f0-9]{64})(/settle)?", path)
            if not match:
                raise ValueError("Unknown request")
            key = match[1]
            if method == "GET" and not match[2] and body is None:
                action, result = "lookup", (404, dict(requestKey=key))
                prior = self.record(key)
                if prior:
                    digest, application, visit = prior
                    if application in self.miss:
                        self.miss.remove(application)
                    else:
                        result = 200, dict(requestKey=key, id=visit)
            elif (method == "POST" and match[2] and set(body) == {"requestKey", "requestDigest"}
                  and body["requestKey"] == key and DIGEST.fullmatch(body["requestDigest"])):
                action, digest = "settle", body["requestDigest"]
                result = self.settle(key, digest)
            else:
                raise ValueError("Wrong method or request correlation")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO exchanges (k, action, digest, status) VALUES (?,?,?,?)",
                       (key, action, digest, result[0] if result else None))
        return result


@contextmanager
def listener(ip, tls, token, office, port=0):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / "server.pem", tls / "server.key")

    class Server(TCPServer):
        allow_reuse_address = True

        def verify_request(self, request, address):
            request.settimeout(4)
            if address[0] != ip:
                office.reject()
                print(f"Partner refused a peer from {address[0]}. It accepts only {ip}.", file=sys.stderr, flush=True)
                return False
            return True

        def handle_error(self, request, address):
            office.reject()

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request = context.wrap_socket(self.request, server_side=True)
            super().setup()

        def log_message(self, *args):
            pass

        def do_POST(self):
            headers = self.headers
            if (len(headers.get_all("Authorization", [])) != 1
                    or not hmac.compare_digest(headers["Authorization"], "Bearer " + token)):
                office.reject()
                return self.send_error(403)
            length = int(headers.get("Content-Length", "0"))
            if ("Transfer-Encoding" in headers or (self.command == "GET" and length)
                    or self.command == "POST" and (headers["Content-Type"] != "application/json"
                                                   or not 1 <= length <= 8192)):
                office.reject()
                return self.send_error(400)
            data = json.loads(self.rfile.read(length), object_pairs_hook=unique_fields) if length else None
            reply = office.exchange(self.command, self.path, data, headers["X-Flow-Request-Digest"])
            if reply is None:
                office.handed.set()
                if not office.release.wait(15):
                    office.reject()
                self.close_connection = True
                return None
            status, result = reply
            body = json.dumps(result, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None

        do_GET = do_POST

    with Server((ip, port), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"https://{ip}:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join()


def serve(ip, tls, token, path, port, ready):
    with listener(ip, tls, token, Partner(path), port) as endpoint:
        ready.send(endpoint)
        Event().wait()


class Standalone:
    """Run the partner in its own process, so that a kill leaves it only its files."""

    def __init__(self, ip, tls, path):
        self.ip, self.tls, self.path = ip, tls, path
        self.port, self.process = 0, None

    def open(self, token):
        self.token = token
        return self.start()

    def start(self):
        context = multiprocessing.get_context("spawn")
        ready, child = context.Pipe(duplex=False)
        self.process = context.Process(
            target=serve, args=(self.ip, self.tls, self.token, self.path, self.port, child), daemon=True)
        self.process.start()
        child.close()
        if not ready.poll(30):
            raise TimeoutError("The partner did not start")
        endpoint = ready.recv()
        # The installed address stays the same after a restart.
        self.port = int(endpoint.rpartition(":")[2])
        return endpoint

    def kill(self):
        if self.process:
            self.process.kill()
            self.process.join()


def single_attempt(root):
    """Copy the project for a partner that promises nothing about a second send."""
    source = Path(shutil.copytree(SOURCE, root / "single-attempt"))
    path = source / PROVIDER.relative_to(SOURCE)
    contract = json.loads(path.read_text())
    contract["operations"]["book"][0]["recovery"].update(
        protection="none", maximumAttempts=1, retryDelaySeconds=5, windowSeconds=60)
    path.write_text(json.dumps(contract, indent=2) + "\n")
    return source


def install(args, root, stack, office, source=SOURCE, partner=None):
    import hosted
    import issuance_runs
    import licensing
    import upgrade
    from projects import write

    flow = args.flow_bin_dir / "flow"
    contract = (source / PROVIDER.relative_to(SOURCE)).read_bytes()
    report = licensing.report(flow, "test", source)
    assert report["simulation"]["passed"] == 2 and report["simulation"]["liveCalls"] == 0
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True, recovery=True, reconcile=partner is not None),
               BOOKING_TOKEN=secrets.token_urlsafe(32),
               BOOKING_CA=(args.tls / "ca.pem").read_text(), INSPECTION=contract.decode())
    digest = upgrade.build(flow, source, root / "package", env)
    assert report["digest"] == digest
    endpoint = (partner.open(env["BOOKING_TOKEN"]) if partner
                else stack.enter_context(listener(args.ip, args.tls, env["BOOKING_TOKEN"], office)))
    provider = dict(provider="partner.inspection", contractRef="secret:env/INSPECTION",
                    expectedDigest="sha256:" + sha256(contract).hexdigest(),
                    endpoint=endpoint, audience="partner", operations=dict(book=grant(args.ip)))
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                  kind="FlowInstallation", secretProviders=dict(environment={}),
                  providers=dict(inspection=provider), hooks={})
    write(root / "installation.yaml", config)
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             "booking-worker": hosted.role(partner=["direct"])}
    host = issuance_runs.create_host(args, root, env, address, origin, None, roles, digest)
    return activate(host, root, digest, ["inspection.book"])


def activate(host, root, digest, operations):
    from projects import read, write

    runtime = read(root / "runtime.yaml")
    runtime["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
    if not host.hook:
        runtime["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest and sorted(plan["operations"]) == sorted(operations)
    host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    print("Approved booking package", digest, "binding", plan["bindingRevision"], flush=True)
    return host, plan


def admit(host, name, application):
    from services import exchange

    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": name}
    return exchange(host.origin, "/v1/flows/booking/runs", headers, method="POST",
                    body=dict(applicationRef=application, privateTag="local-only"), expected=(202,))[1]


def terminal_run(host, admission, outcome, statuses):
    terminal = "cancelled" if outcome == "withdrawn" else "completed"
    if statuses[0] == ("send", None):
        # A recoverable unknown may be visible as blocked until its pinned lookup.
        def settled():
            status = host.status(admission)
            if status["state"] == "blocked":
                assert status["reason"] == "unknown", status["reason"]
            if status["state"] in ("failed", "completed", "cancelled"):
                assert status["state"] == terminal, status["state"]
                return True
            return False
        wait_for(settled, 100)
    return host.completed(admission, outcome, None, terminal=terminal)


def verify(host, ledger, office, admission, application, outcome, statuses):
    final = terminal_run(host, admission, outcome, statuses)
    row, = ledger.execute(
        "SELECT operation_key, attempts, request->'call', request #>> '{protected,prepared,requestDigest}', "
        "disposition, output, evidence FROM registry_flow.flow_effects WHERE run_id=%s AND kind='other'",
        (admission["run"],)).fetchall()
    key, attempts, call, digest, disposition, output, evidence = row
    assert call["operation"] == "inspection.book" and call["version"] == "1"
    assert call["values"] == {"applicationRef": application}
    assert evidence["key"] == key and evidence["requestDigest"] == digest and evidence["responseDigest"]
    assert attempts == sum(action == "send" for action, _ in statuses)
    assert office.events[key] == [(action, digest, code) for action, code in statuses], office.events[key]
    prevented = statuses[-1] == ("settle", 410)
    assert disposition == ("prevented" if prevented else "committed")
    assert final["occurrences"]["byDisposition"] == {disposition: 1}
    published = {}
    if prevented:
        assert evidence["prevented"] is True and output == {} and office.record(key) is None
        # Release only the original delayed delivery, after reopening the office.
        assert office.deferred[key] == (key, digest, application)
        assert Partner(office.path).send(*office.deferred[key]) == (
            410, dict(requestKey=key, requestDigest=digest, code="key_retired"))
        assert office.record(key) is None
    elif outcome == "unavailable":
        assert office.record(key) is None and output == {"status": "unavailable"}
    else:
        stored, released, visit = office.record(key)
        assert (stored, released) == (digest, application)
        assert output == {"status": "booked", "visit": visit}
        if outcome == "booked":
            published = {"visit": visit}
    assert host.output(final) == published
    print(outcome, key, "attempts", attempts, statuses, disposition, "terminal receipt", final["receipt"], flush=True)
    return final["receipt"]


def withdraw_at_handoff(host, office, submit):
    from permit_loss import withdraw

    office.handed.clear()
    office.release.clear()
    try:
        admission = submit()
        assert office.handed.wait(30)
        # This helper also proves refusal for an inspector without withdrawal rights.
        pending = withdraw(host, admission)
        assert pending["reason"] == "withdrawal-pending" and pending["receipt"] is None
        print("Inspector refused 403, authorized withdrawal pending", admission["run"], flush=True)
    finally:
        office.release.set()
    return admission


def stop(host, ledger, office, name, committed):
    office.drop.add(name)
    if not committed:
        office.defer.add(name)
    admission = withdraw_at_handoff(host, office, lambda: admit(host, name, name))
    verify(host, ledger, office, admission, name, "withdrawn",
           [("send", None), ("settle", 200 if committed else 410)])


def observer(root, host, stack):
    import psycopg

    return stack.enter_context(psycopg.connect(
        host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
        autocommit=True, options="-c default_transaction_read_only=on"))


def unknown(ledger, admission):
    return wait_for(lambda: ledger.execute(
        "SELECT operation_key, request #> '{protected,prepared}' "
        "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='other' AND phase='unknown' "
        "AND attempts=1 AND disposition IS NULL AND leased_until IS NULL AND next_check IS NOT NULL",
        (admission["run"],)).fetchone(), 30)


def check_charges(office, units):
    """The partner charged once for each approved visit. What Flow sent is in the exchanges."""
    assert office.charges == Counter(units), office.charges
    print("Charges", dict(office.charges), flush=True)


def check_recovered(events, digest):
    """One send without a reply, then lookups until the original key has its receipt."""
    assert events[0] == ("send", digest, None) and events[-1] == ("lookup", digest, 200), events
    assert all(event == ("lookup", None, 404) for event in events[1:-1]), events


def check_counts(office, keys, requests, bookings):
    assert office.rejected == 0 and len(office.events) == keys
    counts = [sum(action == name for events in office.events.values() for action, _, _ in events)
              for name in ("send", "lookup", "settle")]
    assert counts == requests
    with closing(sqlite3.connect(office.path)) as db:
        totals = db.execute("SELECT (SELECT count(*) FROM bookings), (SELECT count(*) FROM retired)").fetchone()
    assert totals == bookings
    assert sum(office.charges.values()) == len(office.charges) == totals[0], office.charges
    print("Sends, lookups, settlements", counts, "booked, retired", totals, "invalid", office.rejected, flush=True)


def exercise(args):
    import upgrade

    if not __debug__:
        raise RuntimeError("Enable assertions for the acceptance checks")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-booking-")))
        office = Partner(root / "office.sqlite")
        host, plan = install(args, root, stack, office)
        ledger = observer(root, host, stack)
        with upgrade.worker(host, plan):
            first = admit(host, "first", "case")
            receipt = verify(host, ledger, office, first, "case", "booked", [("send", 201)])
            if not args.booked_only:
                second = admit(host, "second", "case")
                assert first["run"] != second["run"]
                verify(host, ledger, office, second, "case", "unavailable", [("send", 409)])
                office.drop.add("lost")
                lost = admit(host, "lost", "lost")
                key, prepared = unknown(ledger, lost)
                digest = prepared["requestDigest"]
        if not args.booked_only:
            assert office.events[key] == [("send", digest, None)]
            assert Partner(office.path).record(key)[:2] == (digest, "lost")
            print("Unknown at shutdown, owner committed", key, flush=True)
        with upgrade.worker(host, plan):
            assert admit(host, "first", "case") == first
            assert host.status(first)["receipt"] == receipt
            if not args.booked_only:
                assert admit(host, "lost", "lost") == lost
                verify(host, ledger, office, lost, "lost", "booked", [("send", None), ("lookup", 200)])
                office.drop.add("miss")
                office.miss.add("miss")
                missed = admit(host, "miss", "miss")
                verify(host, ledger, office, missed, "miss", "booked",
                       [("send", None), ("lookup", 404), ("send", 409), ("lookup", 200)])
                stop(host, ledger, office, "before", False)
                stop(host, ledger, office, "after", True)
        if args.booked_only:
            check_counts(office, 1, [1, 0, 0], (1, 0))
        else:
            check_counts(office, 6, [7, 3, 2], (4, 1))


@contextmanager
def killed_worker(host):
    """Serve until the caller kills this process. It never gets to shut down."""
    from services import exchange

    with subprocess.Popen(host.command + ["serve"], env=host.env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        def ready():
            assert process.poll() is None, "Flow exited during startup"
            try:
                return exchange(host.origin, "/v1/capabilities", host.headers)
            except OSError:
                return None

        try:
            wait_for(ready, 60)
            yield process
        finally:
            process.kill()


def start(host, office, name, application):
    """Admit one run and wait until its request has reached the partner."""
    before = office.events.keys()
    admission = admit(host, name, application)

    def arrived():
        events = office.events
        new = events.keys() - before
        assert len(new) <= 1
        return [(key, events[key]) for key in new]

    (key, events), = wait_for(arrived, 60)
    return admission, key, events


def open_step(status):
    """Nothing in the public status says how this step ended."""
    assert status["state"] not in ("completed", "cancelled", "failed"), status["state"]
    assert not status["receipt"] and not status["outcome"] and "output" not in status
    assert status["occurrences"]["byDisposition"] == {}
    detail, = status["occurrences"]["details"].values()
    assert "sendAgain" not in detail
    return detail


def looked_up(host, office, admission, key):
    """The partner correctly says again that it has no result under this key."""
    seen = len(office.events[key])
    wait_for(lambda: len(office.events[key]) > seen, 60)
    assert all(event == ("lookup", None, 404) for event in office.events[key][1:]), office.events[key]
    open_step(host.status(admission))


def held(host, admission, reason):
    def poll():
        status = host.status(admission)
        detail = open_step(status)
        # While lookups are still planned, the run can be blocked for a moment.
        return status if status["state"] == "blocked" and detail["nextAction"] == "await-operator" else None

    status = wait_for(poll, 100)
    assert (status["reason"], status["nextAction"]) == (reason, "operator-reconcile"), status["reason"]
    assert status["occurrences"]["byState"] == {"unknown": 1}
    print("Held for an operator", admission["run"], flush=True)
    return status


def refuse_second_send(host, admission):
    import uuid
    from services import exchange

    order = dict(action="reconcile", commandId=str(uuid.uuid4()), reasonCode="incident", sendAgain=True,
                 expectedRevision=host.status(admission)["revision"])
    refusal = exchange(host.origin, admission["statusLink"] + "/commands",
                       {"Authorization": "Bearer " + host.env["RECONCILER"]},
                       method="POST", body=order, expected=(409,))[1]
    assert refusal["code"] == "flow.request.conflict", refusal["code"]


def recovered(host, office, admission, key, application):
    final = terminal_run(host, admission, "booked", [("send", None)])
    digest, unit, visit = office.record(key)
    assert unit == application and host.output(final) == {"visit": visit}
    assert final["occurrences"]["byDisposition"] == {"committed": 1}
    check_recovered(office.events[key], digest)
    assert office.charges[application] == 1
    print("Recovered", application, key, office.events[key], flush=True)


def recover(args):
    """One send for each charge. Read only the public status and the files of the partner."""
    import upgrade
    from permit_loss import withdraw

    if not __debug__:
        raise RuntimeError("Enable assertions for the acceptance checks")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-recovery-")))
        office = Partner(root / "office.sqlite")
        partner = Standalone(args.ip, args.tls, office.path)
        stack.callback(partner.kill)
        host, plan = install(args, root, stack, office, single_attempt(root), partner)

        office.set_fault("crash", "stall")
        with killed_worker(host) as worker:
            crash, crash_key, events = start(host, office, "crash", "crash")
            worker.kill()
            partner.kill()
        assert len(events) == 1 and events[0][::2] == ("send", None)
        assert office.record(crash_key) is None and office.charges == Counter(crash=1)
        print("Killed host and partner after the charge", crash_key, flush=True)
        partner.start()

        with upgrade.worker(host, plan):
            assert admit(host, "crash", "crash") == crash
            looked_up(host, office, crash, crash_key)
            office.finish("crash")
            recovered(host, office, crash, crash_key, "crash")

            office.set_fault("late", "late")
            late, late_key, _ = start(host, office, "late", "late")
            looked_up(host, office, late, late_key)
            # Another run wants the same visit while nobody knows the first result.
            second, second_key, events = start(host, office, "late-again", "late")
            final = host.completed(second, "unavailable", None)
            assert second["run"] != late["run"] and host.output(final) == {}
            assert [event[::2] for event in events] == [("send", 409)]
            assert office.events[second_key] == events
            assert office.record(second_key) is None and office.charges["late"] == 1
            looked_up(host, office, late, late_key)
            office.finish("late")
            recovered(host, office, late, late_key, "late")

            office.set_fault("held", "late")
            waiting, held_key, _ = start(host, office, "held", "held")
            taken, taken_key, _ = start(host, office, "taken", "taken")
            receipt = host.completed(taken, "booked", None)["receipt"]
            office.set_fault("taken", "bare")
            bare, bare_key, _ = start(host, office, "taken-again", "taken")
            held(host, waiting, "unknown")
            held(host, bare, "unknown")
            for admission, key, reply in [(waiting, held_key, None), (bare, bare_key, 409)]:
                stopped = office.events[key]
                refuse_second_send(host, admission)
                host.reconcile(admission)
                wait_for(lambda: len(office.events[key]) > len(stopped), 30)
                held(host, admission, "recovery-expired")
                digest = stopped[0][1]
                assert office.events[key] == stopped + [("lookup", None, 404)]
                assert stopped[0] == ("send", digest, reply) and set(stopped[1:]) == {("lookup", None, 404)}
            office.finish("held")
            host.reconcile(waiting)
            recovered(host, office, waiting, held_key, "held")
            # A refusal without the key proved nothing. Only the closed key ends this run.
            withdraw(host, bare)
            final = terminal_run(host, bare, "withdrawn", [("send", None)])
            assert final["occurrences"]["byDisposition"] == {"prevented": 1}
            assert office.events[bare_key][-1][::2] == ("settle", 410)
            assert office.record(bare_key) is None and host.status(taken)["receipt"] == receipt

        check_charges(office, {"crash", "late", "held", "taken"})
        keys = {crash_key, late_key, second_key, held_key, taken_key, bare_key}
        assert office.events.keys() == keys and len(keys) == 6 and office.rejected == 0
        for events in office.events.values():
            assert [action for action, _, _ in events].count("send") == 1
        with closing(sqlite3.connect(office.path)) as db:
            assert db.execute("SELECT (SELECT count(*) FROM bookings), (SELECT count(*) FROM retired)"
                              ).fetchone() == (4, 1)
        print("Six keys, one send each, four charges, four bookings, one retired", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--booked-only", action="store_true", help="check the first booking and restart only")
    cases.add_argument("--recovery", action="store_true", help="check one send, late results and killed processes")
    options = parser.parse_args()
    options.flow_bin_dir = options.flow_bin_dir.resolve()
    options.ip = os.getenv("FLOW_TEST_EXTERNAL_IP", "")
    try:
        grant(options.ip)
    except ValueError:
        parser.error("set FLOW_TEST_EXTERNAL_IP to the private IPv4 address on the disposable certificate")
    if not options.postgres_bin_dir or not os.getenv("FLOW_TEST_EXTERNAL_TLS"):
        parser.error("set FLOW_PG_BIN and FLOW_TEST_EXTERNAL_TLS")
    options.tls = Path(os.environ["FLOW_TEST_EXTERNAL_TLS"]).resolve()
    (recover if options.recovery else exercise)(options)
