# SPDX-License-Identifier: Apache-2.0
"""Exercise installation and recovery of one named inspection booking.

Set FLOW_PG_BIN, FLOW_TEST_EXTERNAL_IP (existing private IPv4) and
FLOW_TEST_EXTERNAL_TLS (disposable ca.pem, server.pem and server.key for
that address). Run python3 -B direct_booking.py --flow-bin-dir FLOW_BIN.
"""

import argparse
from collections import defaultdict
from contextlib import closing, contextmanager, ExitStack
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import secrets
from socketserver import TCPServer
import sqlite3
import ssl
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
        self.events = defaultdict(list)
        self.rejected = 0
        self.drop, self.miss, self.defer = set(), set(), set()
        self.deferred = {}
        self.handed, self.release = Event(), Event()
        self.release.set()
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS bookings (k TEXT PRIMARY KEY, digest TEXT NOT NULL, "
                       "application TEXT UNIQUE NOT NULL, visit TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS retired (k TEXT PRIMARY KEY, digest TEXT NOT NULL)")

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
            prior = db.execute("SELECT digest, application FROM bookings WHERE k=?", (key,)).fetchone()
            if prior and prior != (digest, application):
                raise ValueError("Changed original request")
            if db.execute("SELECT 1 FROM bookings WHERE application=?", (application,)).fetchone():
                return 409, dict(requestKey=key, code="slot_taken")
            visit = "visit-" + str(db.execute("SELECT count(*)+1 FROM bookings").fetchone()[0])
            db.execute("INSERT INTO bookings VALUES (?,?,?,?)", (key, digest, application, visit))
            return 201, dict(requestKey=key, id=visit)

    def settle(self, key, digest):
        # Serialize settlement and delivery on the same independent owner ledger.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT digest, visit FROM bookings WHERE k=?", (key,)).fetchone()
            if prior:
                if prior[0] != digest:
                    raise ValueError("Changed booking proof")
                return 200, dict(requestKey=key, id=prior[1])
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
        self.events[key].append((action, digest, result[0] if result else None))
        return result


@contextmanager
def listener(ip, tls, token, office):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / "server.pem", tls / "server.key")

    class Server(TCPServer):
        def verify_request(self, request, address):
            request.settimeout(4)
            if address[0] != ip:
                office.rejected += 1
                print(f"Partner refused a peer from {address[0]}. It accepts only {ip}.", file=sys.stderr, flush=True)
                return False
            return True

        def handle_error(self, request, address):
            office.rejected += 1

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
                office.rejected += 1
                return self.send_error(403)
            length = int(headers.get("Content-Length", "0"))
            if ("Transfer-Encoding" in headers or (self.command == "GET" and length)
                    or self.command == "POST" and (headers["Content-Type"] != "application/json"
                                                   or not 1 <= length <= 8192)):
                office.rejected += 1
                return self.send_error(400)
            data = json.loads(self.rfile.read(length), object_pairs_hook=unique_fields) if length else None
            reply = office.exchange(self.command, self.path, data, headers["X-Flow-Request-Digest"])
            if reply is None:
                office.handed.set()
                if not office.release.wait(15):
                    office.rejected += 1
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

    with Server((ip, 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"https://{ip}:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join()


def install(args, root, stack, office):
    import hosted
    import issuance_runs
    import licensing
    import upgrade
    from projects import write

    flow = args.flow_bin_dir / "flow"
    report = licensing.report(flow, "test", SOURCE)
    assert report["simulation"]["passed"] == 2 and report["simulation"]["liveCalls"] == 0
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True, recovery=True), BOOKING_TOKEN=secrets.token_urlsafe(32),
               BOOKING_CA=(args.tls / "ca.pem").read_text(), INSPECTION=PROVIDER.read_text())
    digest = upgrade.build(flow, SOURCE, root / "package", env)
    assert report["digest"] == digest
    endpoint = stack.enter_context(listener(args.ip, args.tls, env["BOOKING_TOKEN"], office))
    provider = dict(provider="partner.inspection", contractRef="secret:env/INSPECTION",
                    expectedDigest="sha256:" + sha256(PROVIDER.read_bytes()).hexdigest(),
                    endpoint=endpoint, audience="partner", operations=dict(book=grant(args.ip)))
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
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


def check_counts(office, keys, requests, bookings):
    assert office.rejected == 0 and len(office.events) == keys
    counts = [sum(action == name for events in office.events.values() for action, _, _ in events)
              for name in ("send", "lookup", "settle")]
    assert counts == requests
    with closing(sqlite3.connect(office.path)) as db:
        totals = db.execute("SELECT (SELECT count(*) FROM bookings), (SELECT count(*) FROM retired)").fetchone()
    assert totals == bookings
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


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--booked-only", action="store_true", help="check the first booking and restart only")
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
    exercise(options)
