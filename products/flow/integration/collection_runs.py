# SPDX-License-Identifier: Apache-2.0
"""Exercise stocktaking over a TLS-terminated BReg endpoint and two fresh TLS databases.

Run with --bin-dir pointing to installed Flow, BReg and rstack binaries. Only
the temporary process copy is reordered. Owner grants and approved exports are unchanged.
"""

import argparse
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit
import uuid
from xml.etree import ElementTree as ET

from owner_http import loopback, owner_route
from projects import PRODUCTS, read, write
import register_runs as register


STOCK = PRODUCTS / "flow/examples/stocktaking"
BOUND = 4
PROJECTIONS = dict(pair="batch", linked="path", snapshot="checkpoint", search="search", related="changes")


def project(root):
    """Retain all nine activities, the approved contracts and the three public fields."""
    source = shutil.copytree(STOCK, root / "stocktaking")
    case = source / "examples/count.json"
    example = read(case)
    diagram = source / "processes/count.bpmn"
    tree = ET.parse(diagram)
    # Test independent overflows. A fifth slot would otherwise stop every
    # run at the unfiltered snapshot before the filtered reads are tried.
    order = "start now prior batch path search request retained changes checkpoint counted".split()
    flows = tree.findall(".//{*}sequenceFlow")
    for link, first, last in zip(flows, order[:-1], order[1:], strict=True):
        link.attrib.update(sourceRef=first, targetRef=last)
    example["events"].sort(key=lambda event: order.index(event["step"]))
    example["expect"]["calls"].sort(key=lambda call: order.index(call["step"]))
    write(case, example)
    tree.write(diagram, encoding="utf-8")
    return source


def ordered(rows, key):
    assert len(rows) == len({row[key] for row in rows})
    return sorted(rows, key=lambda row: row[key])


def check_output(actual, expected):
    # Equality in Python would accept True in place of 1. Require JSON types
    # and exact ordered lists, without printing record payloads in failures.
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


@dataclass(frozen=True)
class Page:
    kind: str
    ids: tuple
    cursor: str | None = None
    following: str | None = None
    pin: str | None = None
    snapshot: str | None = None


def check_pages(pages, expected, *, overflow=False):
    """The page size is one. Empty results still require an actual response."""
    assert pages and len({page.kind for page in pages}) == 1
    assert len(expected) == len(set(expected))
    assert (len(expected) == BOUND + 1 if overflow else len(expected) <= BOUND)
    assert len(pages) == (BOUND if overflow else max(1, len(expected)))
    result, cursors = [], set()
    snapshot = pages[0].snapshot
    assert bool(snapshot) == (pages[0].kind == "snapshot")
    for index, page in enumerate(pages):
        assert page.cursor == (pages[index - 1].following if index else None)
        assert page.pin is None or page.pin == snapshot
        assert page.snapshot == snapshot
        assert bool(page.following) == (index + 1 < len(pages) or overflow)
        assert page.following not in cursors
        cursors.add(page.following)
        assert len(page.ids) == (1 if expected else 0)
        result.extend(page.ids)
    assert len(result) == len(set(result))
    assert (set(result) < set(expected) if overflow else set(result) == set(expected))


def certificates(root):
    """An independent one-day CA scoped to the loopback BReg listener."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(common):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])

    now = datetime.now(timezone.utc)
    issuer = name("Stocktaking test authority")
    signer, leaf = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))

    def certificate(subject, key, ca):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .add_extension(x509.KeyUsage(
                    digital_signature=not ca, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ), critical=True))

    ca = certificate(issuer, signer, True).sign(signer, hashes.SHA256())
    public = (certificate(name("127.0.0.1"), leaf, False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
              .sign(signer, hashes.SHA256()))
    bundle, cert, key = root / "registry-root.pem", root / "registry.pem", root / "registry.key"
    pem = serialization.Encoding.PEM
    bundle.write_bytes(ca.public_bytes(pem))
    cert.write_bytes(public.public_bytes(pem))
    key.touch(mode=0o600)
    key.write_bytes(leaf.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context, bundle


def batch(response, ids):
    assert len(set(ids)) == len(ids) == 2
    assert [row["id"] for row in response["items"]] == ids
    kind = "pair"
    for item in response["items"]:
        if "problem" in item:
            assert item == dict(id=item["id"], problem={"code": "resource.not-found"})
            kind = "missing"
        else:
            assert item["record"]["data"]["recordId"] == item["id"]
    return Page(kind, tuple(ids))


def page_from(path, query, payload):
    if path == "/v1/proposals":
        assert "include" not in query and query["action"] == "suggest"
        assert all(item["input"] == {"slotId": query["target"]} for item in payload["items"])
        return Page("related", tuple(item["id"] for item in payload["items"]),
                    query.get("cursor"), payload.get("nextCursor"))
    if path.endswith("/members"):
        name = "linked"
    elif path.endswith(":snapshot"):
        name = "snapshot"
    elif path == "/v1/records/slots":
        name = "search"
    else:
        return None
    return Page(name, tuple(item["recordId"] for item in payload["items"]),
                query.get("cursor"), payload["pageInfo"]["nextCursor"],
                query.get("snapshot"), payload.get("snapshot"))


class Trace:
    def __init__(self):
        self.pages = []
        self.failures = []
        self.pause = threading.Event()
        self.release = threading.Event()
        self.metadata = 0
        self.reset()

    def select(self, name):
        return [page for page in self.pages if page.kind == name]

    def reset(self, fault=None, *, previous=None, attempts=1):
        assert not self.failures
        self.pages.clear()
        self.fault = fault
        self.previous = previous
        self.attempts = attempts
        self.altered = []

    def read(self, route, raw, body):
        """Record the genuine owner reply before changing the first continuation of an attempt."""
        if route.path == "/v1/registry":
            self.metadata += 1
            return body
        query = {key: value for key, (value,) in parse_qs(route.query).items()}
        expected = "inventory_read"
        if route.path.startswith("/v1/proposals"):
            expected = "inventory_search" if route.path == "/v1/proposals" else "inventory_case"
        assert query["accessProfile"] == expected
        payload = json.loads(body)
        page = batch(payload, json.loads(raw)["ids"]) if raw else page_from(route.path, query, payload)
        if page is None:
            self.pages.append(Page("single", ()))
            return body
        self.pages.append(page)
        if page.kind != "snapshot" or not page.cursor or not self.fault:
            return body
        if self.fault == "interrupt":
            self.fault = None
            self.pause.set()
            self.release.wait(40)
            return None
        # Use only opaque values already issued by this disposable BReg.
        first, second = self.select("snapshot")[-2:]
        assert first.cursor is None
        assert first.following == second.cursor and first.snapshot == second.snapshot
        assert second.following and second.following != second.cursor
        if self.fault == "repeat-cursor":
            payload["pageInfo"]["nextCursor"] = second.cursor
        else:
            assert self.fault == "changed-snapshot" and self.previous and self.previous != second.snapshot
            payload["snapshot"] = self.previous
        self.altered.append(page_from(route.path, query, payload))
        if len(self.altered) == self.attempts:
            self.fault = None
        return json.dumps(payload, separators=(",", ":")).encode()


@contextmanager
def endpoint(root, owner):
    """Terminate HTTPS on loopback. Send only reads to this launch's local BReg."""
    local = loopback(owner.origins["breg"])
    trace = Trace()
    tls, ca = certificates(root)
    ignored = {"host", "connection", "content-length", "transfer-encoding"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def forward(self):
            route = owner_route(self.path)
            if (route is None
                    or self.headers.get("Transfer-Encoding") or not self.headers.get("Authorization")
                    or self.command == "POST" and route.path != "/v1/records/slots:get"):
                self.send_error(403)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 65536:
                self.send_error(400)
                return
            raw = self.rfile.read(size)
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignored}
            peer = HTTPConnection(local.hostname, local.port, timeout=15)
            try:
                assert self.connection.version() in ("TLSv1.2", "TLSv1.3")
                peer.request(self.command, route.geturl(), raw or None, headers)
                response = peer.getresponse()
                body = response.read(1024 * 1024 + 1)
                assert len(body) <= 1024 * 1024
                if response.status == 200:
                    body = trace.read(route, raw, body)
                    if body is None:
                        self.close_connection = True
                        return
            except Exception as error:
                trace.failures.append(type(error).__name__)
                self.send_error(502)
                return
            finally:
                peer.close()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ignored:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", ca, trace
        finally:
            trace.release.set()
            server.shutdown()
            worker.join(timeout=5)
    assert not trace.failures


class Inventory:
    """Create and independently inspect synthetic owner facts through public APIs."""
    def __init__(self, service):
        self.service = service
        self.body = register._stocktake(service)
        self.first, self.other = self.body["first"], self.body["other"]
        self.empty = self.add("aisles", "empty", label="Empty")
        self.single = self.add("aisles", "single", label="Single")
        self.add("assignments", "member-single", aisleId=self.single, slotId=self.first)
        self.members = {self.empty: [], self.single: [self.first], self.body["aisle"]: [self.first, self.other]}

    def clerk(self, route, **options):
        return self.service.request("breg", "/v1/" + route + "?accessProfile=inventory_clerk",
                                    "clerk", **options)

    def add(self, kind, key, **fields):
        return self.clerk("records/" + kind, method="POST", body={"data": fields},
                          key=key, expected=(201,))[1]["data"]["recordId"]

    def suggest(self, number, record):
        key = "change-" + str(number)
        body = dict(input=dict(slotId=record, label="Change " + str(number)))
        started = self.clerk("actions/suggest/proposals", method="POST", body=body,
                             key=key, expected=(201,))[1]
        path = "proposals/" + started["id"]
        tag = self.clerk(path)[1]["links"]["submit"]["ifMatch"]
        self.clerk(path + "/submit", method="POST", key=key + "-submit", headers={"If-Match": tag}, body={})

    def rename(self, label):
        route = "records/slots/" + self.first
        _, current, headers = self.clerk(route)
        revision = int(current["data"]["revisionId"])
        body = json.dumps([dict(op="replace", path="/data/label", value=label)]).encode()
        result = self.clerk(route, method="PATCH", key="rename-" + str(revision), body=body,
                            headers={"If-Match": headers["ETag"], "Content-Type": "application/json-patch+json"})
        assert int(result[1]["data"]["revisionId"]) == revision + 1

    def grow(self, number):
        key = "extra-" + str(number)
        slot = self.add("slots", key, serial="Z-" + str(number), label="West", quantity=0)
        aisle = self.body["aisle"]
        self.add("assignments", key + "-member", aisleId=aisle, slotId=slot)
        self.members[aisle].append(slot)
        self.suggest(number, self.first)

    def rows(self):
        response = self.service.request("breg", "/v1/records/slots", "inspector")[1]
        assert not response["pageInfo"]["nextCursor"]
        return {row["recordId"]: dict(slot=row["recordId"], version=int(row["revisionId"]),
                                     **{field: row["domainData"][field] for field in ("quantity", "serial", "label")})
                for row in response["items"]}

    def changes(self, target):
        path = "/v1/proposals?accessProfile=inventory_search&action=suggest&limit=10&target=" + target
        response = self.service.request("breg", path, "search-worker")[1]
        assert not response.get("nextCursor")
        result = []
        for item in response["items"]:
            assert item["input"] == dict(slotId=target)
            detail = self.service.request("breg", "/v1/proposals/" + item["id"] + "?accessProfile=inventory_case",
                                          "case-worker")[1]
            assert detail["input"]["slotId"] == target
            result.append(dict(proposal=detail["id"], version=detail["revision"],
                               state=detail["state"], submission=detail["submissionVersion"]))
        return ordered(result, "proposal")

    def expected(self, body):
        rows = self.rows()
        pair = [rows[body["first"]], rows[body["other"]]]
        return dict(pair=ordered(pair, "slot"),
                    linked=ordered([rows[key] for key in self.members[body["aisle"]]], "slot"),
                    snapshot=ordered(list(rows.values()), "slot"),
                    search=ordered([r for r in rows.values() if r["label"] == body["label"]], "slot"),
                    related=self.changes(body["first"]))


class Probe:
    """Use a verified TLS client to check the real owner independently of Flow."""
    def __init__(self, service, target):
        self.origin, ca, self.trace = target
        self.context = ssl.create_default_context(cafile=ca)
        self.service = service

    def call(self, path, *, args=None, data=None, expected=200):
        from http.client import HTTPSConnection
        from urllib.parse import urlencode

        search = path == "/v1/proposals"
        profile, actor = ("inventory_search", "search-worker") if search else ("inventory_read", "read-worker")
        params = dict(accessProfile=profile, **(args or {}))
        headers = dict(self.service.token(actor))
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        connection = HTTPSConnection("127.0.0.1", urlsplit(self.origin).port, context=self.context, timeout=15)
        try:
            connection.request("GET" if data is None else "POST", path + "?" + urlencode(params), data, headers)
            reply = connection.getresponse()
            assert reply.status == expected, (path.split("/")[-1], reply.status, self.trace.failures)
            return json.loads(reply.read(1024 * 1024 + 1))
        finally:
            connection.close()

    def batches(self, body, expected):
        path = "/v1/records/slots:get"
        self.trace.reset()
        ascending = [row["slot"] for row in expected]
        for ids in [ascending, ascending[::-1]]:
            reply = self.call(path, data={"ids": ids})
            assert self.trace.pages[-1] == Page("pair", tuple(ids))
            rows = [projection(item["record"]["data"]) for item in reply["items"]]
            check_output(ordered(rows, "slot"), expected)
        duplicate = [ascending[0]] * 2
        refusal = self.call(path, data={"ids": duplicate}, expected=400)
        assert refusal["code"] == "request.invalid"
        missing = [body["first"], str(uuid.uuid4())]
        mixed = self.call(path, data={"ids": missing})
        assert batch(mixed, missing).kind == "missing"
        assert mixed["items"][1] == {"id": missing[1], "problem": {"code": "resource.not-found"}}
        print("Owner verified reversed exact batch, duplicate refusal and per-item concealment", flush=True)

    def pages(self, name, body, expected, *, retained=None, fault=None):
        args = {"limit": 1}
        if name == "snapshot":
            path = "/v1/records/slots:snapshot"
            if retained:
                args["snapshot"] = retained
        elif name == "linked":
            path = "/v1/records/aisles/" + body["aisle"] + "/members"
        elif name == "search":
            path = "/v1/records/slots"
            args["$filter"] = "label eq '" + body["label"] + "'"
        else:
            assert name == "related"
            path = "/v1/proposals"
            args.update(action="suggest", target=body["first"])
        self.trace.reset(fault)
        rows = []
        for _ in range(BOUND + 1):
            result = self.call(path, args=args)
            page = self.trace.pages[-1]
            assert name == page.kind
            if name == "related":
                rows.extend(dict(proposal=row["id"], submission=row["submissionVersion"],
                                 version=row["revision"], state=row["state"]) for row in result["items"])
            else:
                rows.extend(projection(row) for row in result["items"])
            if not page.following:
                break
            # Record continuations own the filter and page limit. Proposal
            # lists bind them again on each request.
            if name != "related":
                args = {}
            args["cursor"] = page.following
        assert not page.following
        key = "proposal" if name == "related" else "slot"
        check_output(ordered(rows, key), expected)
        ids = [row[key] for row in expected]
        if retained:
            assert self.trace.pages[0].pin == page.snapshot == retained
        else:
            assert self.trace.pages[0].pin is None
        check_pages(self.trace.pages[:BOUND], ids, overflow=len(expected) > BOUND)
        return self.trace.pages[0].snapshot


def projection(row):
    return dict(slot=row["recordId"], version=int(row["revisionId"]), **row["domainData"])


def owner_cases(service, target):
    """Read each authentic fifth page separately from Flow's four-page limit."""
    from http.client import RemoteDisconnected

    probe = Probe(service, target)
    # The fresh endpoint must not be accepted without its private CA.
    from http.client import HTTPSConnection
    unauthenticated = HTTPSConnection("127.0.0.1", urlsplit(probe.origin).port,
                                      context=ssl.create_default_context(), timeout=5)
    try:
        unauthenticated.connect()
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise AssertionError("unexpected TLS trust")
    finally:
        unauthenticated.close()
    probe.pages("snapshot", {}, [])
    # Seed the exact first clerk order. The fixture's replay must recover it.
    fields = dict(label="West", serial="X-10", quantity=1)
    first = service.request("breg", "/v1/records/slots?accessProfile=inventory_clerk", "clerk",
                            method="POST", key="first", body=dict(data=fields), expected=(201,))[1]["data"]
    probe.pages("snapshot", {}, [dict(slot=first["recordId"], version=1, **fields)])
    store = Inventory(service)
    assert first["recordId"] == store.first
    body = store.body
    probe.batches(body, store.expected(body)["pair"])

    def boundary(order, count):
        expected = store.expected(order)
        for kind in ("linked", "search", "related"):
            assert len(expected[kind]) == count
            probe.pages(kind, order, expected[kind])
        print("Owner complete relationship, filtered and target reads", count, flush=True)
        return expected

    reverse = dict(body, first=store.other, other=store.first)
    boundary(dict(reverse, aisle=store.empty, label="Absent"), 0)
    store.suggest(1, store.other)
    boundary(dict(reverse, aisle=store.single, label="East"), 1)
    store.rename("West")
    for number in (3, 4):
        store.grow(number)
    full = boundary(body, BOUND)
    snapshot = probe.pages("snapshot", body, full["snapshot"])
    probe.trace.release.set()
    try:
        probe.pages("snapshot", body, full["snapshot"], fault="interrupt")
    except RemoteDisconnected:
        assert probe.trace.pause.is_set() and len(probe.trace.select("snapshot")) == 2
    else:
        raise AssertionError("expected a lost page")
    probe.pages("snapshot", body, full["snapshot"])
    store.rename("Platform")
    current = ordered(list(store.rows().values()), "slot")
    assert current != full["snapshot"]
    probe.pages("snapshot", body, full["snapshot"], retained=snapshot)
    fresh = probe.pages("snapshot", body, current)
    assert fresh != snapshot
    print("Owner snapshot restored after lost page and replayed across a committed change", flush=True)
    store.rename("West")
    store.grow(5)
    excessive = boundary(body, BOUND + 1)
    assert len(excessive["snapshot"]) == BOUND + 1
    probe.pages("snapshot", body, excessive["snapshot"])
    print("Owner verified 0, 1, 4, 5 across all four native lists", flush=True)


def check_binding(name, output, evidence, items, pin=None):
    """Inspect the complete protected result, without publishing collection fields."""
    if name == "related":
        expected = dict(status="loaded", proposals=items)
        members = [dict(proposalId=row["proposal"], revision=row["version"],
                        submissionVersion=row["submission"]) for row in items]
    else:
        expected = dict(status="loaded", slots=items)
        members = [dict(recordId=row["slot"], revision=row["version"]) for row in items]
    check_output(output, expected)
    check_output(evidence["members"], members)
    assert evidence["pages"] == (1 if name == "pair" else max(1, len(items)))
    assert evidence.get("snapshot") == pin and bool(pin) == (name == "snapshot")


def check_unconfirmed(effect):
    """A failed collection is neither a complete read nor proof of absence."""
    phase, output, evidence = effect
    assert phase != "confirmed" and output is None and evidence is None


def protected(database, run):
    """Inspect only this run in this process's disposable Flow database."""
    import psycopg

    with psycopg.connect(database["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=database["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as conn:
        assert conn.pgconn.ssl_in_use
        effects = conn.execute(
            "SELECT request #>> '{call,step}',phase,output,evidence FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND request #>> '{call,step}'=ANY(%s)", (run, list(PROJECTIONS.values()))).fetchall()
        return {step: (phase, output, evidence) for step, phase, output, evidence in effects}


def setup(root, args, hosted, database, owner, target, address):
    endpoint_url, ca, trace = target
    env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if name in os.environ}
    env.update(hosted.operator(documents=True), DATABASE=database["RSTACK_DEV_DATABASE_URL"],
               CA=Path(database["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32),
               SSL_CERT_FILE=str(ca))
    config, roles = register._inventory_installation(STOCK, owner, env, hosted)
    config["providers"]["register"]["endpoint"] = endpoint_url
    runtime = hosted.runtime(root, args.expected_digest, address)
    runtime["package"]["root"] = str(args.package.resolve(strict=True))
    runtime["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "installation.yaml", config)
    write(root / "runtime.yaml", runtime)
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    command = [args.bin_dir / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
               "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + address, command, env, None)
    host.cli("capabilities")
    host.cli("migrate")
    # An unrelated local root must not authorize the BReg connection.
    previous = trace.metadata
    hosted.run(command + ["plan"], dict(env, SSL_CERT_FILE=database["RSTACK_DEV_DATABASE_CA"]), denied=True)
    assert trace.metadata == previous
    plan = host.cli("plan")
    print("Plan", plan["planDigest"], flush=True)
    print("Operations", json.dumps(plan["operations"]), flush=True)
    assert trace.metadata > previous
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    return host


class Runs:
    def __init__(self, host, database, trace, store):
        self.host, self.database, self.trace, self.store = host, database, trace, store

    def admit(self, name, body):
        from services import exchange

        headers = {"Authorization": "Bearer " + self.host.env["INTAKE"], "Idempotency-Key": "read-" + name}
        return exchange(self.host.origin, "/v1/flows/count/runs", headers, method="POST",
                        body=body, expected=(202,))[1]

    def terminal(self, admission, *, reason=None):
        from receiver import wait_for

        def poll():
            status = self.host.status(admission)
            if status["state"] in ("blocked", "completed", "failed"):
                return status
            return None

        final = wait_for(poll, 120)
        assert final["run"] == admission["run"] and final["version"] == admission["version"]
        assert "output" not in final
        if reason:
            assert final["state"] == "blocked" and final["reason"] == reason, (final["state"], final["reason"])
            assert not final.get("receipt") and not final.get("outcome")
        else:
            assert final["state"] == "completed" and final["outcome"] == "counted", final["reason"]
            assert final["receipt"] and final["receipt"] != admission["receipt"]
        return final

    def confirmed(self, body, admission, expected, *, recovery=False):
        final = self.terminal(admission)
        current = next(row["label"] for row in expected["pair"] if row["slot"] == body["first"])
        check_output(self.host.output(final), dict(current=current, former="West", latest=False))
        assert self.trace.select("pair") == [Page("pair", (body["first"], body["other"]))]
        effects = protected(self.database, admission["run"])
        for kind, step in PROJECTIONS.items():
            rows = expected[kind]
            pages = self.trace.select(kind)
            phase, output, evidence = effects[step]
            assert phase == "confirmed"
            if kind == "snapshot" and recovery:
                # A complete fresh observation follows the two discarded pages.
                assert len(pages) == len(rows) + 2
                assert pages[0].following == pages[1].cursor and pages[0].snapshot == pages[1].snapshot
                if self.trace.altered:
                    changed, = self.trace.altered
                    assert changed == replace(pages[1], snapshot=self.trace.previous)
                    assert changed.snapshot != pages[2].snapshot
                else:
                    assert pages[0].snapshot != pages[2].snapshot
                pages = pages[2:]
            if kind != "pair":
                check_pages(pages, [row["proposal" if kind == "related" else "slot"] for row in rows])
            check_binding(kind, output, evidence, rows, pages[0].snapshot)
        return final

    def success(self, name, body):
        expected = self.store.expected(body)
        self.trace.reset()
        admission = self.admit(name, body)
        final = self.confirmed(body, admission, expected)
        print("Verified exact live Flow collections", name, flush=True)
        return admission, final, expected

    def rejected(self, name, body, kind):
        self.trace.reset()
        admission = self.admit(name, body)
        self.terminal(admission, reason="authority-denied" if name == "missing" else "invalid-evidence")
        effects = protected(self.database, admission["run"])
        check_unconfirmed(effects[PROJECTIONS[kind]])
        if name == "duplicate":
            assert not self.trace.select("pair") and not self.trace.select("missing")
        elif name == "missing":
            assert self.trace.pages[-1] == Page("missing", (body["first"], body["other"]))
        else:
            assert self.trace.pages[-1].kind == kind
            expected = self.store.expected(body)[kind]
            ids = [row["proposal" if kind == "related" else "slot"] for row in expected]
            check_pages(self.trace.select(kind), ids, overflow=True)
        print("Rejected incomplete Flow read", name, flush=True)

    def invalid_continuation(self, fault, body, previous, expected):
        """Require a hosted refusal at the final read with no protected or public result."""
        from services import exchange

        # A mismatched snapshot is a BReg protocol error. Read recovery permits
        # three complete attempts, so change the continuation on every attempt.
        attempts = 3 if fault == "changed-snapshot" else 1
        self.trace.reset(fault, previous=previous, attempts=attempts)
        admission = self.admit(fault, body)
        reason = "attempt-budget" if fault == "changed-snapshot" else "invalid-evidence"
        final = self.terminal(admission, reason=reason)
        # Only the operator's detail names the confirmed steps. The refused read is not one of them.
        assert final.get("lastConfirmedStep") is None
        confirmed = {entry.get("step") for entry in final["occurrences"]["details"].values()
                     if entry["state"] == "confirmed"}
        assert set(PROJECTIONS.values()) - confirmed == {PROJECTIONS["snapshot"]}, confirmed
        headers = {"Authorization": "Bearer " + self.host.env["RESULT_READER"]}
        assert exchange(self.host.origin, final["statusLink"], headers)[1] == final

        assert not self.trace.failures and len(self.trace.altered) == attempts
        pages = self.trace.select("snapshot")
        for index, sent in enumerate(self.trace.altered):
            first, second = pages[2 * index:2 * index + 2]
            assert first.cursor is None and first.snapshot and first.snapshot != previous
            assert len(first.ids) == len(second.ids) == 1 and first.ids != second.ids
            assert set(first.ids + second.ids) <= {row["slot"] for row in expected["snapshot"]}
            if fault == "repeat-cursor":
                assert sent == replace(second, following=second.cursor)
            else:
                assert sent == replace(second, snapshot=previous)
        tail = pages[2 * attempts:]
        if tail:
            # The client may refuse immediately, or follow the repeated cursor
            # once and reject the genuine duplicate row from the owner.
            assert fault == "repeat-cursor"
            repeated, = tail
            assert repeated.cursor == second.cursor and repeated.ids == second.ids
            assert repeated.snapshot == second.snapshot
        effects = protected(self.database, admission["run"])
        for kind, step in PROJECTIONS.items():
            if kind == "snapshot":
                check_unconfirmed(effects[step])
            else:
                phase, output, evidence = effects[step]
                assert phase == "confirmed"
                check_binding(kind, output, evidence, expected[kind])
        print("Rejected", fault, final["reason"], "after", len(pages),
              "owner pages with no checkpoint output or evidence", flush=True)


def hosted_cases(hosted, host, db, store, trace, *, snapshot_last):
    """Require the reviewed digest for the exact stocktaking configuration."""
    runs = Runs(host, db, trace, store)
    body = store.body
    reverse = dict(body, first=store.other, other=store.first)
    with hosted.serving(host.command, host.env, host.origin):
        runs.success("empty", dict(reverse, aisle=store.empty, label="Absent"))
        store.suggest(1, store.other)
        runs.success("single", dict(reverse, aisle=store.single, label="East"))
        runs.success("pair", body)
        previous = trace.select("snapshot")[0].snapshot
        runs.rejected("duplicate", dict(body, other=body["first"]), "pair")
        runs.rejected("missing", dict(body, other=str(uuid.uuid4())), "pair")
        store.rename("West")
        for number in (3, 4):
            store.grow(number)
        admission, original, expected = runs.success("full", body)
        if snapshot_last:
            assert previous and previous != trace.select("snapshot")[0].snapshot
            for fault in ("repeat-cursor", "changed-snapshot"):
                runs.invalid_continuation(fault, body, previous, expected)
            trace.reset("changed-snapshot", previous=previous)
            transient = runs.admit("transient-mismatch", body)
            runs.confirmed(body, transient, expected, recovery=True)
            assert not trace.failures and len(trace.altered) == 1
            print("Verified a complete fresh snapshot after discarding a changed continuation", flush=True)
        trace.reset("interrupt")
        interrupted = runs.admit("interrupted", body)
        assert trace.pause.wait(90)
    trace.release.set()
    store.rename("Platform")
    changed = store.expected(body)
    assert changed["snapshot"] != expected["snapshot"]
    with hosted.serving(host.command, host.env, host.origin):
        assert runs.admit("interrupted", body) == interrupted
        recovered = dict(expected, snapshot=changed["snapshot"])
        if not snapshot_last:
            recovered["search"] = changed["search"]
        runs.confirmed(body, interrupted, recovered, recovery=True)
        # Replaying a completed admission cannot re-read live rows.
        trace.reset()
        assert runs.admit("full", body) == admission
        replay = runs.terminal(admission)
        assert original["receipt"] == replay["receipt"] and not trace.pages
        check_output(host.output(replay), dict(current="West", former="West", latest=False))
        frozen = protected(db, admission["run"])
        for kind, step in PROJECTIONS.items():
            check_output(frozen[step][1]["proposals" if kind == "related" else "slots"], expected[kind])
        print("Verified complete restart and frozen replay after a newer owner revision", flush=True)
        store.rename("West")
        store.grow(5)
        runs.rejected("linked-overflow", body, "linked")
        runs.rejected("snapshot-overflow", dict(reverse, aisle=store.empty, label="Absent"), "snapshot")
        if snapshot_last:
            runs.rejected("query-overflow", dict(body, aisle=store.empty), "search")
            runs.rejected("proposal-overflow", dict(body, aisle=store.empty, label="Absent"), "related")


def main():
    import hosted

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--package", type=Path, help="Run Flow with an existing verified stocktaking package")
    choice.add_argument("--snapshot-last", action="store_true", help="Package and run the reviewed reordered project")
    parser.add_argument("--expected-digest", help="Independently approved digest for --package")
    args = parser.parse_args()
    if bool(args.package or args.snapshot_last) != bool(args.expected_digest):
        parser.error("Use --expected-digest with --package or --snapshot-last")
    if not __debug__:
        parser.error("Enable test assertions")
    args.bin_dir = args.bin_dir.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="stock-boundaries-") as work, ExitStack() as stack:
        root = Path(work)
        flow = args.bin_dir / "flow"
        options = {key: os.environ[key] for key in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if key in os.environ}
        reordered = project(root)
        alternate = hosted.run([flow, "test", reordered, "--format", "json"], options)
        if args.snapshot_last:
            if args.expected_digest != alternate["digest"]:
                raise ValueError("The reordered project does not match the reviewed digest")
            args.package = root / "package"
            built = hosted.run([flow, "build", reordered, "--output", args.package, "--format", "json"], options)
            assert built["digest"] == args.expected_digest
            print("Package", built["digest"], flush=True)
        print("Checked snapshot-last stocktaking configuration", alternate["digest"], flush=True)
        if args.package:
            standard = hosted.run([flow, "test", STOCK, "--format", "json"], options)
            assert args.expected_digest in (standard["digest"], alternate["digest"])
            hosted.run([flow, "verify", args.package, "--digest", args.expected_digest, "--format", "json"], options)
        service = stack.enter_context(hosted.launch("stocktaking", args.bin_dir, args.postgres_bin_dir))
        target = stack.enter_context(endpoint(root, service))
        if not args.package:
            owner_cases(service, target)
            print("BReg TLS checks complete. No installed Flow package requested.", flush=True)
            return
        pg = root / "database"
        pg.mkdir(mode=0o700)
        db = stack.enter_context(hosted.database(pg, args.postgres_bin_dir))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        host = setup(root, args, hosted, db, service, target, address)
        hosted_cases(hosted, host, db, Inventory(service), target[2],
                     snapshot_last=args.expected_digest == alternate["digest"])


if __name__ == "__main__":
    main()
