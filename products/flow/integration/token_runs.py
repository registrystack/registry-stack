# SPDX-License-Identifier: Apache-2.0
"""Move an installation from a token file to a client of the host while a change is open.

Then let the host renew its own tokens while changes wait, and send each of them once.
At last deny the Document Store to a run that has just given an access, and cancel that run.
"""

import argparse
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs

from cryptography.hazmat.primitives.asymmetric import ec
import jwt
import psycopg

import account_runs
import creation_runs as creation
import delivery_runs as delivery
import hosted
from projects import read, write
from receiver import wait_for
from services import database, loopback
from verifier import verified_store

ISSUER = "https://sign-in.example.test"
CLIENT = "flow-worker"
RESOURCE = "urn:example:inventory"
SCOPES = ["storage:open"]
# The host renews 30 seconds before the end, so each token serves for three seconds.
LIFETIME = 33
DONE = ("completed", None, "committed", 1)
SKIP = {"host", "connection", "content-length", "transfer-encoding"}


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def reply(self, status, data, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def answer(self, status, value):
        self.reply(status, json.dumps(value).encode(),
                   [("Content-Type", "application/json"), ("Cache-Control", "no-store")])

    def problem(self, product, status, code):
        """Refuse the request in the words of the owner itself."""
        trace = secrets.token_hex(16)
        body = dict(type=f"https://id.registrystack.org/problems/{product}/" + code.replace(".", "/"),
                    title="Refused", status=status, detail="The test refused this request.", code=code, traceId=trace)
        self.reply(status, json.dumps(body).encode(),
                   [("Content-Type", "application/problem+json"), ("Cache-Control", "no-store"),
                    ("traceparent", f"00-{trace}-{secrets.token_hex(8)}-01")])

    def ask(self, owner, raw):
        """The answer of the owner to this request."""
        peer = HTTPConnection(owner.hostname, owner.port, timeout=30)
        try:
            peer.request(self.command, self.path, raw or None,
                         {k: v for k, v in self.headers.items() if k.lower() not in SKIP})
            reply = peer.getresponse()
            data = reply.read(4 * 1024 * 1024)
        finally:
            peer.close()
        return reply.status, data, [(k, v) for k, v in reply.getheaders() if k.lower() not in SKIP]


@contextmanager
def serve(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(timeout=5)


class SignIn:
    """A sign-in service that checks each client assertion and gives short tokens of one person at an owner."""
    def __init__(self, service, person, resource):
        self.service, self.person, self.resource = service, person, resource
        self.away, self.known = threading.Event(), threading.Event()
        self.known.set()
        self.lock, self.used = threading.Lock(), set()
        self.asked, self.issued, self.failures = 0, {}, []
        key = ec.generate_private_key(ec.SECP256R1())
        self.key = dict(jwt.algorithms.ECAlgorithm.to_jwk(key, as_dict=True), kid="flow-1", alg="ES256")
        self.public = key.public_key()

    def issue(self):
        token = self.fresh()
        self.issued[token] = time.monotonic() + LIFETIME
        return token

    def fresh(self):
        """A new token of the same person, as the owner accepts it."""
        self.service.roles.pop((self.person, None), None)
        return self.service.token(self.person)["Authorization"].split(" ", 1)[1]

    def client(self, origin, client, key):
        """What an installation says about the client of the host."""
        return dict(tokenEndpoint=origin + "/token", clientIdRef=client, clientAssertionKeyRef=key,
                    clientAssertionAudience=ISSUER, resource=self.resource, scopes=SCOPES)

    def verify(self, fields):
        claims = jwt.decode(fields["client_assertion"][0], self.public, algorithms=["ES256"], issuer=CLIENT,
                            audience=ISSUER, options={"require": ["sub", "exp", "jti"]})
        assert claims["sub"] == CLIENT and claims["jti"] not in self.used
        self.used.add(claims["jti"])
        assert fields["grant_type"] == ["client_credentials"]
        assert fields["resource"] == [self.resource] and fields["scope"] == SCOPES

    def handler(self):
        owner = self

        class Tokens(Quiet):
            def do_POST(self):
                fields = parse_qs(self.body().decode())
                with owner.lock:
                    owner.asked += 1
                    if owner.away.is_set():
                        self.answer(503, {})
                        return
                    if not owner.known.is_set():
                        self.answer(401, dict(error="invalid_client"))
                        return
                    try:
                        owner.verify(fields)
                        token = owner.issue()
                    except Exception as error:
                        owner.failures.append(repr(error))
                        self.answer(400, dict(error="invalid_request"))
                        return
                self.answer(200, dict(access_token=token, token_type="Bearer", expires_in=LIFETIME))

        return Tokens


class Gate:
    """The register behind a check that no token is used after its end."""
    def __init__(self, service, sign_in):
        self.owner, self.sign_in = loopback(service.origins["breg"]), sign_in
        self.away, self.refuse = threading.Event(), threading.Event()
        self.calls, self.failures, self.lost = [], [], None

    def handler(self):
        gate = self

        class Channel(Quiet):
            def handle_request(self):
                raw = self.body()
                if gate.away.is_set():
                    self.close_connection = True
                    return
                ends = gate.sign_in.issued.get(self.headers["Authorization"].split(" ", 1)[1])
                if ends is None or ends < time.monotonic():
                    gate.failures.append("a token was used that is unknown or has ended")
                if self.command == "POST":
                    gate.calls.append(next((name for name in ("observeReceipt", "settleReceipt")
                                            if name in json.loads(raw)), "create"))
                    if gate.refuse.is_set():
                        gate.refuse.clear()
                        self.problem("registry-breg", 401, "authentication.refused")
                        return
                answer = self.ask(gate.owner, raw)
                if self.command == "POST" and gate.lost:
                    act, gate.lost = gate.lost, None
                    act()
                    self.close_connection = True
                    return
                self.reply(*answer)

            do_GET = do_POST = handle_request

        return Channel


class Shelf:
    """The Document Store. Once it has given an access, it denies the account while the sign-in service is away."""
    ROUTES = (("POST", "grants", "grant"), ("POST", "grant-settlements", "settle"), ("GET", "", "read"))

    def __init__(self, service, sign_in):
        self.owner, self.sign_in = loopback(service.origins["documents"]), sign_in
        self.given, self.denied, self.calls = threading.Event(), threading.Event(), []

    def handler(self):
        shelf = self

        class Documents(Quiet):
            def handle_request(self):
                raw = self.body()
                found = re.fullmatch(r"/v1/documents/[a-f0-9-]+/?([a-z-]*)", self.path)
                call = next((name for method, route, name in shelf.ROUTES
                             if found and (method, route) == (self.command, found[1])), None)
                if call:
                    shelf.calls.append(call)
                if shelf.given.is_set() and shelf.sign_in.away.is_set():
                    self.problem("registry-documents", 403, "profile.not-authorized")
                    if call == "read":
                        shelf.denied.set()
                    return
                answer = self.ask(shelf.owner, raw)
                if call == "grant" and answer[0] == 201:
                    shelf.sign_in.away.set()
                    shelf.given.set()
                self.reply(*answer)

            do_GET = do_POST = handle_request

        return Documents


class Vault:
    """The first token, the client identifier and its key, in the private files that an installation names."""
    def __init__(self, root, sign_in, authority):
        self.root, self.authority = root, authority
        root.mkdir(mode=0o700)
        files = {"create-token": sign_in.issue(), "client": CLIENT, "key": json.dumps(sign_in.key)}
        for name, text in files.items():
            path = root / name
            path.write_text(text)
            path.chmod(0o600)

    def use(self, account):
        """Nobody replaces a credential here. The host renews its own."""


def ledger(case):
    with psycopg.connect(case.host.env["DATABASE"], sslmode="verify-full", sslrootcert=case.vault.authority,
                         options="-c default_transaction_read_only=on") as db:
        return db.execute("SELECT attempts, first_handed_at FROM registry_flow.flow_effects WHERE run_id=%s",
                          (case.admission["run"],)).fetchone()


def waits(case, reason):
    status = wait_for(lambda: (now := case.host.status(case.admission))["reason"] == reason and now, 60)
    assert status["state"] == "waiting" and ledger(case) == (0, None)
    print(case.name, "waits", reason, flush=True)


def switch(root, binaries, host, service, vault, gate, client):
    """The answer to a change is lost. Its receipt is then asked for with the token of the client."""
    case = account_runs.Case(host, service, vault, gate, "switched")
    with hosted.serving(host.command, host.env, host.origin):
        case.start(gate.away.set)
    site = read(root / "installation.yaml")
    grant = site["providers"]["register"]["operations"]["open"]
    del grant["tokenRef"]
    grant["privateKeyJwt"] = client
    write(root / "installation-2.yaml", site)
    prior = root / "runtime.yaml"
    command = [binaries / "flow-host", "--posture", "development", "--runtime", prior,
               "--installation", root / "installation-2.yaml", "--prior-installation", root / "installation.yaml"]
    current = hosted.Host(host.origin, command, host.env, None)
    plan = current.cli("plan", "--prior", prior)
    assert plan["inventory"]["open"] == [case.admission["run"]] and not plan["inventory"]["incompatible"]
    current.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor", "--prior", prior)
    # Nobody needs the earlier token any more.
    (vault.root / "create-token").unlink()
    gate.away.clear()
    case.host = current
    return case, command, prior


def exercise(host, service, vault, sign_in, gate, prior):
    def case(name):
        return account_runs.Case(host, service, vault, gate, name)

    # The register is away for longer than the life of a token.
    first = case("renewed")
    gate.away.set()
    first.start()
    began, asked = time.monotonic(), sign_in.asked
    waits(first, "owner-unavailable")
    wait_for(lambda: time.monotonic() - began > LIFETIME + 5 and len(sign_in.issued) >= 4, 180)
    gate.away.clear()
    assert first.ended() == (*DONE, ["create"])
    print("tokens for one change", sign_in.asked - asked, "in seconds", round(time.monotonic() - began), flush=True)

    # Nobody gives a token. The register hears nothing of it.
    second = case("signed-out")
    time.sleep(LIFETIME - 29)
    sign_in.away.set()
    began, asked = time.monotonic(), sign_in.asked
    second.start()
    waits(second, "token-unavailable")
    time.sleep(12)
    assert host.status(second.admission)["reason"] == "token-unavailable" and not gate.calls
    # One request in five seconds at most, however many steps wait.
    assert 1 <= sign_in.asked - asked <= (time.monotonic() - began) / 5 + 1
    sign_in.away.clear()
    assert second.ended() == (*DONE, ["create"])

    # The sign-in service refuses the client until somebody repairs it there.
    third = case("refused-client")
    time.sleep(LIFETIME - 29)
    sign_in.known.clear()
    third.start()
    waits(third, "token-unavailable")
    sign_in.known.set()
    assert third.ended() == (*DONE, ["create"])

    # The register refuses a token before its end. One fresh token follows.
    fourth = case("refused-token")
    gate.refuse.set()
    fourth.start()
    assert fourth.ended() == (*DONE, ["create", "create"])

    # An operator reads which operation has no token, and why.
    for sign_out, cause, repair in ((sign_in.away.set, "no usable answer", sign_in.away.clear),
                                    (sign_in.known.clear, "invalid_client", sign_in.known.set)):
        sign_out()
        answer = subprocess.run([str(part) for part in [*host.command, "plan", "--prior", prior]], capture_output=True, timeout=60,
                                env=host.env, check=False)
        repair()
        assert answer.returncode == 1, answer
        problem = json.loads(answer.stderr)
        assert problem["code"] == "flow.token.unavailable" and cause in problem["diagnostic"]["message"], problem
        assert problem["diagnostic"]["path"] == "/providers/register/operations/open"
    assert not sign_in.failures and not gate.failures, (sign_in.failures, gate.failures)


def run(binaries, postgres):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="token-") as directory, ExitStack() as stack:
        root = Path(directory)
        print("Format v1alpha2. Each line: case, state, reason, disposition, records, requests to the action",
              flush=True)
        source = account_runs.owner_project(root)
        draft, digest = creation.author(root, source, binaries, current=True)
        service = stack.enter_context(creation.launch(root, source, binaries, postgres))
        place = root / "flow-db"
        place.mkdir(mode=0o700)
        db = stack.enter_context(database(place, postgres))
        sign_in = SignIn(service, account_runs.PEOPLE["first"], RESOURCE)
        gate = Gate(service, sign_in)
        vault = Vault(root / "vault", sign_in, db["RSTACK_DEV_DATABASE_CA"])
        tokens = stack.enter_context(serve(sign_in.handler()))
        endpoint = stack.enter_context(serve(gate.handler()))
        client = sign_in.client(tokens, "secret:file/client", "secret:file/key")
        host = creation.install(root, binaries, db, service, draft, digest, endpoint, vault=vault.root)
        case, command, prior = switch(root, binaries, host, service, vault, gate, client)
        with hosted.serving(command, host.env, host.origin, prior=prior):
            assert case.ended() == (*DONE, ["create", "observeReceipt"])
            exercise(case.host, service, vault, sign_in, gate, prior)


def current(project):
    """The project of a journey in the format of today."""
    for path in (project / "flow.yaml", *sorted((project / "contracts/providers").iterdir())):
        doc = read(path)
        doc["apiVersion"] = doc["apiVersion"].replace("/v1alpha1", "/v1alpha2")
        doc.pop("capabilityVersion")
        for contracts in doc.get("operations", {}).values():
            for contract in contracts:
                contract["recovery"]["settlement"] = "by-key"
        write(path, doc)


def deny(binaries, postgres):
    """The store has given the access when it denies the next read. Cancelling must not call it unsent."""
    with tempfile.TemporaryDirectory(prefix="denied-") as directory, ExitStack() as stack:
        root = Path(directory)
        journey = delivery.build_project(root / "flow", "grant")
        current(root / "flow")
        db = stack.enter_context(database(root, postgres))
        service = stack.enter_context(delivery.owners(binaries, postgres))
        stack.enter_context(verified_store(service, root, expected="Membership"))
        existing = delivery.existing_version(service, delivery.reference_pdf(service, delivery.LETTER))
        sign_in = SignIn(service, "documents-reader", read(service.source / "dev.yaml")["audiences"]["documents"])
        shelf = Shelf(service, sign_in)
        tokens = stack.enter_context(serve(sign_in.handler()))
        env = dict(creation.environment(), **hosted.operator(documents=True, cancel=True),
                   DATABASE=db["RSTACK_DEV_DATABASE_URL"], CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(),
                   AUDIT_KEY=secrets.token_hex(32), CLIENT=CLIENT, CLIENT_KEY=json.dumps(sign_in.key))

        def adapt(config, runtime):
            grant = config["providers"]["custody"]["operations"]["release"]
            del grant["tokenRef"]
            grant["privateKeyJwt"] = sign_in.client(tokens, "secret:env/CLIENT", "secret:env/CLIENT_KEY")
            runtime["clients"]["supervisor"]["scopes"]["flow:cancel"] = "cancel"

        store = service.origins["documents"]
        service.origins["documents"] = stack.enter_context(serve(shelf.handler()))
        host, _ = delivery.hosted_setup(argparse.Namespace(flow_bin_dir=binaries), service, root, env, journey,
                                        existing, stack, adapt)
        service.origins["documents"] = store

        def cancel(admission):
            assert shelf.denied.wait(60), shelf.calls
            assert host.status(admission)["state"] not in account_runs.ENDS
            with psycopg.connect(env["DATABASE"], sslmode="verify-full", sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                                 options="-c default_transaction_read_only=on") as ledger:
                def effect():
                    ledger.rollback()
                    return ledger.execute("SELECT disposition, first_handed_at IS NOT NULL, evidence"
                                          " FROM registry_flow.flow_effects WHERE run_id=%s",
                                          (admission["run"],)).fetchone()

                account_runs.command(host, admission, "cancel")
                # Nobody can be asked now, so the run cannot end.
                time.sleep(5)
                status, open_effect = host.status(admission), effect()
                print("denied and cancelled", status["state"], status["reason"], *open_effect[:2], shelf.calls,
                      flush=True)
                assert status["state"] not in account_runs.ENDS and open_effect[:2] == (None, True)
                sign_in.away.clear()
                status = wait_for(lambda: (now := host.status(admission))["state"] in account_runs.ENDS and now, 90)
                disposition, _, evidence = effect()
            print("signed in again", status["state"], status["reason"], disposition, shelf.calls, flush=True)
            assert (status["state"], status["reason"], disposition) == ("cancelled", None, "committed")
            # The ledger names the one access that the store holds.
            held = service.request("documents", f"/v1/documents/{existing[0]}/grants", "documents-reader")[1]
            [grant] = held["items"]
            assert evidence["receipt"]["grant"]["receipt"]["id"] == grant["id"] and grant["state"] == "active"

        with hosted.serving(host.command, env, host.origin):
            delivery.submit(host, journey.process, delivery.values(journey, existing), observe=cancel)
        assert shelf.calls.count("grant") == 1 and shelf.calls.count("settle") >= 1, shelf.calls
        assert not sign_in.failures, sign_in.failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR"),
                        required="FLOW_BIN_DIR" not in os.environ)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    run(args.bin_dir.resolve(), args.postgres_bin_dir.resolve())
    deny(args.bin_dir.resolve(), args.postgres_bin_dir.resolve())
