# SPDX-License-Identifier: Apache-2.0
"""Drive the private PostgreSQL owner, keeping wallet interactions outside Flow."""
from contextlib import contextmanager
from http.client import RemoteDisconnected
import json
import os
import secrets
import socket
import subprocess
import time

from delivery import digest
from delivery_loss import transport
from services import database, exchange, loopback

from . import owners, project
from .journey import check_recovery
from .recovery import Replies, ROUTES, exercise


class Participant:
    def __init__(self, stream):
        self.stream = stream
        self.data = json.loads(stream.readline(65536))
        self.origin = self.data["endpoint"].rstrip("/")
        loopback(self.origin)
        self.headers = {"Authorization": "Bearer " + self.data["token"], "Accept": "application/json"}
        self.template = self.data["template"]
        self.generation = project.fingerprint(self.data["generation"])

    def action(self, action, handle=None):
        self.stream.write(json.dumps(dict(action=action, handle=handle)).encode() + b"\n")
        self.stream.flush()
        if action != "stop":
            return json.loads(self.stream.readline(1024))
        return None

    def request(self, kind, key=None):
        req = dict(self.template, kind=kind, key=key or digest(secrets.token_bytes(32)))
        if kind != "status":
            del req["credentialRef"]
        return req

    def unchecked_request(self, key=None):
        ref = self.data.get("uncheckedCredentialRef")
        assert isinstance(ref, str) and ref and ref != self.template["credentialRef"]
        return dict(self.request("status", key), credentialRef=ref)

    def operation(self, mode, request, *, denied=False, via=None):
        body = dict(mode=mode, request=request, expectedGeneration=self.generation, nonce=secrets.token_urlsafe(32))
        _, reply, _ = exchange(via or self.origin, "/v1/evidence-operations", self.headers, method="POST",
                               body=body, expected=(403,) if denied else (200,))
        if not denied:
            assert set(reply) == {"nonce", "generation", "receipt"} and reply["nonce"] == body["nonce"]
            assert reply["generation"] == self.generation
            assert reply["receipt"] is None or reply["receipt"]["generation"] == self.generation
            return reply["receipt"]
        return None

    def check_scope(self, handle):
        exchange(self.origin, "/v1/evidence-interactions", self.headers, method="POST",
                 body=dict(handle=handle, action=dict(type="resume")), expected=(403,))
        self.operation("create", dict(self.request("status"), credentialRef=handle), denied=True)


@contextmanager
def participant(args, root):
    private = root / "wallet"
    private.mkdir()
    with database(private, args.postgres_bin_dir) as db, socket.socket(socket.AF_UNIX) as listener:
        path = str(private / "control")
        listener.bind(path)
        listener.listen(1)
        listener.settimeout(30)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "LD_LIBRARY_PATH") if k in os.environ}
        env.update(EVIDENCE_OID4VCI_TEST_DATABASE_URL=db["RSTACK_DEV_DATABASE_URL"], FLOW_PARTICIPANT=path)
        cmd = [args.bin_dir / "evidence-flow-fixture", "--exact", "operations::flow_participant"]
        process = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            connection, _ = listener.accept()
            connection.settimeout(40)
            with connection, connection.makefile("rwb") as stream:
                wallet = Participant(stream)
                yield wallet
                wallet.action("stop")
            assert process.wait(timeout=10) == 0
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def controls(wallet):
    def create(kind, expected):
        request = wallet.request(kind)
        assert wallet.operation("observe", request) is None
        receipt = wallet.operation("create", request)
        assert receipt["outcome"] == expected
        return request, receipt

    def observe(request, initial, expected):
        current = wallet.operation("observe", request)
        assert current["handle"] == initial["handle"] and current["outcome"] == expected
        return current

    prevent = wallet.request("presentation")
    closed = wallet.operation("prevent", prevent)
    assert closed["outcome"] == "prevented" and wallet.operation("create", prevent) == closed
    offer, first = create("offer", "offered")
    wallet.check_scope(first["handle"])
    assert wallet.action("claim", first["handle"])["issuerCalls"] == 0
    observe(offer, first, "offered")
    assert wallet.action("issue")["issuerCalls"] == 1
    issued = observe(offer, first, "issued")
    assert wallet.operation("create", offer) == issued

    create("status", "unavailable")
    wallet.action("current")
    before, original = create("status", "current")
    presentation = wallet.request("presentation")
    key = presentation["key"]
    relay = Replies()
    with transport(wallet.origin, ROUTES, relay) as origin:
        pending = wallet.operation("create", presentation, via=origin)
        assert pending["outcome"] == "pending"
        wallet.action("suspended")
        assert wallet.operation("observe", presentation, via=origin) == pending
        wallet.action("present", pending["handle"])
        relay.lose = key
        try:
            wallet.operation("observe", presentation, via=origin)
        except RemoteDisconnected:
            assert relay.interrupted.is_set()
        else:
            raise AssertionError("expected loss after consumption")
    # Drop and reopen the real owner service and pool on the original database.
    wallet.origin = wallet.action("restart")["endpoint"].rstrip("/")
    loopback(wallet.origin)
    verified = observe(presentation, pending, "verified-true")
    check_recovery(key, verified, relay.lost)
    assert wallet.operation("observe", offer) == issued and relay.created(key) == [pending]
    assert verified["verifiedAt"] <= time.time() < verified["usableUntil"]
    create("status", "suspended")
    wallet.action("revoked")
    create("status", "revoked")
    assert wallet.operation("observe", before) == original
    decline, prompt = create("presentation", "pending")
    assert wallet.operation("prevent", decline) == prompt
    wallet.action("decline", prompt["handle"])
    observe(decline, prompt, "declined")
    expiry, late = create("presentation", "pending")
    time.sleep(30)  # Real owner clock. Only its next receipt can establish expiry.
    observe(expiry, late, "expired")
    counts = wallet.action("expired", late["handle"])
    assert counts == dict(operations=9, offers=1, issuerCalls=1)
    print("Wallet controls passed with 9 operations, 1 offer, 1 confirmed issuance, 1 consumption recovered after owner restart, "
          "1 prevention, 1 decline, 1 expiry and 4 independently scoped status reads.")


def run(args, root, stack, register, revision):
    wallet = stack.enter_context(participant(args, root))
    context = wallet.template
    filing = owners.file(register, context["subjectRef"], "holder", context["filingRef"], context["credentialRef"])
    metadata = wallet.data
    keys = json.dumps(metadata["keys"], separators=(",", ":"))
    policy = dict(providedBy=context["issuer"], audience=context["audience"],
                  requirement=context["requirement"], configurationRevision=context["revision"],
                  evidenceType=metadata["evidenceType"], expectedOutputs=[dict(concept=metadata["concept"])])
    approved = dict(purpose=context["purpose"], generation=wallet.generation,
                    availableUntil=metadata["availableUntil"])
    profiles = {name: project.profile(register, policy, keys, name, approved)
                for name in ("offer", "present", "status", "unchecked")}
    project.author(root / "flow", profiles)
    if args.owners_only:
        return controls(wallet)
    exercise(args, root, stack, register, revision, profiles, wallet, keys, filing)
    return None
