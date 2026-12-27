# SPDX-License-Identifier: Apache-2.0
"""Drive native BReg hooks through a fresh, disposable Flow installation."""

import argparse
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import uuid
from contextlib import closing, contextmanager, ExitStack
from pathlib import Path
from urllib.parse import urlsplit

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

import move
import submission
from admission import check_admission, check_single_run
from projects import read, write
from receiver import receiver, wait_for
from services import database, exchange, launch, STACK

PERMIT = "sha256:60443564b5ab9333ca8c3df8cd6dbf4c98faa8acd8f82757154df81daa8bf5bc"
TIMED = "sha256:86147826c80e58628e273c7f16cc6b51737d628e1319a1f4b715733f59efcd48"
TIMED_OFFICES = "sha256:40feb1d77cee5f5342cbff5bf2efee9c364178a39487c0027e17cda66aed2b82"
PINS = {
    "breg.events": "sha256:c35ff15e288ec7bd396fd4e6f6b6e897bdc4c2199f204c389ce6739df78a5aa0",
    "casework.municipal": "sha256:7811388f4ba0663bfd9c05d2c26d261e11fd16cf892004beb01690d10978a52b",
}
POLICY = dict(id="street_event", version="1",
              digest="sha256:3067e92c531d802f720cc874a8e503bb8db7f2ec2f2f14ea6f135a7c2979cfd8")
PROJECTS = {
    "submission": "installed/conditional-submission",
    "move": "examples/notify",
    "permits": "examples/permit",
    "documents": "examples/documents",
}
ISSUER = "https://issuer.example/flow"


def permit_export(identity, timed):
    return TIMED_OFFICES if timed and identity == "casework.municipal" else PINS[identity]


def permit_digest(value, *, timed=False):
    if value != (TIMED if timed else PERMIT):
        raise ValueError("unexpected permit package")


def hook_binding(variant, run):
    # Bind the exact native contract before any requests from the register.
    trigger, project, kind, event_type, schema, projection = {
        "move": ("notify", "residents", "resident", "address_changed",
                 "urn:breg:event-schema:residents:resident:address_changed:sha256:"
                 "54bd0e555eef7f29d22b42143eaf02e29c37d277618a5f97c1135ae009ae9391",
                 dict(recordRef="data.recordId", eventId="id")),
        "submission": ("conditional_submit", "conditional-documents", "proposal", "proposal.submitted",
                       "https://id.registrystack.org/contracts/breg/proposal-event/v1",
                       dict(proposalId="data.proposalId", revision="revision",
                            submissionVersion="data.submissionVersion")),
        "permits": ("permit_issue", "events", "application", "application_submitted",
                    "urn:breg:event-schema:events:application:application_submitted:sha256:"
                    "7fe44e0714de1ae5bab6c3752aac45a67dc92c6fa14222baa7f8940092e62041",
                    dict(recordId="data.recordId", revision="revision")),
    }[variant]
    hook = dict(provider="register" if variant == "permits" else "source",
                source=f"urn:registrystack:registry:{project}:instance:dev-{run}-breg",
                eventType=event_type, schema=schema, objectType=kind, projection=projection,
                hmacSha256KeyRef="secret:env/EVENT_KEY", replaySeconds=86400)
    if variant == "submission":
        hook["actionId"] = "apply-licence"
    return trigger, hook


def check_recipient(rows, event_id, record):
    assert len(rows) == 1
    event, received, key, acknowledgement = rows[0]
    assert (event, received) == (event_id, record)
    assert key and acknowledgement


def operator(*, documents=False, recovery=False, reconcile=False):
    key = ec.generate_private_key(ec.SECP256R1())
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    public.update(kid="operator-key", use="sig", alg="ES256")
    now = int(time.time())
    claims = dict(iss=ISSUER, aud="registry-flow", sub="supervisor", client_id="supervisor",
                  scope="flow:inspect", iat=now, exp=now+900, jti=str(uuid.uuid4()), actor_kind="service")
    token = jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": "operator-key"})
    # Give only the explicit results probe access to terminal outputs.
    claims.update(scope="flow:inspect flow:result", jti=str(uuid.uuid4()))
    reader = jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": "operator-key"})
    tokens = dict(JWKS=json.dumps(dict(keys=[public])), OPERATOR=token, RESULT_READER=reader)
    if reconcile:
        claims.update(scope="flow:inspect flow:reconcile", jti=str(uuid.uuid4()))
        tokens["RECONCILER"] = jwt.encode(claims, key, algorithm="ES256",
                                          headers={"typ": "at+jwt", "kid": "operator-key"})
    if recovery:
        claims.update(scope="flow:inspect flow:withdraw", jti=str(uuid.uuid4()))
        tokens["WITHDRAWER"] = jwt.encode(claims, key, algorithm="ES256",
                                          headers={"typ": "at+jwt", "kid": "operator-key"})
    if documents:
        for name, subject in (("INTAKE", "counter-intake"), ("OTHER_INTAKE", "different-subject")):
            claims.update(scope="flow:start flow:own flow:result", sub=subject, client_id="counter-intake",
                          jti=str(uuid.uuid4()))
            tokens[name] = jwt.encode(claims, key, algorithm="ES256",
                                      headers={"typ": "at+jwt", "kid": "operator-key"})
    return tokens


def run(command, env, *, denied=False, timeout=90):
    result = subprocess.run(command, capture_output=True, env=env, timeout=timeout)
    if denied:
        assert result.returncode > 0
        return
    if result.returncode:
        raise RuntimeError(f"{Path(command[0]).name} exited {result.returncode}")
    return json.loads(result.stdout)


@contextmanager
def serving(command, env, origin, probe="/v1/capabilities"):
    process = subprocess.Popen(command + ["serve"], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        def ready():
            if process.poll() is not None:
                raise RuntimeError(f"{Path(command[0]).name} exited during startup")
            try:
                exchange(origin, probe, expected=(200,) if probe == "/ready" else (401,))
            except OSError:
                return False
            return True

        wait_for(ready, 60)
        yield
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def role(**profiles):
    return dict(actorKind="service", accessProfiles=profiles)


def grant(profile, service_role, secret):
    return dict(profile=profile, role=service_role, tokenRef="secret:env/" + secret,
                attemptTimeoutMilliseconds=5000)


def installation(variant, service, project, env, recipient_port, *, timed=False):
    hook = None
    roles = {"flow-operator": role(flow=["inspect"])}
    providers = {}
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", secretProviders=dict(environment={}),
                  providers=providers, hooks={})
    if variant != "documents":
        trigger, hook = hook_binding(variant, service.run)
        config["hooks"][trigger] = hook
        name = "change-notices" if variant == "move" else "submissions"
        env["EVENT_KEY"] = (service.source / "fixture" / (name + "-key")).read_text()

    def provider(alias, identity, **options):
        raw = (project / "contracts/providers" / (identity + ".json")).read_bytes()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if variant == "documents":
            from certificate_runs import EXPORTS
            if digest != "sha256:" + EXPORTS[identity]:
                raise ValueError("unexpected certificate provider export")
        if variant == "permits" and permit_export(identity, timed) != digest:
            raise ValueError("unexpected permit provider export")
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest=digest, **options)

    if variant == "submission":
        provider("source", "breg.conditional-documents")
    elif variant == "move":
        provider("source", "breg.residents")
        provider("receiver", "partner.local_office", endpoint=f"http://127.0.0.1:{recipient_port}",
                 audience="urn:example:office",
                 operations={"notify": grant("notify", "address-notifier", "NOTIFY_TOKEN")})
        roles["address-notifier"] = role(partner=["notify"])
    elif variant == "permits":
        dev = read(service.source / "dev.yaml")
        for person, ref in [("read-worker", "READ_TOKEN"), ("issue-worker", "ISSUE_TOKEN"),
                            ("permit-worker", "OFFICE_TOKEN")]:
            env[ref] = service.token(person)["Authorization"].split(" ", 1)[1]
        provider("register", "breg.events", endpoint=service.origins["breg"],
                 audience=dev["audiences"]["breg"], operations={
                    "read": grant("permit_review", "permit-worker", "READ_TOKEN"),
                    "action": grant("permit_issuer", "permit-worker", "ISSUE_TOKEN")})
        provider("offices", "casework.municipal", endpoint=service.origins["casework"],
                 audience=dev["audiences"]["casework"],
                 operations={"review": grant("producer", "permit-worker", "OFFICE_TOKEN")})
        roles["permit-worker"] = role(breg=["permit_review", "permit_issuer"], casework=["producer"])
        config["permit"] = dict(producerId="registry", source="events", recordType="application",
                                recordRoute="applications", policy=POLICY, initiatorIssuer=dev["issuer"],
                                initiatorClaim="sub")
    elif variant == "documents":
        from certificate_runs import configure
        config["documents"] = configure(service, env, provider, roles, ISSUER)
    return config, roles, hook


def runtime(root, digest, address):
    return dict(
        apiVersion="id.registrystack.org/formats/flow/runtime/v1alpha1", kind="FlowRuntimeConfig",
        institution="town", databaseId="flow-dev", secretProviders={"environment": {}},
        database=dict(runtimeUrlRef="secret:env/DATABASE", migrationUrlRef="secret:env/DATABASE",
                      transport="verified-tls", caBundleRef="secret:env/CA"),
        package=dict(root=str(root / "package"), expectedDigest=digest),
        service=str(root / "service.yaml"),
        listener=dict(bind=address, tlsTermination="development-loopback"),
        authentication=dict(issuer=ISSUER, audience="registry-flow",
                            jwksSource=dict(type="static", documentRef="secret:env/JWKS")),
        clients={"supervisor": dict(role="flow-operator", scopes={"flow:inspect": "read-all", "flow:result": "read-result"})},
        audit={"hashKeyRef": "secret:env/AUDIT_KEY"}, auditFile=str(root / "audit.jsonl"),
        sweepSeconds=1, maximumDelaySeconds=15,
        retention=dict(payloadSeconds=86400, historySeconds=86400, auditSeconds=2592000,
                       backupSeconds=604800))


def committed_record(service, event_type, index):
    # The register deliberately pseudonymises the subject. Read only its committed
    # envelope identifiers in the disposable instance, never derive the HMAC.
    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    address = urlsplit((state / "breg-runtime-url").read_text())
    assert address.hostname == "127.0.0.1" and service.run in address.path
    with psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=address.path[1:],
                         sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        rows = db.execute(
            "SELECT event_id, record_reference, record_revision FROM registry_internal.registry_outbox "
            "WHERE event_type = %s ORDER BY created_at", (event_type,)).fetchall()
    assert len(rows) == index + 1
    event, reference, revision = rows[index]
    return str(event), reference, revision


class Host:
    def __init__(self, origin, command, env, hook):
        self.origin, self.command, self.env, self.hook = origin, command, env, hook
        self.headers = {"Authorization": "Bearer " + env["OPERATOR"]}

    def cli(self, *args, denied=False):
        return run(self.command + list(args), self.env, denied=denied)

    def lookup(self, reference):
        target = dict(source=self.hook["source"], objectType=self.hook["objectType"], reference=reference)
        return exchange(self.origin, "/v1/runs/lookup", self.headers, method="POST", body=target)[1]

    def admitted(self, reference):
        rows = wait_for(lambda: self.lookup(reference), 90)
        assert len(rows) == 1
        status = rows[0]
        check_single_run(status, status, rows)
        print("One direct admission", status["run"], flush=True)
        return status

    def status(self, admission):
        return exchange(self.origin, admission["statusLink"], self.headers)[1]

    def completed(self, admission, outcome, reference):
        terminal = "cancelled" if outcome == "withdrawn" else "completed"
        previous = None

        def poll():
            nonlocal previous
            status = self.status(admission)
            state = status["state"], status["reason"], status["outcome"]
            if state != previous:
                print("Run", *state, flush=True)
                previous = state
            assert state[0] not in ("blocked", "failed")
            return status if state[0] == terminal else None

        result = wait_for(poll, 100)
        assert result["outcome"] == outcome
        if reference is not None:
            check_single_run(admission, result, self.lookup(reference))
        else:
            assert admission["run"] == result["run"] and admission["version"] == result["version"]
        cli = self.cli("call", "--token-ref", "secret:env/OPERATOR", "status", admission["run"])
        assert cli["state"] == terminal and cli["receipt"] == result["receipt"]
        assert result["receipt"] and "output" not in result
        print("Terminal receipt", result["receipt"], flush=True)
        return result

    def output(self, status):
        headers = {"Authorization": "Bearer " + self.env["RESULT_READER"]}
        view = exchange(self.origin, status["statusLink"], headers)[1]
        assert view["receipt"] == status["receipt"]
        return view["output"]


def notify_or_submit(variant, host, service, box, replay):
    if variant == "move":
        (box / "lose-next-response").touch()
    if replay:
        (move if variant == "move" else submission).exercise(service)
        event = json.loads(service.events[0][1])
        if variant == "move":
            event_id, record = event["id"], event["data"]["recordId"]
            reference = event["subject"]["recordReference"]
        else:
            reference = event["subject"]["proposalReference"]
        admission = check_admission(service, host.origin, host.headers, host.hook["objectType"])
    else:
        if variant == "move":
            record, revision, _, _ = move.change(service)
            event_id, reference, committed_revision = committed_record(service, host.hook["eventType"], 0)
            assert committed_revision == revision
        else:
            submission_receipt = submission.submit_licence(service)
            reference = "/v1/proposals/" + submission_receipt["id"]
        admission = host.admitted(reference)

    outcome = "acknowledged" if variant == "move" else "received"
    host.completed(admission, outcome, reference)
    if variant == "move":
        assert not (box / "lose-next-response").exists()
        with closing(sqlite3.connect(box / "inbox.db")) as db:
            rows = db.execute("SELECT event, record, operation, acknowledgement FROM notifications").fetchall()
        check_recipient(rows, event_id, record)
        key, ack = rows[0][2:]
        address = host.env["RECIPIENT_ORIGIN"]
        path = "/v1/notifications/" + key
        exchange(address, path, expected=(401,))
        reply = exchange(address, path, {"Authorization": "Bearer " + host.env["NOTIFY_TOKEN"]})[1]
        assert reply == dict(eventRef=event_id, record=record, acknowledgement=ack)
        print("One exact recipient row and a confirmed receipt after lost response")


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    variant = args.variant
    with tempfile.TemporaryDirectory(prefix="flow-host-") as base, ExitStack() as stack:
        root = Path(base)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        origin = "http://" + address
        pg, box = root / "database", root / "recipient"
        pg.mkdir(mode=0o700)
        box.mkdir(mode=0o700)
        db = stack.enter_context(database(pg, args.postgres_bin_dir))
        clock = (args.expiry_clock, root / "owner-clock") if args.expiry_clock else None
        service = stack.enter_context(launch(variant, args.bin_dir, args.postgres_bin_dir, test_clock=clock,
                                             hook_origin=None if args.replay else origin))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(operator(documents=variant == "documents", recovery=args.recovery,
                            reconcile=args.recover_overdue),
                   DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        port = None
        if variant == "move":
            env["NOTIFY_TOKEN"] = secrets.token_hex(32)
            port = stack.enter_context(receiver(box, env["NOTIFY_TOKEN"], 86400))
            env["RECIPIENT_ORIGIN"] = f"http://127.0.0.1:{port}"
        project = STACK / "products/flow" / ("examples/permit-timed" if args.timed else PROJECTS[variant])
        report = run([args.flow_bin_dir / "flow", "build", project, "--output", root / "package",
                      "--format", "json"], env)
        assert report["ok"]
        digest = report["digest"]
        if args.expected_digest and args.expected_digest != digest:
            raise ValueError("expected package digest did not match")
        if variant == "permits":
            permit_digest(digest, timed=args.timed)
        elif variant == "documents":
            from certificate_runs import PACKAGE
            if digest != PACKAGE:
                raise ValueError("unexpected certificate package")
        print("Package", digest, flush=True)
        if variant == "documents":
            from verifier import verified_store
            verdicts = stack.enter_context(verified_store(service, root))
        config, roles, hook = installation(variant, service, project, env, port, timed=args.timed)
        settings = runtime(root, digest, address)
        if args.review_recovery:
            from permit_loss import lose_replies
            loss = stack.enter_context(lose_replies(service, review_ack=True))
            config["providers"]["offices"]["endpoint"] = loss[0]
        elif args.recovery:
            from permit_loss import lose_replies
            loss = stack.enter_context(lose_replies(service))
            config["providers"]["register"]["endpoint"] = loss[0]
            settings["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
        if args.recover_overdue:
            settings["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
        write(root / "installation.yaml", config)
        if variant == "documents":
            settings["clients"]["counter-intake"] = dict(
                role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own",
                                               "flow:result": "read-result"})
        write(root / "runtime.yaml", settings)
        write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                         kind="RStackService", roles=roles))
        command = [args.flow_bin_dir / "flow-host", "--posture", "development",
                   "--runtime", root / "runtime.yaml", "--installation", root / "installation.yaml"]
        host = Host(origin, command, env, hook)
        ref = (hook["provider"].upper() if hook else "INTAKE") + "_EXPORT"
        host.cli("capabilities")
        run(command + ["capabilities"], {**env, ref: env[ref] + " "}, denied=True)
        host.cli("migrate")
        plan = host.cli("plan")
        print("Bindings", json.dumps(config, sort_keys=True), flush=True)
        print("Plan", plan["planDigest"], flush=True)
        host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        if not clock:
            stack.enter_context(serving(command, env, origin))
        if clock:
            from permit_expiry import exercise_expiry
            exercise_expiry(host, service, committed_record, POLICY,
                            lambda: serving(command, env, origin), clock[1], delayed_wake=args.delayed_wake,
                            margin=settings["maximumDelaySeconds"] if args.recover_overdue else None)
        elif args.review_recovery and variant == "permits":
            from permit_loss import exercise_review_loss
            exercise_review_loss(host, service, loss, committed_record, POLICY, timed=args.timed)
        elif args.recovery:
            from permit_loss import exercise_loss
            exercise_loss(host, service, db, loss, committed_record, POLICY)
        elif variant == "permits":
            from permit_runs import exercise_permits
            exercise_permits(host, service, committed_record, POLICY, timed=args.timed)
        elif variant == "documents":
            from certificate_runs import exercise_documents
            exercise_documents(host, service, ISSUER, verdicts,
                               recovery=(loss, db) if args.review_recovery else None)
        elif variant in ("submission", "move"):
            notify_or_submit(variant, host, service, box, args.replay)
    print("Flow, owners and database teardown passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=sorted(PROJECTS))
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--expected-digest", help="Require the checked package digest before activation")
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--replay", action="store_true", help="Capture and replay genuine signed redeliveries")
    parser.add_argument("--review-recovery", action="store_true", help="Lose a real review creation response")
    parser.add_argument("--recovery", action="store_true", help="Lose two permit responses and race withdrawal")
    parser.add_argument("--timed", action="store_true", help="Require the 720-hour permit package")
    parser.add_argument("--expiry-clock", type=Path, metavar="LIBFAKETIME",
                        help="Advance only the disposable owners' PostgreSQL clock after a timed filing")
    parser.add_argument("--delayed-wake", action="store_true",
                        help="Record a timely decision during an outage and resume after the owner deadline")
    parser.add_argument("--recover-overdue", action="store_true",
                        help="Keep Flow offline past the monitoring margin and require operator recovery")
    arguments = parser.parse_args()
    if arguments.recover_overdue and not arguments.expiry_clock:
        parser.error("recover-overdue requires expiry-clock")
    if arguments.delayed_wake and not arguments.expiry_clock:
        parser.error("delayed-wake requires expiry-clock")
    if arguments.review_recovery and (arguments.variant not in ("permits", "documents")
                                      or arguments.recovery or arguments.expiry_clock):
        parser.error("review-recovery requires permits or documents without other faults")
    if arguments.expiry_clock and not arguments.timed:
        parser.error("expiry-clock requires timed")
    if arguments.timed and (arguments.variant != "permits" or arguments.recovery):
        parser.error("timed requires permits without recovery")
    if arguments.recovery and arguments.variant != "permits":
        parser.error("recovery requires permits")
    if arguments.replay and arguments.variant not in ("move", "submission"):
        parser.error("replay requires move or submission")
    arguments.flow_bin_dir = arguments.flow_bin_dir or arguments.bin_dir
    exercise(arguments)
