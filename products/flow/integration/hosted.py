# SPDX-License-Identifier: Apache-2.0
"""Drive native BReg hooks through a fresh, disposable Flow installation."""

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import uuid
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

import licensing
import move
import submission
from admission import check_admission, check_single_run, replay_event
from projects import read, write
from receiver import receiver, wait_for
from services import database, exchange, launch, STACK

PERMIT = "sha256:002003abb3a3382bbc8c8e9f96e0eba5f3260b90da1eec6f69c60220967a680f"
TIMED = "sha256:dca4e580195ad0a5d774626e1f52fdb5f6b93ab0bc130d27006f1b8727535ad4"
TIMED_OFFICES = "sha256:45a4e9fb5186b739a286246c16b987e7c76e2102e19a0c2cf28fa385fae8bca4"
PINS = {
    "breg.events": "sha256:e66b3a25253d84c4ab6dfe379966b45eaa3b670b991382310e3fa1fc76ef79fe",
    "casework.municipal": "sha256:ed8c6338e920ebe63bebc6ca297d27f8ead61894c6870d68f75f4d19565c754a",
}
POLICY = dict(id="street_event", version="1",
              digest="sha256:3067e92c531d802f720cc874a8e503bb8db7f2ec2f2f14ea6f135a7c2979cfd8")
PROJECTS = {
    **{name: "examples/" + name for name in licensing.PROJECTS},
    "submission": "installed/conditional-submission",
    "move": "examples/notify",
    "move-pair": "examples/notify-pair",
    "inventory": "examples/inventory",
    "stocktaking": "examples/stocktaking",
    "proposal-enquiry": "examples/proposal-enquiry",
    "permits": "examples/permit",
    "offices": "examples/permit-resources",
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
    if variant == "offices":
        return "request", hook_binding("permits", run)[1]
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


def operator(*, documents=False, recovery=False, reconcile=False, cancel=False, wake=False,
             audience="registry-flow", issuer=ISSUER):
    key = ec.generate_private_key(ec.SECP256R1())
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    public.update(kid="operator-key", use="sig", alg="ES256")
    now = int(time.time())
    claims = dict(iss=issuer, aud=audience, sub="supervisor", client_id="supervisor",
                  scope="flow:inspect", iat=now, exp=now+900, jti=str(uuid.uuid4()), registry_actor_kind="service")
    token = jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": "operator-key"})
    # Give only the explicit results probe access to terminal outputs.
    claims.update(scope="flow:inspect flow:result", jti=str(uuid.uuid4()))
    reader = jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": "operator-key"})
    tokens = dict(JWKS=json.dumps(dict(keys=[public])), OPERATOR=token, RESULT_READER=reader)
    if cancel:
        claims.update(scope="flow:inspect flow:cancel", jti=str(uuid.uuid4()))
        tokens["CANCELLER"] = jwt.encode(claims, key, algorithm="ES256",
                                        headers={"typ": "at+jwt", "kid": "operator-key"})
    if wake:
        claims.update(scope="flow:wake", jti=str(uuid.uuid4()))
        tokens["WAKER"] = jwt.encode(claims, key, algorithm="ES256",
                                    headers={"typ": "at+jwt", "kid": "operator-key"})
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
    result = subprocess.run(command, capture_output=True, env=env, timeout=timeout, check=False)
    if denied:
        assert result.returncode > 0
        return None
    if result.returncode:
        raise RuntimeError(f"{Path(command[0]).name} exited {result.returncode}: {last_words(result.stderr)}")
    return json.loads(result.stdout)


def last_words(output):
    """The end of what a program said. The programs name files and settings, never a secret."""
    return output[-2000:].decode(errors="replace").strip()


@contextmanager
def serving(command, env, origin, probe="/v1/capabilities", *, action=("serve",), prior=None):
    serve = [*action] if prior is None else [*action, "--prior", prior]
    said = tempfile.TemporaryFile()
    process = subprocess.Popen(command + serve, env=env, stdout=subprocess.DEVNULL, stderr=said)
    try:
        def ready():
            if process.poll() is not None:
                said.seek(0)
                raise RuntimeError(f"{Path(command[0]).name} exited during startup: {last_words(said.read())}")
            try:
                exchange(origin, probe, expected=(200,) if probe in ("/ready", "/readyz") else (401,))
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
        said.close()


def role(**profiles):
    return dict(actorKind="service", accessProfiles=profiles)


def grant(profile, service_role, token_env_name):
    if not re.fullmatch(r"[A-Z_][A-Z_0-9]*", token_env_name):
        raise ValueError("expected the environment name for the test token")
    return dict(profile=profile, role=service_role, tokenRef="secret:env/" + token_env_name,
                attemptTimeoutMilliseconds=5000)


def installation(variant, service, project, env, recipient_port, *, timed=False):
    hook = None
    roles = {"flow-operator": role(flow=["inspect"])}
    providers = {}
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", secretProviders=dict(environment={}),
                  providers=providers, hooks={})
    if variant != "documents":
        trigger, hook = (licensing.hook_binding(variant, service) if variant in licensing.PROJECTS
                         else hook_binding("move" if variant == "move-pair" else variant, service.run))
        config["hooks"][trigger] = hook
        name = "change-notices" if variant in ("move", "move-pair") else "submissions"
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
        if variant == "offices":
            from catalogue import PINS as resources
            if digest != "sha256:" + resources[identity]:
                raise ValueError("unexpected office provider export")
        ref = alias.upper() + "_EXPORT"
        if variant == "renewal":
            ref = {"breg.licensing": "REGISTER_EXPORT", "casework.licensing": "OFFICES_EXPORT"}[identity]
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest=digest, **options)

    if variant in licensing.PROJECTS:
        config["capabilityVersion"] = 2
        config["workLimits"] = dict(rows=100, predicates=1000, tables=4, bytes=1048576)
        roles[licensing.office.WORKER] = licensing.configure(variant, service, env, provider, grant, role)
    elif variant == "submission":
        provider("source", "breg.conditional-documents")
    elif variant == "move-pair":
        config["capabilityVersion"] = 2
        provider("source", "breg.residents")
        for destination, operation in (("library", "advise"), ("transit", "forward")):
            pin = grant(operation, "address-notifier", destination.upper()+"_TOKEN")
            pin["variants"] = [dict(settings={}, notification={})]
            provider(destination, "partner."+destination,
                     endpoint=env[destination.upper()+"_ORIGIN"], audience="urn:example:"+destination,
                     operations={operation: pin})
        roles["address-notifier"] = role(partner=["advise", "forward"])
    elif variant == "move":
        provider("source", "breg.residents")
        provider("receiver", "partner.local_office", endpoint=f"http://127.0.0.1:{recipient_port}",
                 audience="urn:example:office",
                 operations={"notify": grant("notify", "address-notifier", "NOTIFY_TOKEN")})
        roles["address-notifier"] = role(partner=["notify"])
    elif variant in ("permits", "offices"):
        cross = variant == "offices"
        dev = read(service.source / "dev.yaml")
        for person, ref in [("read-worker", "READ_TOKEN"), ("issue-worker", "ISSUE_TOKEN"),
                            ("permit-worker", "OFFICE_TOKEN")]:
            env[ref] = service.token(person)["Authorization"].split(" ", 1)[1]
        profile = "permit_review_attendance" if cross else "permit_review"
        provider("register", "breg.events", endpoint=service.origins["breg"],
                 audience=dev["audiences"]["breg"], operations={
                    "read": grant(profile, "permit-worker", "READ_TOKEN"),
                    "action": grant("permit_issuer", "permit-worker", "ISSUE_TOKEN")})
        operations = ("review", "ask") if cross else ("review",)
        provider("offices", "casework.municipal", endpoint=service.origins["casework"],
                 audience=dev["audiences"]["casework"],
                 operations={op: grant("producer", "permit-worker", "OFFICE_TOKEN") for op in operations})
        roles["permit-worker"] = role(breg=[profile, "permit_issuer"], casework=["producer"])
        config["permit"] = dict(producerId="registry", source="events", recordType="application",
                                recordRoute="applications", policy=POLICY, initiatorIssuer=dev["issuer"],
                                initiatorClaim="sub")
        if cross:
            from office_runs import ANSWERS, REVIEW
            roles["permit-worker"]["accessProfiles"]["breg"].append("permit_readback")
            config["permit"].update(policy=REVIEW, answers=ANSWERS)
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


@contextmanager
def owner_observer(service, product):
    """Read only this disposable owner's database through the local TLS cluster."""
    assert product in ("breg", "casework")
    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    address = urlsplit((state / (product + "-runtime-url")).read_text())
    assert address.hostname == "127.0.0.1" and service.run in address.path
    if product == "casework":
        admin = urlsplit(service.env["RSTACK_DEV_DATABASE_URL"])
        assert address.hostname == admin.hostname and address.port == admin.port
        assert address.path.endswith("_casework")
    with psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=address.path[1:],
                         sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        yield db


def register_observer(service):
    return owner_observer(service, "breg")


def delivery_summary(rows):
    for state, attempt, reason in rows:
        assert state in ("pending", "leased", "delivered"), (state, reason)
        if state == "delivered":
            assert attempt >= 1 and reason is None
    if rows and all(state == "delivered" for state, _, _ in rows):
        return len(rows), sum(attempt for _, attempt, _ in rows)
    return None


def check_delivery(service):
    with register_observer(service) as db:
        def settled():
            return delivery_summary(db.execute(
                "SELECT state, attempt, dead_letter_reason "
                "FROM registry_internal.registry_webhook_delivery_state").fetchall())
        count, attempts = wait_for(settled, 45)
        print("BReg delivery confirmed", count, "events in", attempts, "attempts", flush=True)


def committed_record(service, event_type, index):
    # BReg deliberately pseudonymises the subject. Use only its committed reference.
    with register_observer(service) as db:
        rows = db.execute(
            "SELECT event_id, record_reference, record_revision FROM registry_internal.registry_outbox "
            "WHERE event_type = %s ORDER BY created_at", (event_type,)).fetchall()
    assert len(rows) == index + 1
    event, reference, revision = rows[index]
    return str(event), reference, revision


def compare_target(root, project, binaries, env, config, command, digest):
    """Compare an offline prediction with the same installed grants before any filing."""
    catalogue = [binaries / "flow-host", "--posture", "development", "--installation"]
    service = ["catalogue", "--service", root / "service.yaml", "--for-check"]
    target = root / "target.json"
    revision = run(catalogue + [root / "installation.yaml", *service, target], env)
    check = [binaries / "flow", "check", project, "--format", "json", "--target"]
    # No tokens or operator configuration cross to the offline command.
    report = run(check + [target], {})
    result = report["target"]
    assert report["digest"] == digest and report["projectStatus"] == "valid"
    assert result["status"] == "match" and result["liveChecks"] and not result["findings"]
    assert revision == {key: result[key] for key in ("build", "installationRevision")}
    # Withhold the register write while retaining the read. The previous
    # snapshot still matches, but cannot enable planning on this installation.
    path = root / "without-action.yaml"
    missing = json.loads(json.dumps(config))
    register = next(p for p in missing["providers"].values() if "action" in p.get("operations", {}))
    del register["operations"]["action"]
    write(path, missing)
    other = root / "other.json"
    run(catalogue + [path, *service, other], env)
    failed = subprocess.run(check + [other], env={}, capture_output=True, timeout=60, check=False)
    assert failed.returncode == 1 and not failed.stderr
    mismatch = json.loads(failed.stdout)
    assert mismatch["projectStatus"] == "valid" and mismatch["target"]["status"] == "mismatch"
    assert any(f["requirement"] == "operation" and f["status"] == "mismatch"
               for f in mismatch["target"]["findings"])
    run(command[:-1] + [path, "plan"], env, denied=True)
    assert run(check + [target], {})["target"] == result
    print("Offline target and host plan agree on missing action. Original target",
          hashlib.sha256(target.read_bytes()).hexdigest(), flush=True)


def check_renewal_plan(plan, config, digest, names, route):
    """Compare the installed grants and exports with the exact operator-approved package."""
    assert plan["packageDigest"] == digest and "permit" not in config
    assert plan["eventTriggers"] == [names.trigger] and set(plan["processes"]) == {names.trigger}
    selections = {route.read: (names.register, "read", "licensing_read"),
                  route.review: (names.office, "review", "licensing_producer"),
                  route.action: (names.register, "action", "licensing_write")}
    assert sorted(plan["operations"]) == sorted(a + "." + op for a, op, _ in selections.values())
    steps = plan["processes"][names.trigger]["steps"]
    assert steps.keys() == selections.keys()
    for step, (alias, operation, profile) in selections.items():
        actual = steps[step]
        assert actual["operation"] == alias + "." + operation
        assert actual["profile"] == profile and actual["serviceRole"] == licensing.office.WORKER
        assert actual["providerDigest"] == config["providers"][alias]["expectedDigest"]
        assert actual["native"]["project"] == "licensing"


def check_renewal_effects(rows, route, event, record, proposed, result):
    approved = result["status"] == "approved"
    expected = {route.read, route.review}
    if approved:
        expected.add(route.action)
    assert len(rows) == len(expected) and {r[0] for r in rows} == expected
    application = None
    for step, phase, producer, values, evidence, attempts in rows:
        assert phase == "confirmed" and all(producer[k] == v for k, v in event.items())
        if step == route.read:
            assert attempts == 1 and values == dict(recordId=record, revision=2)
            assert evidence["recordId"] == record and evidence["revision"] == 2
            assert evidence.get("submission", {}).get("firstSubmittedAt")
            filed_at = datetime.fromisoformat(evidence["submission"]["firstSubmittedAt"])
            assert filed_at.tzinfo is not None
        elif step == route.review:
            assert evidence["result"] == result
        else:
            assert values["approval"] == result["resultId"] and values["newExpiry"] == proposed
            assert evidence["action"] == "renew_licence"
            assert evidence["results"] == dict(licence=dict(recordType="licence", recordId=record, revision=3))
            application = evidence["applicationId"]
            assert application
    return application, filed_at


def observe_renewal(service, db, names, route, run_id, event, reference, source, record, proposed, result, source_record):
    """Count actual owner rows and match the registered write to Flow's protected receipt."""
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as ledger:
        assert ledger.pgconn.ssl_in_use
        # A v2 effect's storage key identifies the occurrence. Its checked call retains the local step.
        rows = ledger.execute(
            "SELECT request #>> '{call,step}', phase, request #> '{protected,producer}', "
            "request #> '{call,values}', evidence, attempts FROM registry_flow.flow_effects "
            "WHERE run_id=%s", (run_id,)).fetchall()
    event = dict(eventId=event, reference=reference, revision=2, source=source,
                 eventType="renewal_filed", objectType="licence")
    application, filed_at = check_renewal_effects(rows, route, event, record, proposed, result)
    assert source_record["recordId"] == record and int(source_record["revisionId"]) == 2
    filing = source_record["domainData"]
    assert datetime.fromisoformat(filing["firstSubmittedAt"]) == filed_at
    assert filing["submitterSubject"] == read(service.source / "dev.yaml")["people"]["clerk"]["subject"]
    with owner_observer(service, "casework") as office:
        assert office.execute(
            "SELECT r.request_id::text, r.policy_id, r.subject_version, r.work_procedure, r.work_step, "
            "r.lifecycle, t.state, r.first_submitted_at, r.initiator_issuer, r.initiator_subject "
            "FROM casework_review_requests r LEFT JOIN casework_review_tasks t "
            "USING(request_id) WHERE r.subject_id=%s", (record,)).fetchall() == [
                (result["requestId"], "licence_renewal", "2", names.trigger, route.review, result["status"],
                 "decided", filed_at, filing["submitterIssuer"], filing["submitterSubject"])]
    with register_observer(service) as registry:
        assert registry.execute(
            "SELECT a.application_id::text, r.target_record_revision, r.mutation_kind, a.result_count "
            "FROM registry_internal.registry_immediate_action_results r "
            "JOIN registry_internal.registry_immediate_action_applications a USING(key_reference, action_id) "
            "WHERE r.action_id='renew_licence' AND r.target_record_id=%s", (record,)).fetchall() == (
                [(application, 3, "patch", 1)] if application else [])
        assert not registry.execute(
            "SELECT 1 FROM registry_internal.registry_immediate_action_applications "
            "WHERE action_id NOT IN ('create_licence','file_renewal','renew_licence')").fetchone()
    print("Filing time and initiator match at all three products. No permit action.", flush=True)
    print("Renewal observations", "reads=1", "decisions=1", f"applications={int(bool(application))}", flush=True)


def correct_list(host, corrected, root):
    """Activate a corrected list for one open run, retaining the earlier installation."""
    path = root / "corrected.yaml"
    write(path, corrected)
    joined = Host(host.origin, host.command[:-1] + [path, "--prior-installation", host.command[-1]],
                  host.env, host.hook)
    prior = root / "runtime.yaml"
    plan = joined.cli("plan", "--prior", prior)
    assert len(plan["inventory"]["open"]) == 1 and not plan.get("openRunConflict")
    assert "recipientsWithoutSignInIssuer" not in plan
    joined.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor", "--prior", prior)
    print("Activated the corrected list beside the earlier installation", flush=True)
    return serving(joined.command, joined.env, joined.origin, prior=prior)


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

    def reconcile(self, admission):
        headers = {"Authorization": "Bearer " + self.env["RECONCILER"]}
        command = dict(action="reconcile", commandId=str(uuid.uuid4()), reasonCode="incident",
                       expectedRevision=self.status(admission)["revision"])
        result = exchange(self.origin, admission["statusLink"] + "/commands", headers, method="POST", body=command)[1]
        assert result["run"] == admission["run"] and result["reason"] == "reconciling"

    def completed(self, admission, outcome, reference, *, terminal="completed"):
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
    event_id = record = None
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
    terminal = host.completed(admission, outcome, reference)
    if replay:
        replay_event(service, host, reference, admission, terminal)
    if variant == "move":
        assert event_id and record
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


def notify_pair(host, service, box):
    for name in ("library", "transit"):
        (box / name / "lose-next-response").touch()
    record, revision, _, _ = move.change(service)
    event, reference, committed_revision = committed_record(service, host.hook["eventType"], 0)
    assert revision == committed_revision
    admission = host.admitted(reference)
    host.completed(admission, "acknowledged", reference)
    keys = set()
    for name in ("library", "transit"):
        root = box / name
        assert not (root / "lose-next-response").exists()
        with closing(sqlite3.connect(root / "inbox.db")) as db:
            rows = db.execute("SELECT event, record, operation, acknowledgement FROM notifications").fetchall()
            check_recipient(rows, event, record)
            key, ack = rows[0][2:]
            attempts = db.execute("SELECT method, operation FROM attempts").fetchall()
            assert attempts.count(("POST", key)) == 1
            assert ("GET", key) in attempts and all(k == key for _, k in attempts)
        assert uuid.UUID(ack).int > 0 and key not in keys
        keys.add(key)
        address = host.env[name.upper()+"_ORIGIN"]
        headers = {"Authorization": "Bearer " + host.env[name.upper()+"_TOKEN"]}
        response = exchange(address, "/v1/notifications/"+key, headers)[1]
        assert response == dict(eventRef=event, record=record, acknowledgement=ack)
        if name == "transit":
            # A different operation key cannot create a second notification for this event.
            exchange(address, "/v1/notifications", dict(headers, **{"Idempotency-Key": "changed"}),
                     method="POST", body=dict(eventRef=event, record=record), expected=(409,))
        print("Recovered", name, "one send, one acknowledged event", flush=True)


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    variant = args.variant
    if variant == "proposal-enquiry":
        from proposal_runs import exercise as ask
        return ask(args)
    if variant == "stocktaking":
        from register_runs import exercise_stocktaking
        return exercise_stocktaking(args)
    if variant == "inventory":
        from register_runs import exercise_inventory
        return exercise_inventory(args)
    with tempfile.TemporaryDirectory(prefix="flow-host-") as base, ExitStack() as stack:
        root = Path(base)
        renewal = observe = names = None
        if variant == "renewal" and args.candidate:
            aliases = getattr(args, "renewal_bindings", None)
            names = stack.enter_context(licensing.renewal_bindings(*(aliases or ())))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        origin = "http://" + address
        pg, box = root / "database", root / "recipient"
        pg.mkdir(mode=0o700)
        box.mkdir(mode=0o700)
        db = stack.enter_context(database(pg, args.postgres_bin_dir))
        clock = (args.expiry_clock, root / "owner-clock") if args.expiry_clock else None
        fixture = "move" if variant == "move-pair" else variant
        if args.newer_filing:
            fixture = "amended-renewal"
        if args.different_enquiry:
            fixture = "different-enquiry"
        service = stack.enter_context(launch(fixture, args.bin_dir, args.postgres_bin_dir, test_clock=clock,
                                             hook_origin=None if args.replay else origin, candidate=args.candidate))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(operator(documents=variant == "documents", recovery=args.recovery,
                            reconcile=args.recover_overdue),
                   DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        port = None
        if variant == "move-pair":
            for name in ("library", "transit"):
                (box / name).mkdir(mode=0o700)
                token = secrets.token_hex(32)
                env[name.upper()+"_TOKEN"] = token
                port = stack.enter_context(receiver(box / name, token, 86400))
                env[name.upper()+"_ORIGIN"] = f"http://127.0.0.1:{port}"
        if variant == "move":
            env["NOTIFY_TOKEN"] = secrets.token_hex(32)
            port = stack.enter_context(receiver(box, env["NOTIFY_TOKEN"], 86400))
            env["RECIPIENT_ORIGIN"] = f"http://127.0.0.1:{port}"
        project = STACK / "products/flow" / ("examples/permit-timed" if args.timed else PROJECTS[variant])
        if args.different_enquiry:
            import enquiry_variation
            project = enquiry_variation.sources(root, project)
        if variant in licensing.PROJECTS:
            project = licensing.authored(root, project, service, args.flow_bin_dir / "flow", args.candidate)
        if variant == "offices":
            from office_runs import office_project
            project = office_project(root, project)
        report = run([args.flow_bin_dir / "flow", "build", project, "--output", root / "package",
                      "--format", "json"], env)
        assert report["ok"]
        digest = report["digest"]
        if args.expected_digest and args.expected_digest != digest:
            raise ValueError("expected package digest did not match")
        if variant == "permits":
            permit_digest(digest, timed=args.timed)
        elif variant == "offices":
            from office_runs import PACKAGE
            if digest != PACKAGE:
                raise ValueError("unexpected office package")
        elif variant == "documents":
            from certificate_runs import PACKAGE
            if digest != PACKAGE:
                raise ValueError("unexpected certificate package")
        ends = None
        if args.candidate and variant in ("enquiry", "renewal"):
            checked = licensing.report(args.flow_bin_dir / "flow", "test", project)
            if checked["digest"] != digest:
                raise ValueError("Tested package differs from the approved candidate")
            if names:
                verified = licensing.report(args.flow_bin_dir / "flow", "verify", root / "package", "--digest", digest)
                assert verified["digest"] == digest
                renewal = licensing.renewal_route(checked["plan"])
                observe = partial(observe_renewal, service, db, names, renewal)
            else:
                ends = licensing.enquiry_ends(checked["plan"])
        print("Package", digest, flush=True)
        if variant == "documents":
            from verifier import verified_store
            verdicts = stack.enter_context(verified_store(service, root))
        config, roles, hook = installation(variant, service, project, env, port, timed=args.timed)
        settings = runtime(root, digest, address)
        if args.different_enquiry:
            enquiry_variation.configure(config)
            report = run([args.flow_bin_dir / "flow", "test", project, "--format", "json"], env)
            assert report["ok"]
        if args.newer_filing:
            import filing_order
            from permit_loss import lose_replies
            delay = filing_order.Delay()
            proxy = stack.enter_context(lose_replies(service, review_ack=True, review_delay=delay))
            config["providers"]["offices"]["endpoint"] = proxy[0]
        elif args.review_recovery:
            from permit_loss import lose_replies
            cancellations = [] if variant == "permits" else None
            loss = stack.enter_context(lose_replies(service, review_ack=True, cancellations=cancellations))
            config["providers"][names.office if names else "offices"]["endpoint"] = loss[0]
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
        if names:
            ref = config["providers"][names.register]["contractRef"].removeprefix("secret:env/")
        host.cli("capabilities")
        run(command + ["capabilities"], {**env, ref: env[ref] + " "}, denied=True)
        if variant == "offices":
            pins = config["permit"]["answers"]
            for wrong in (dict(places=pins["places"]),
                          dict(places=pins["fire"], fire=pins["places"])):
                invalid = root / "invalid.yaml"
                write(invalid, dict(config, permit=dict(config["permit"], answers=wrong)))
                run(command[:-1] + [invalid, "capabilities"], env, denied=True)
        host.cli("migrate")
        if variant == "renewal-business":
            licensing.invalid_installations(root, command, env, config)
        if variant in ("permits", "renewal") and not args.timed:
            compare_target(root, project, args.flow_bin_dir, env, config, command, digest)
        plan = host.cli("plan")
        if renewal:
            check_renewal_plan(plan, config, digest, names, renewal)
        print("Operations", json.dumps(plan["operations"]), flush=True)
        print("Plan", plan["planDigest"], flush=True)
        host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        if not clock:
            workers = stack.enter_context(ExitStack())

            def restart():
                workers.close()
                workers.enter_context(serving(command, env, origin))

            restart()
        if clock:
            from permit_expiry import exercise_expiry
            exercise_expiry(host, service, committed_record, POLICY,
                            lambda: serving(command, env, origin), clock[1], delayed_wake=args.delayed_wake,
                            margin=settings["maximumDelaySeconds"] if args.recover_overdue else None)
        elif args.review_recovery and variant == "permits":
            from permit_loss import exercise_review_loss
            exercise_review_loss(host, service, loss, committed_record, POLICY,
                                 timed=args.timed, cancellations=cancellations)
        elif args.recovery:
            from permit_loss import exercise_loss
            exercise_loss(host, service, db, loss, committed_record, POLICY)
        elif variant == "enquiry" and args.replay:
            import enquiry_replay
            enquiry_replay.exercise(root, project, args.flow_bin_dir, host, service, workers, serving, run)
        elif args.newer_filing:
            policy = licensing.policies(service.source, service.bin_dir)["licence_renewal"]
            filing_order.exercise(host, service, committed_record, delay, policy)
        elif variant in licensing.PROJECTS:
            licensing.exercise(variant, host, service, committed_record, different=args.different_enquiry, ends=ends,
                               renewal=renewal, observe=observe,
                               recovery=loss if args.review_recovery else None,
                               restart=restart if args.review_recovery else None)
        elif variant == "permits":
            from permit_runs import exercise_permits
            exercise_permits(host, service, committed_record, POLICY, timed=args.timed)
        elif variant == "offices":
            from office_runs import exercise_offices
            exercise_offices(host, service, db, committed_record,
                             recovery=loss if args.review_recovery else None)
        elif variant == "documents":
            from certificate_runs import exercise_documents
            exercise_documents(host, service, ISSUER, verdicts,
                               recovery=(loss, db) if args.review_recovery else None)
        elif variant == "move-pair":
            notify_pair(host, service, box)
        elif variant in ("submission", "move"):
            notify_or_submit(variant, host, service, box, args.replay)
        if variant != "documents":
            check_delivery(service)
    print("Flow, owners and database teardown passed")
    return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=sorted(PROJECTS))
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--candidate", type=Path,
                        help="Use the supplied owners, mappings and project for the local licensing check")
    parser.add_argument("--expected-digest", help="Require the checked package digest before activation")
    parser.add_argument("--renewal-bindings", nargs=3, metavar=("REGISTER", "OFFICE", "HOOK"),
                        help="Set the operator-approved BReg and Casework aliases and renewal process ID")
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
    parser.add_argument("--newer-filing", action="store_true", help="Hold an older filing after its read")
    parser.add_argument("--different-enquiry", action="store_true", help="Change alias, operation, field and office results")
    arguments = parser.parse_args()
    if arguments.renewal_bindings and (arguments.variant != "renewal" or not arguments.candidate):
        parser.error("renewal-bindings requires a renewal --candidate")
    if arguments.different_enquiry and (arguments.variant != "enquiry" or arguments.review_recovery or arguments.candidate):
        parser.error("different-enquiry requires the regular enquiry starting project")
    if arguments.newer_filing and (arguments.variant != "renewal" or arguments.review_recovery or arguments.candidate):
        parser.error("newer-filing requires the regular renewal service")
    if arguments.candidate and (arguments.variant not in licensing.PROJECTS or not arguments.expected_digest):
        parser.error("candidate requires a licensing journey and its independently reviewed --expected-digest")
    if arguments.recover_overdue and not arguments.expiry_clock:
        parser.error("recover-overdue requires expiry-clock")
    if arguments.delayed_wake and not arguments.expiry_clock:
        parser.error("delayed-wake requires expiry-clock")
    if arguments.review_recovery and (arguments.variant not in ("permits", "offices", "documents", *licensing.PROJECTS)
                                      or arguments.recovery or arguments.expiry_clock):
        parser.error("review-recovery requires permits, offices, documents or a licensing service without other faults")
    if arguments.expiry_clock and not arguments.timed:
        parser.error("expiry-clock requires timed")
    if arguments.timed and (arguments.variant != "permits" or arguments.recovery):
        parser.error("timed requires permits without recovery")
    if arguments.recovery and arguments.variant not in ("permits","inventory"):
        parser.error("recovery requires permits or inventory")
    if arguments.replay and (arguments.variant not in ("move", "submission", "enquiry")
                             or arguments.review_recovery or arguments.different_enquiry or arguments.candidate):
        parser.error("replay requires move, submission or the ordinary enquiry")
    arguments.flow_bin_dir = arguments.flow_bin_dir or arguments.bin_dir
    exercise(arguments)
