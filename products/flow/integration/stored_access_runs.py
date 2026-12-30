# SPDX-License-Identifier: Apache-2.0
"""Store a letter, open it for the person who applied and for a clerk, and take an access back.
Tell the clerk about it, also when the access has ended by then.

The flow has format v1alpha2 and runs in the installed host. Its services sign in at one
issuer and its people at another. A portal starts it with the call context that Session
signs. Every service, credential and person is disposable.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

import delivery_outcomes
import delivery_runs as delivery
import hosted
from delivery import ISSUED, NAME, PHONE, download, message, reject_leaks
from owner_http import digest, owner_route
from projects import read, write
from receiver import wait_for
from services import database, exchange
from verifier import verified_store

PROCESS, NOTICE = "membership_permit", "membership_notice"
FORMAT = "id.registrystack.org/formats/flow/{}/v1alpha2"
RENDER = dict(documentType="summary", version="1", locale="en")
STORE = dict(policy=delivery.PIN, custodian="archive")
ACCESS = dict(policy=delivery.PIN, selector="initiator", expiryHours="1", granteeKind="human")
CLERK_ACCESS = dict(ACCESS, selector="clerk")
TOLD = dict(delivery.READY, selector="clerk")
APPLICANT, CLERK, STRANGER = "starter-staff", "archive-clerk", "other-reader"
FLOW = "urn:example:flow"
SESSION = "https://permits.example.test"
PEOPLE = "https://people.example.test"
ELSEWHERE = "https://elsewhere.example.test"
PORTAL = "people-portal"
CASES = ("case-open", "case-late", "case-dated", "case-elsewhere")
NOTICES = ("notice-ended", "notice-lost", "notice-late", "notice-unchecked", "notice-queued",
           "notice-cut-off")
AGAIN = 20
TOO_OLD = "cannot close a request for ever"
NO_ISSUER = "does not say at which sign-in service"
OPENING = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:{process}"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="{process}" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="intake.request"/></extensionElements></startEvent>
    <sequenceFlow id="a" sourceRef="start" targetRef="compose"/>
    <serviceTask id="compose"><extensionElements><flow:call ref="press.compose" documentType="summary" version="1" locale="en">
      <flow:input name="name" from="start.name"/><flow:input name="issuedAt" from="start.issuedAt"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="b" sourceRef="compose" targetRef="keep"/>
    <serviceTask id="keep"><extensionElements><flow:call ref="custody.archive" policy="membership_letters" custodian="archive">
      <flow:input name="application" from="start.application"/><flow:input name="content" from="compose.content"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="c" sourceRef="keep" targetRef="kept"/>
    <exclusiveGateway id="kept"/>
    <sequenceFlow id="d" sourceRef="kept" targetRef="refused"><conditionExpression xsi:type="bpmn:tFormalExpression">keep.status = "rejected"</conditionExpression></sequenceFlow>
    <endEvent id="refused"/>
"""
INFORM = """    <serviceTask id="inform"><extensionElements><flow:call ref="custody.release" policy="membership_letters" selector="clerk" expiryHours="1" granteeKind="human">
      <flow:input name="application" from="start.application"/>
      <flow:input name="document" from="keep.document"/><flow:input name="version" from="keep.version"/></flow:call></extensionElements></serviceTask>
"""
READY = '<conditionExpression xsi:type="bpmn:tFormalExpression">keep.status = "ready"</conditionExpression>'
PERMIT = """    <sequenceFlow id="e" sourceRef="kept" targetRef="allow">""" + READY + """</sequenceFlow>
    <serviceTask id="allow"><extensionElements><flow:call ref="custody.release" policy="membership_letters" selector="initiator" expiryHours="1" granteeKind="human">
      <flow:input name="application" from="start.application"/>
      <flow:input name="document" from="keep.document"/><flow:input name="version" from="keep.version"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="f" sourceRef="allow" targetRef="inform"/>
""" + INFORM + """    <sequenceFlow id="h" sourceRef="inform" targetRef="objection"/>
    <intermediateCatchEvent id="objection"><timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <sequenceFlow id="g" sourceRef="objection" targetRef="completed"/>
    <endEvent id="completed"/>
  </process>
</definitions>
"""
# The pause leaves time to take the access back before the message leaves.
MESSAGE = """    <sequenceFlow id="e" sourceRef="kept" targetRef="inform">""" + READY + """</sequenceFlow>
""" + INFORM + """    <sequenceFlow id="f" sourceRef="inform" targetRef="pause"/>
    <intermediateCatchEvent id="pause"><timerEventDefinition><timeDuration>PT10S</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <sequenceFlow id="g" sourceRef="pause" targetRef="tell"/>
    <serviceTask id="tell"><extensionElements><flow:call ref="outbox.deliver" sender="mobile" template="ready" version="1" locale="en" evidence="delivered" selector="clerk">
      <flow:input name="application" from="start.application"/><flow:input name="document" from="keep.document"/>
      <flow:source role="permission" step="inform"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="h" sourceRef="tell" targetRef="heard"/>
    <exclusiveGateway id="heard" default="other"/>
    <sequenceFlow id="i" sourceRef="heard" targetRef="told"><conditionExpression xsi:type="bpmn:tFormalExpression">tell.status = "delivered"</conditionExpression></sequenceFlow>
    <endEvent id="told"/>
    <sequenceFlow id="j" sourceRef="heard" targetRef="spared"><conditionExpression xsi:type="bpmn:tFormalExpression">tell.status = "access-ended"</conditionExpression></sequenceFlow>
    <endEvent id="spared"/>
    <sequenceFlow id="other" sourceRef="heard" targetRef="undelivered"/>
    <endEvent id="undelivered"/>
  </process>
</definitions>
"""
MODELS = {PROCESS: OPENING.format(process=PROCESS) + PERMIT, NOTICE: OPENING.format(process=NOTICE) + MESSAGE}


def operations():
    """The contracts as an author writes them, without outputs. Only the message
    says how to recover, so that the test need not wait two minutes for a retry."""
    text = dict(type="string", maximumLength=120, basis="confirmed", nonblankWithoutControls=True)
    reference, instant = (dict(type=kind, basis="confirmed") for kind in ("reference", "instant"))

    def step(activity, settings, origins, **inputs):
        return dict(activity=activity, recipient="membership", purpose="membership",
                    settings=settings, inputs=inputs, origins=origins)

    start = delivery.start
    content = delivery.origin("rendered", "content", "press", "compose", RENDER)
    kept = {key: delivery.origin("archived", key, "custody", "archive", STORE)
            for key in ("document", "version")}
    fields = dict(application=reference, name=text, issuedAt=instant)
    return fields, dict(
        press=dict(compose=[step("render-document", RENDER,
                                 dict(name=start("name"), issuedAt=start("issuedAt")),
                                 name=text, issuedAt=instant)]),
        custody=dict(
            archive=[step("store-document", STORE,
                          dict(application=start("application"), content=content),
                          application=reference, content=reference)],
            release=[step("grant-document-access", settings,
                          dict(kept, application=start("application")),
                          application=reference, document=reference, version=reference)
                     for settings in (ACCESS, CLERK_ACCESS)]),
        outbox=dict(deliver=[dict(
            step("send-message", TOLD, dict(application=start("application"), document=kept["document"]),
                 application=reference, document=reference),
            requires=[delivery.origin("permission", "grant", "custody", "release", CLERK_ACCESS, inputs=kept)],
            recovery=dict(method="lookup", settlement="by-key", protection="business-key", maximumAttempts=10,
                          retryDelaySeconds=2, windowSeconds=3600, evidenceSeconds=86400))]))


class People:
    """A sign-in service for the readers, beside the one of the services, and the
    Session that vouches for them when a portal starts a flow."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.scope = None

    def keys(self):
        public = jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return json.dumps(dict(keys=[dict(public, kid="people", alg="ES256", use="sig")]))

    def sign(self, claims, kind):
        now = int(time.time())
        return jwt.encode(dict(claims, iat=now, exp=now + 60), self.key, algorithm="ES256",
                          headers=dict(kid="people", typ=kind))

    def prepare(self, root, bin_dir, scenario):
        """Admit the portal of this sign-in service to the profile of the readers."""
        source = delivery.owner_projects(root, bin_dir, scenario)
        model = read(source / "documents/documents.yaml")
        policy = model["documentPolicies"][delivery.PIN]
        for name in policy["recipientProfiles"]:
            profile = model["accessProfiles"][name]
            if profile["actorKind"] == "human":
                profile["requesterClients"].append(PORTAL)
                self.scope = " ".join(profile["requiredScopes"])
        write(source / "documents/documents.yaml", model)
        # A message that the gateway turns away waits, and goes again after this time.
        model = read(source / "notifications/notifications.yaml")
        model["senderProfiles"][TOLD["sender"]]["retry"] = dict(
            maximumAttempts=2, initialDelaySeconds=AGAIN, maximumDelaySeconds=AGAIN)
        write(source / "notifications/notifications.yaml", model)
        return source

    def issuers(self, entries, env):
        [(_, main)] = entries.items()
        env["PEOPLE_KEYS"] = self.keys()
        self.audience = main["audience"]
        if PORTAL in (clients := main["allowedClients"]):
            main["allowedClients"] = [client for client in clients if client != PORTAL]
        entries["people"] = dict(issuer=PEOPLE, audience=self.audience, scopeClaim="scope",
                                 allowedClients=[PORTAL],
                                 jwksSource=dict(type="static", documentRef="secret:env/PEOPLE_KEYS"))

    def token(self, subject):
        return self.sign(dict(iss=PEOPLE, aud=self.audience, sub=subject, client_id=PORTAL, azp=PORTAL,
                              scope=self.scope, registry_actor_kind="human"), "at+jwt")

    def context(self, subject, issuer, bearer):
        """What Session signs for a page function that runs as the portal."""
        proof = base64.urlsafe_b64encode(hashlib.sha256(bearer.encode()).digest()).rstrip(b"=").decode()
        return self.sign(dict(
            txn="call-1", jti=str(uuid.uuid4()), sub=subject, aud=SESSION, ath=proof, scope="apply",
            req_wl="permits",
            tctx=dict(audience=FLOW, serviceRole="portal", declarationDigest="sha256:" + "a" * 64),
            rctx=dict(callerKind="person", via="page", signIn="citizen", signInIssuer=issuer,
                      signInExternal=False)), "txntoken+jwt")


def build_project(root):
    fields, owners = operations()
    (root / "processes").mkdir(parents=True)
    for process, model in MODELS.items():
        (root / f"processes/{process}.bpmn").write_text(model)
    connections = dict(intake=delivery.SOURCE)
    exports = {delivery.SOURCE: dict(requests=dict(request=dict(version="1", fields=fields)))}
    for alias, contracts in owners.items():
        connections[alias] = delivery.ROLE[alias][1]
        exports[connections[alias]] = dict(operations=contracts)
    for identity, content in exports.items():
        write(root / f"contracts/providers/{identity}.json",
              dict(apiVersion=FORMAT.format("provider"), kind="FlowProvider", provider=identity,
                   version="1", **content))
    products = {PROCESS: ["press", "custody"], NOTICE: list(owners)}
    write(root / "flow.yaml", dict(
        apiVersion=FORMAT.format("project"), kind="FlowProject",
        project=dict(id=PROCESS, version="1"), connections=connections,
        processes={process: dict(file=f"processes/{process}.bpmn",
                                 callers=dict(machine=dict(roles=[delivery.CLIENT])),
                                 asService=dict(role=delivery.SERVICE, products=products[process]))
                   for process in MODELS}))
    return owners


def clerks(env, **issuer):
    """The operator's list. It names the clerk of each case and never stands in the flow.
    The person who applied stands in no list."""
    row = dict(issuer=hosted.ISSUER, subject=delivery.CLIENT, selector=CLERK_ACCESS["selector"],
               recipient=CLERK, **issuer)
    return delivery.prepare_directory(env, "CLERKS", [
        *({**row, "process": PROCESS, "application": case} for case in CASES),
        *({**row, "process": NOTICE, "application": case, "address": dict(phone=PHONE)} for case in NOTICES)])


def configuration(service, project, env, owners, directory):
    audiences = read(service.source / "dev.yaml")["audiences"]
    package = service.request("document-generation", "/v1/document-types",
                              "document-generation-reader")[1]["bundleHash"]
    custody = dict(policy=delivery.policy_binding(service), custodian="office")
    installed = {"render-document": dict(type="render", packageDigest="sha256:" + package),
                 "store-document": dict(type="store", contentRole="rendered", **custody),
                 "grant-document-access": dict(type="grant", documentRole="archived", **custody),
                 "send-message": dict(type="message", data=dict(document="document"), directory=directory,
                                      transport="sms-reports",
                                      access=dict(custody, grantRole="permission", documentRole="archived",
                                                  expiryHours=int(CLERK_ACCESS["expiryHours"])))}

    def variant(contract):
        chosen = installed[contract["activity"]]
        if contract["settings"] == CLERK_ACCESS:
            chosen = dict(chosen, directory=directory)
        return dict(settings=contract["settings"], delivery=chosen)

    profiles, providers = {}, {}
    for alias, identity in read(project / "flow.yaml")["connections"].items():
        raw = (project / f"contracts/providers/{identity}.json").read_bytes()
        env[alias.upper() + "_EXPORT"] = raw.decode()
        providers[alias] = dict(provider=identity, expectedDigest=digest(raw),
                                contractRef=f"secret:env/{alias.upper()}_EXPORT")
        if alias not in owners:
            continue
        product, _, actor, profile = delivery.ROLE[alias]
        profiles[product] = [profile]
        env[alias.upper() + "_TOKEN"] = service.token(actor)["Authorization"].split(" ", 1)[1]
        providers[alias].update(
            endpoint=service.origins[product], audience=audiences[product],
            operations={name: dict(profile=profile, role=delivery.SERVICE,
                                   tokenRef=f"secret:env/{alias.upper()}_TOKEN",
                                   attemptTimeoutMilliseconds=60000,
                                   variants=[variant(contract) for contract in contracts])
                        for name, contracts in owners[alias].items()})
    roles = {"flow-operator": hosted.role(flow=["inspect"]),
             delivery.CLIENT: hosted.role(flow=["intake"]), delivery.SERVICE: hosted.role(**profiles)}
    return dict(apiVersion=FORMAT.format("installation"), kind="FlowInstallation", capabilityVersion=2,
                secretProviders=dict(environment={}), providers=providers, hooks={}), roles


class Road:
    """The road between Flow and one product. It can lose a request before the
    product sees it, give no answer at all, or stand for an earlier release."""

    def __init__(self, product, carries):
        self.product, self.carries = product, carries
        self.losing, self.closed = threading.Event(), threading.Event()
        self.earlier = False
        self.lost = []
        # What happens as soon as the product has taken a cancel.
        self.cancelled = lambda: None


@contextmanager
def road(service, state):
    origin = state.origin = service.origins[state.product]

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            path = owner_route(self.path)
            if path is None:
                self.send_error(403)
                return
            data = self.rfile.read(int(self.headers.get("Content-Length", "0"))) or None
            skip = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
            target = path.geturl()
            if state.closed.is_set():
                self.send_error(503)
                return
            if state.losing.is_set() and self.command == "POST" and target.endswith(state.carries):
                state.lost.append((target, headers, data))
                self.close_connection = True
                return
            if state.earlier and path.path.endswith("-settlements"):
                target = "/v1/no-such-route"
            status, reply, answered = exchange(origin, target, headers, method=self.command, body=data,
                                               expected=range(200, 600))
            if self.command == "POST" and path.path.endswith("/cancel"):
                state.cancelled()
            if not isinstance(reply, bytes):
                reply = json.dumps(reply).encode()
            self.send_response(status)
            for key, value in answered.items():
                if key.lower() not in skip:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = do_PUT = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as relay:
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        service.origins[state.product] = f"http://127.0.0.1:{relay.server_port}"
        try:
            yield
        finally:
            service.origins[state.product] = origin
            relay.shutdown()
            thread.join(timeout=5)


class Runs:
    def __init__(self, host, service, people):
        self.host, self.service, self.people = host, service, people

    def start(self, case, issuer=PEOPLE, *, process=PROCESS, person=APPLICANT, expected=(202,)):
        body = dict(application=case, name=NAME, issuedAt=ISSUED)
        bearer = self.host.env["INTAKE"]
        headers = {"Authorization": "Bearer " + bearer, "Idempotency-Key": case}
        if person:
            headers["Txn-Token"] = self.people.context(person, issuer, bearer)
        return exchange(self.host.origin, f"/v1/flows/{process}/runs", headers, method="POST",
                        body=body, expected=expected)[1]

    def seen(self, run, field):
        """What the operator sees in this field, for each step that has it."""
        details = self.host.status(run)["occurrences"].get("details", {}).values()
        return [entry[field] for entry in details if field in entry]

    def access(self, run):
        """The accesses that this run gave, by grant."""
        return {access["grant"]: access for access in self.seen(run, "access")}

    def notice(self, case):
        """A run that will tell the clerk, and the access that it announces."""
        run = self.start(case, process=NOTICE, person=None)
        [access] = wait_for(lambda: self.seen(run, "access"), 90)
        return run, access

    def ended(self, run, outcome, state, *times):
        """The run went on by itself, and says what became of the access and when."""
        def poll():
            status = self.host.status(run)
            assert status["state"] not in ("blocked", "failed"), status["reason"]
            return status["state"] == "completed" and status
        assert wait_for(poll, 90)["outcome"] == outcome
        [announced] = self.seen(run, "announcedAccess")
        assert announced.pop("state") == state and set(announced) == set(times), announced

    def given(self, run):
        """The document, and the grants of the applicant and of the clerk."""
        access = wait_for(lambda: len(found := self.access(run)) == 2 and found, 90)
        [document] = {entry["document"] for entry in access.values()}
        view = self.service.request("documents", "/v1/documents/" + document, "documents-reader")[1]
        grants = {grant["grantee"]["subject"]: grant for grant in self.grants(document)}
        assert {grant["id"] for grant in grants.values()} == set(access)
        for subject in (APPLICANT, CLERK):
            assert grants[subject]["state"] == "active"
            assert grants[subject]["grantee"] == dict(issuer=PEOPLE, subject=subject, kind="human")
        return document, view["version"]["id"], grants

    def grants(self, document):
        return self.service.request("documents", f"/v1/documents/{document}/grants",
                                    "documents-reader")[1]["items"]

    def cancel(self, run):
        command = dict(action="cancel", commandId=str(uuid.uuid4()), reasonCode="incident",
                       expectedRevision=self.host.status(run)["revision"])
        headers = {"Authorization": "Bearer " + self.host.env["CANCELLER"]}
        exchange(self.host.origin, f"/v1/runs/{run['run']}/commands", headers, method="POST",
                 body=command, expected=(200, 202))
        wait_for(lambda: self.host.status(run)["state"] == "cancelled", 180)
        reject_leaks(self.host.status(run), NAME, APPLICANT, CLERK)


def read_letter(store, people, subject, document, version, expected=(200,)):
    return exchange(store.origin, f"/v1/documents/{document}/versions/{version}/content",
                    {"Authorization": "Bearer " + people.token(subject)}, expected=expected)[1]


def right_person_only(service, store, people, document, version, content):
    for reader in (APPLICANT, CLERK):
        assert read_letter(store, people, reader, document, version) == content
    read_letter(store, people, STRANGER, document, version, expected=(404,))
    # The same name at the sign-in service of the services is somebody else.
    download(service, document, version, "documents-staff", expected=(404,))


def take_back(service, grant):
    """The command of the operate page, sent by the custodian of the document."""
    for _ in range(2):
        view = service.request("documents", "/v1/document-grants/" + grant, "documents-reader",
                               method="DELETE")[1]
        assert view["state"] == "revoked"


def refused_plan(host, *sentences):
    result = subprocess.run(host.command + ["plan"], capture_output=True, env=host.env, timeout=90,
                            check=False)
    said = (result.stdout + result.stderr).decode()
    assert result.returncode > 0 and all(sentence in said for sentence in sentences), said
    reject_leaks(said.encode(), host.env["CUSTODY_TOKEN"], CLERK)


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with TemporaryDirectory(prefix="stored-access-") as private, ExitStack() as stack:
        root = Path(private)
        owners = build_project(root / "flow")
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        people = People()
        service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir,
                                                      prepare=people.prepare))
        stack.enter_context(verified_store(service, root, expected="Membership",
                                           issuers=people.issuers))
        store = service.documents
        phones = stack.enter_context(delivery_outcomes.provision(service, root, "delivered"))
        letter = delivery.reference_pdf(service, delivery.SUMMARY)
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True, cancel=True, audience=FLOW),
                   SESSION_KEYS=people.keys(), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        report = hosted.run([args.flow_bin_dir / "flow", "build", root / "flow",
                             "--output", root / "package", "--format", "json"], env)
        assert report["ok"]
        state, post = Road("documents", "/grants"), Road("notifications", "/v1/messages")
        with road(service, state), road(service, post):
            config, roles = configuration(service, root / "flow", env, owners, clerks(env))
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                address = f"127.0.0.1:{sock.getsockname()[1]}"
            runtime = hosted.runtime(root, report["digest"], address)
            runtime["clients"]["supervisor"]["scopes"]["flow:cancel"] = "cancel"
            runtime["authentication"].update(audience=FLOW, callContext=dict(
                trustDomain=SESSION,
                jwksSource=dict(type="static", documentRef="secret:env/SESSION_KEYS")))
            runtime["clients"][delivery.CLIENT] = dict(role=delivery.CLIENT, mayNamePerson=True, scopes={
                "flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
            write(root / "runtime.yaml", runtime)
            installation = root / "installation.yaml"
            write(installation, config)
            write(root / "service.yaml", dict(
                apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                kind="RStackService", roles=roles))
            command = [args.flow_bin_dir / "flow-host", "--posture", "development",
                       "--runtime", root / "runtime.yaml", "--installation", installation]
            host = hosted.Host("http://" + address, command, env, None)
            host.cli("migrate")
            refused_plan(host, NO_ISSUER, "Add recipientIssuer")
            print("A list that does not say where a reader signs in is refused", flush=True)
            config, _ = configuration(service, root / "flow", env, owners,
                                      clerks(env, recipientIssuer=PEOPLE))
            write(installation, config)
            state.earlier = True
            refused_plan(host, TOO_OLD, "Install the Document Store")
            state.earlier = False
            print("An earlier document store is refused before activation", flush=True)
            plan = host.cli("plan")
            host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
            with hosted.serving(command, env, host.origin):
                # The road changes only what Flow sends. The people, the custodian
                # and the gateway ask the products themselves.
                for way in (state, post):
                    service.origins[way.product] = way.origin
                runs = Runs(host, service, people)
                journeys(runs, store, state, people, letter)
                notices(runs, state, post, phones)


def ledger(service, store):
    return psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=store.database,
                           sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"])


def journeys(runs, store, state, people, letter):
    service = runs.service
    refused = runs.start("case-nobody", person=None, expected=(403,))
    assert refused["code"] == "flow.start.person-required", refused["code"]
    print("A service that names nobody cannot start this flow", flush=True)

    run = runs.start("case-open")
    document, version, grants = runs.given(run)
    grant = grants[APPLICANT]
    right_person_only(service, store, people, document, version, letter)
    print("The applicant and the clerk open the letter. Another person, and the same name at "
          "another sign-in service, do not", flush=True)

    unknown = runs.start("case-elsewhere", ELSEWHERE)
    stopped = wait_for(lambda: (now := runs.host.status(unknown))["reason"] and now, 90)
    assert stopped["reason"] == "recipient-issuer-unknown", stopped["reason"]
    assert runs.access(unknown) == {}
    with ledger(service, store) as db:
        count = db.execute("SELECT count(*) FROM documents_grants WHERE grantee_issuer = %s",
                           (ELSEWHERE,)).fetchone()[0]
    assert count == 0
    print("A sign-in service that the store does not accept stops the step without access", flush=True)

    runs.cancel(run)
    assert runs.access(run)[grant["id"]] == dict(document=document, grant=grant["id"],
                                                 expiry=grant["expiresAt"])
    right_person_only(service, store, people, document, version, letter)
    take_back(service, grant["id"])
    read_letter(store, people, APPLICANT, document, version, expected=(404,))
    assert read_letter(store, people, CLERK, document, version) == letter
    print("A cancel leaves the access. The operator takes it back", flush=True)

    state.losing.set()
    late = runs.start("case-late")
    wait_for(lambda: state.lost, 90)
    runs.cancel(late)
    assert runs.access(late) == {}
    for path, headers, body in state.lost:
        reply = exchange(store.origin, path, headers, method="POST", body=body,
                         expected=range(400, 500))[1]
        assert reply["code"] == "idempotency.expired", reply["code"]
        assert runs.grants(path.split("/")[3]) == []
    state.losing.clear()
    print("A request that arrives after the cancel gives no access", flush=True)

    dated = runs.start("case-dated")
    document, version, grants = runs.given(dated)
    grant = grants[APPLICANT]
    right_person_only(service, store, people, document, version, letter)
    with ledger(service, store) as db:
        moved = db.execute("UPDATE documents_grants SET issued_at = issued_at - interval '1 hour', "
                           "expires_at = expires_at - interval '1 hour' WHERE grant_id = %s",
                           (grant["id"],))
        assert moved.rowcount == 1
    read_letter(store, people, APPLICANT, document, version, expected=(404,))
    store.restart()
    read_letter(store, people, APPLICANT, document, version, expected=(404,))
    states = {entry["grantee"]["subject"]: entry["state"] for entry in runs.grants(document)}
    assert states == {APPLICANT: "expired", CLERK: "active"}
    print("After its hour, and after a restart of the store, the access is over", flush=True)


def notices(runs, state, post, phones):
    service = runs.service

    def handed_over(status):
        """The message that the gateway got last, once Notifications says this of it."""
        before = len(phones.requests)

        def arrived():
            if len(phones.requests) == before:
                return None
            [(sent, _)] = phones.requests[before:]
            return message(service, sent)["status"] == status and sent
        return lambda: wait_for(arrived, 90)

    run, access = runs.notice("notice-ended")
    take_back(service, access["grant"])
    runs.ended(run, "spared", "ended")
    assert phones.requests == []
    print("Nobody is told about an access that ended before the message left", flush=True)

    post.losing.set()
    run, access = runs.notice("notice-lost")
    wait_for(lambda: post.lost, 90)
    take_back(service, access["grant"])
    runs.ended(run, "spared", "ended")
    post.losing.clear()
    for path, headers, body in post.lost:
        reply = exchange(post.origin, path, headers, method="POST", body=body, expected=range(400, 500))[1]
        assert reply["code"] == "idempotency.expired", reply["code"]
    assert phones.requests == []
    print("A message that was lost on its way and arrives after that is refused", flush=True)

    submitted = handed_over("submitted")
    run, access = runs.notice("notice-late")
    sent = submitted()
    take_back(service, access["grant"])
    delivery_outcomes.callback(service, phones, "delivered")
    runs.ended(run, "told", "ended", "endedAt", "sentAt", "reportedAt")
    assert message(service, sent)["status"] == "delivered"
    print("The run goes on after a message that arrived when the access had ended", flush=True)

    phones.reference = "local-" + secrets.token_hex(16)
    submitted = handed_over("submitted")
    run, access = runs.notice("notice-unchecked")
    submitted()
    state.closed.set()
    delivery_outcomes.callback(service, phones, "delivered")
    runs.ended(run, "told", "not-confirmed", "sentAt", "reportedAt")
    state.closed.clear()
    print("The run goes on when the store does not say whether the access was active", flush=True)

    # The gateway now turns each message away, so a first try tells nobody.
    phones.scenario = "cancelled"

    def withdrawn(case):
        queued = handed_over("queued")
        run, access = runs.notice(case)
        waiting = queued()
        take_back(service, access["grant"])
        runs.ended(run, "spared", "ended", "endedAt")
        assert message(service, waiting)["status"] == "cancelled"
        return waiting

    waiting = [withdrawn("notice-queued")]
    print("A message that still waited is cancelled when the access has ended", flush=True)
    post.cancelled = state.closed.set
    waiting.append(withdrawn("notice-cut-off"))
    assert state.closed.is_set()
    state.closed.clear()
    print("The same when the store is gone right after the cancel", flush=True)
    time.sleep(AGAIN + 10)
    assert [message(service, sent)["status"] for sent in waiting] == ["cancelled"] * 2
    assert len(phones.requests) == len({sent for sent, _ in phones.requests}) == 4
    print("No message goes out after its cancel, and none goes out twice", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    exercise(parser.parse_args())
