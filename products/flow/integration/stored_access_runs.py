# SPDX-License-Identifier: Apache-2.0
"""Store a letter, open it for the person who applied and for a clerk, and take an access back.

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

import delivery_runs as delivery
import hosted
from delivery import ISSUED, NAME, download, reject_leaks
from owner_http import digest, owner_route
from projects import read, write
from receiver import wait_for
from services import database, exchange
from verifier import verified_store

PROCESS = "membership_permit"
STARTER = (hosted.ISSUER, delivery.CLIENT)
START = f"/v1/flows/{PROCESS}/runs"
FORMAT = "id.registrystack.org/formats/flow/{}/v1alpha2"
RENDER = dict(documentType="summary", version="1", locale="en")
STORE = dict(policy=delivery.PIN, custodian="archive")
ACCESS = dict(policy=delivery.PIN, selector="initiator", expiryHours="1", granteeKind="human")
CLERK_ACCESS = dict(ACCESS, selector="clerk")
APPLICANT, CLERK, STRANGER = "starter-staff", "archive-clerk", "other-reader"
FLOW = "urn:example:flow"
SESSION = "https://permits.example.test"
PEOPLE = "https://people.example.test"
ELSEWHERE = "https://elsewhere.example.test"
PORTAL = "people-portal"
CASES = ("case-open", "case-late", "case-dated", "case-elsewhere")
TOO_OLD = "cannot close a request for ever"
NO_ISSUER = "lacks recipientIssuer, the issuer of the recipient's access token"
MODEL = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:membership_permit"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="membership_permit" isExecutable="true">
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
    <sequenceFlow id="e" sourceRef="kept" targetRef="allow"><conditionExpression xsi:type="bpmn:tFormalExpression">keep.status = "ready"</conditionExpression></sequenceFlow>
    <serviceTask id="allow"><extensionElements><flow:call ref="custody.release" policy="membership_letters" selector="initiator" expiryHours="1" granteeKind="human">
      <flow:input name="application" from="start.application"/>
      <flow:input name="document" from="keep.document"/><flow:input name="version" from="keep.version"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="f" sourceRef="allow" targetRef="inform"/>
    <serviceTask id="inform"><extensionElements><flow:call ref="custody.release" policy="membership_letters" selector="clerk" expiryHours="1" granteeKind="human">
      <flow:input name="application" from="start.application"/>
      <flow:input name="document" from="keep.document"/><flow:input name="version" from="keep.version"/></flow:call></extensionElements></serviceTask>
    <sequenceFlow id="h" sourceRef="inform" targetRef="objection"/>
    <intermediateCatchEvent id="objection"><timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <sequenceFlow id="g" sourceRef="objection" targetRef="completed"/>
    <endEvent id="completed"/>
  </process>
</definitions>
"""


def operations():
    """The contracts as an author writes them, without recovery and without outputs."""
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
                     for settings in (ACCESS, CLERK_ACCESS)]))


class People:
    """A sign-in service for the readers, beside the one of the services, and the
    Session that vouches for them when a portal starts a flow."""

    issuer = PEOPLE
    seconds = 60
    reader_clients = (PORTAL,)

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.scope = None

    def keys(self):
        public = jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return json.dumps(dict(keys=[dict(public, kid="people", alg="ES256", use="sig")]))

    def sign(self, claims, kind):
        now = int(time.time())
        return jwt.encode(dict(claims, iat=now, exp=now + self.seconds), self.key, algorithm="ES256",
                          headers=dict(kid="people", typ=kind))

    def prepare(self, root, bin_dir, scenario):
        """Admit the portal of this sign-in service to the profile of the readers."""
        source = delivery.owner_projects(root, bin_dir, scenario)
        model = read(source / "documents/documents.yaml")
        policy = model["documentPolicies"][delivery.PIN]
        for name in policy["recipientProfiles"]:
            profile = model["accessProfiles"][name]
            if profile["actorKind"] == "human":
                profile["requesterClients"].extend(self.reader_clients)
                self.scope = " ".join(profile["requiredScopes"])
        write(source / "documents/documents.yaml", model)
        # A run admits only the clients of its own people, and the profile names the portal.
        plan = read(source / "dev.yaml")
        self.audience = plan["audiences"]["documents"]
        for index, client in enumerate(self.reader_clients):
            name = f"portal-reader-{index}"
            plan["people"][name] = dict(plan["people"]["documents-staff"], subject=name, client=client)
        write(source / "dev.yaml", plan)
        return source

    def issuers(self, entries, env):
        [(_, main)] = entries.items()
        env["PEOPLE_KEYS"] = self.keys()
        self.audience = main["audience"]
        main["allowedClients"] = [client for client in main["allowedClients"] if client not in self.reader_clients]
        entries["people"] = dict(issuer=self.issuer, audience=self.audience, scopeClaim="scope",
                                 allowedClients=list(self.reader_clients),
                                 jwksSource=dict(type="static", documentRef="secret:env/PEOPLE_KEYS"))

    def token(self, subject, client=PORTAL):
        return self.sign(dict(iss=self.issuer, aud=self.audience, sub=subject, client_id=client, azp=client,
                              scope=self.scope, registry_actor_kind="human"), "at+jwt")

    def context(self, subject, issuer, bearer):
        """What Session signs for a page function that runs as the portal."""
        proof = base64.urlsafe_b64encode(hashlib.sha256(bearer.encode()).digest()).rstrip(b"=").decode()
        return self.sign(dict(
            txn="call-1", jti=str(uuid.uuid4()), sub=subject, aud=SESSION, ath=proof, scope="apply",
            req_wl="permits",
            tctx=dict(audience=FLOW, serviceRole="portal", declarationDigest="sha256:" + "a" * 64),
            rctx=dict(callerKind="person", via="page", signIn="citizen", signInIssuer=issuer,
                      signInExternal=False, productIssuer=issuer)), "txntoken+jwt")


def build_project(root):
    fields, owners = operations()
    (root / "processes").mkdir(parents=True)
    (root / f"processes/{PROCESS}.bpmn").write_text(MODEL)
    connections = dict(intake=delivery.SOURCE)
    exports = {delivery.SOURCE: dict(requests=dict(request=dict(version="1", fields=fields)))}
    for alias, contracts in owners.items():
        connections[alias] = delivery.ROLE[alias][1]
        exports[connections[alias]] = dict(operations=contracts)
    for identity, content in exports.items():
        write(root / f"contracts/providers/{identity}.json",
              dict(apiVersion=FORMAT.format("provider"), kind="FlowProvider", provider=identity,
                   version="1", **content))
    write(root / "flow.yaml", dict(
        apiVersion=FORMAT.format("project"), kind="FlowProject",
        project=dict(id=PROCESS, version="1"), connections=connections,
        processes={PROCESS: dict(file=f"processes/{PROCESS}.bpmn",
                                 callers=dict(machine=dict(roles=[delivery.CLIENT])),
                                 asService=dict(role=delivery.SERVICE, products=list(owners)))}))
    return owners


def clerks(env, starter=STARTER, **issuer):
    """The operator's list. It names the clerk of each case and never stands in the flow.
    The person who applied stands in no list."""
    row = dict(issuer=starter[0], subject=starter[1], process=PROCESS,
               selector=CLERK_ACCESS["selector"], recipient=CLERK, **issuer)
    return delivery.prepare_directory(env, "CLERKS", [{**row, "application": case} for case in CASES])


def configuration(service, project, env, owners, directory):
    audiences = read(service.source / "dev.yaml")["audiences"]
    package = service.request("document-generation", "/v1/document-types",
                              "document-generation-reader")[1]["bundleHash"]
    custody = dict(policy=delivery.policy_binding(service), custodian="office")
    installed = {"render-document": dict(type="render", packageDigest="sha256:" + package),
                 "store-document": dict(type="store", contentRole="rendered", **custody),
                 "grant-document-access": dict(type="grant", documentRole="archived", **custody)}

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
    """The road between Flow and the document store. It can lose a request before
    the store sees it, and it can stand for a store of an earlier release."""

    def __init__(self):
        self.losing = threading.Event()
        self.earlier = False
        self.lost = []


@contextmanager
def road(service, state):
    origin = service.origins["documents"]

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
            if state.losing.is_set() and self.command == "POST" and target.endswith("/grants"):
                state.lost.append((target, headers, data))
                self.close_connection = True
                return
            if state.earlier and path.path.endswith("-settlements"):
                target = "/v1/no-such-route"
            status, reply, answered = exchange(origin, target, headers, method=self.command, body=data,
                                               expected=range(200, 600))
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
        service.origins["documents"] = f"http://127.0.0.1:{relay.server_port}"
        try:
            yield
        finally:
            service.origins["documents"] = origin
            relay.shutdown()
            thread.join(timeout=5)


class Runs:
    def __init__(self, host, service, people):
        self.host, self.service, self.people = host, service, people

    def start(self, case, issuer=PEOPLE, *, person=APPLICANT, expected=(202,)):
        bearer = self.host.env["INTAKE"]
        headers = {"Authorization": "Bearer " + bearer}
        if person:
            headers["Txn-Token"] = self.people.context(person, issuer, bearer)
        return self.request(case, headers, expected)

    def request(self, case, credentials, expected=(202,)):
        body = dict(application=case, name=NAME, issuedAt=ISSUED)
        return exchange(self.host.origin, START, {**credentials, "Idempotency-Key": case},
                        method="POST", body=body, expected=expected)[1]

    def access(self, run):
        """What the operator sees of the accesses that this run gave, by grant."""
        details = self.host.status(run)["occurrences"].get("details", {}).values()
        return {entry["access"]["grant"]: entry["access"] for entry in details if "access" in entry}

    def explain(self, run):
        """Print where the run stands. The ids and the values stay out."""
        status = self.host.status(run)
        print("Run", *(status.get(key) for key in ("state", "reason", "nextAction", "waitingFor", "outcome")),
              flush=True)
        for entry in status["occurrences"].get("details", {}).values():
            print("Step", *(entry.get(key) for key in ("step", "state", "disposition", "nextAction")),
                  "access" in entry, flush=True)

    def given(self, run, applicant_provider=None):
        """The document, and the grants of the applicant and of the clerk."""
        try:
            access = wait_for(lambda: len(found := self.access(run)) == 2 and found, 90)
        except Exception:
            self.explain(run)
            raise
        [document] = {entry["document"] for entry in access.values()}
        view = self.service.request("documents", "/v1/documents/" + document, "documents-reader")[1]
        issued = self.grants(document)
        assert len(issued) == 2
        grants = {grant["grantee"]["subject"]: grant for grant in issued}
        assert {grant["id"] for grant in grants.values()} == set(access)
        for subject in (APPLICANT, CLERK):
            assert grants[subject]["state"] == "active"
            expected = dict(issuer=self.people.issuer, subject=subject, kind="human")
            if subject == APPLICANT and applicant_provider:
                expected["signInIssuer"] = applicant_provider
            assert grants[subject]["grantee"] == expected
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


def environment(db, **given):
    env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
           if name in os.environ}
    env.update(given, DATABASE=db["RSTACK_DEV_DATABASE_URL"],
               CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
    return env


def office_runtime(args, root, env, roles, starter=STARTER):
    """Build the flow, and write the runtime file and the service file of an office."""
    issuer, client = starter
    report = hosted.run([args.flow_bin_dir / "flow", "build", root / "flow",
                         "--output", root / "package", "--format", "json"], env)
    assert report["ok"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    runtime = hosted.runtime(root, report["digest"], address)
    runtime["clients"]["supervisor"]["scopes"]["flow:cancel"] = "cancel"
    if "RECONCILER" in env:
        runtime["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
    runtime["authentication"].update(issuer=issuer, audience=FLOW)
    runtime["clients"][client] = dict(role=delivery.CLIENT, scopes={
        "flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    # An office has one service file for all of its tools. Keep it if it is there.
    if not (root / "service.yaml").exists():
        write(root / "service.yaml", dict(
            apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
            kind="RStackService", roles=roles))
    return runtime


def prepared_host(args, root, env, runtime):
    """The host for the runtime file `runtime`, with an empty ledger."""
    command = [args.flow_bin_dir / "flow-host", "--posture", "development",
               "--runtime", runtime, "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + read(runtime)["listener"]["bind"], command, env, None)
    host.cli("migrate")
    return host


def installed_host(args, root, env, roles, session_keys, starter=STARTER, trust_domain=SESSION):
    """Build the flow and prepare a host for it beside the installation in `root`."""
    runtime = office_runtime(args, root, env, roles, starter)
    # Flow accepts the public keys of Session only from a mounted file.
    mounted = root / "mounted"
    mounted.mkdir(mode=0o700)
    (mounted / "session-keys").write_text(session_keys)
    (mounted / "session-keys").chmod(0o600)
    runtime["secretProviders"]["file"] = dict(root=str(mounted))
    runtime["authentication"]["callContext"] = dict(
        trustDomain=trust_domain,
        jwksSource=dict(type="static", documentRef="secret:file/session-keys"))
    runtime["clients"][starter[1]]["mayNamePerson"] = True
    write(root / "runtime.yaml", runtime)
    return prepared_host(args, root, env, root / "runtime.yaml")


def activate(host):
    plan = host.cli("plan")
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")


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
        letter = delivery.reference_pdf(service, delivery.SUMMARY)
        env = environment(db, **hosted.operator(documents=True, cancel=True, audience=FLOW))
        state = Road()
        with road(service, state):
            config, roles = configuration(service, root / "flow", env, owners, clerks(env))
            installation = root / "installation.yaml"
            write(installation, config)
            host = installed_host(args, root, env, roles, people.keys())
            refused_plan(host, NO_ISSUER, "Add recipientIssuer")
            print("A list that does not say where a reader signs in is refused", flush=True)
            # This store verifies call contexts, so the list also says where the clerk signs in.
            config, _ = configuration(service, root / "flow", env, owners,
                                      clerks(env, recipientIssuer=PEOPLE, recipientSignInIssuer=PEOPLE))
            write(installation, config)
            state.earlier = True
            refused_plan(host, TOO_OLD, "Install the Document Store")
            state.earlier = False
            print("An earlier document store is refused before activation", flush=True)
            activate(host)
            with hosted.serving(host.command, env, host.origin):
                journeys(Runs(host, service, people), store, state, people, letter)


def ledger(service, store):
    return psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=store.database,
                           sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"])


def journeys(runs, store, state, people, letter):
    # The road changes only what Flow sends. The people and the custodian ask
    # the store itself.
    service = runs.service
    service.origins["documents"] = store.origin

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    exercise(parser.parse_args())
