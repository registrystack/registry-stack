# SPDX-License-Identifier: Apache-2.0
"""Start flows from a page as a resident, as an officer, through an outside sign-in and as a program.

The installed Session proves who signed in and which roles they hold, and the installed Flow
decides from its approved package who may start which flow. The sign-in services and the gateway
between the browser, Session and Flow are stand-ins. Every person and credential is disposable.

The scene `written` uses settings that this script writes. The other two start both programs with
the settings that `rstack identity generate thunderid` makes from the files of an office. In
`generated` the office has a call context key and adds the page entries to its Flow file itself.
In `generated-flow-only` the office does the least: it leaves both to the generator.
"""
import argparse
import json
import os
import shutil
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

import jwt
import psycopg

import delivery_runs as delivery
import hosted
import session_start_runs as through_session
import stored_access_runs as stored
from delivery import reject_leaks
from projects import read, write
from receiver import wait_for
from services import database, exchange
from thunderid import password_name

PROGRAM = delivery.CLIENT
OFFICER, CLAIMANT = "officer", "claimant"
FLOWS = dict(suggest=dict(page={}), assign=dict(page=dict(roles=[OFFICER])),
             claim=dict(page=dict(roles=[CLAIMANT])),
             collect=dict(machine=dict(roles=[PROGRAM])))
RESIDENT, NEIGHBOUR, COLLEAGUE = "resident-asking", "resident-next-door", "colleague-at-desk"
# Two outside sign-ins. The office gives the role to everybody who uses the first one.
OUTSIDE = dict(national=[CLAIMANT], partner=None)
OWN = "/v1/runs"
SCENES = ("written", "generated", "generated-flow-only")
# A register beside Flow, as most offices have. No call here goes to it, so it does not run.
REGISTER, READ = "urn:example:register", "records:get"
ORIGIN = "https://permits.example.test"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
# The names that the generator writes into Session's file and into flow-page-calls.yaml.
PAGES = "flow-pages"
PREFIX = "/api/flow"
ROLE_SCOPE = "flow:role:" + OFFICER
PAGE_SCOPES = {"flow:" + permission: permission for permission in ("start", "read-own", "read-result")}
MODEL = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:{name}">
  <process id="{name}" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="local.item"/></extensionElements></startEvent>
    <sequenceFlow id="finish" sourceRef="start" targetRef="done"/>
    <endEvent id="done"/>
  </process>
</definitions>
"""


def build_project(root):
    """Four flows that differ only in who may start them."""
    (root / "processes").mkdir(parents=True)
    for name in FLOWS:
        (root / f"processes/{name}.bpmn").write_text(MODEL.format(name=name))
    write(root / "contracts/requests/item.schema.json", {
        "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
        "properties": dict(title=dict(type="string", maxLength=80)), "required": ["title"],
        "additionalProperties": False})
    write(root / "flow.yaml", dict(
        apiVersion=stored.FORMAT.format("project"), kind="FlowProject", project=dict(id="counter", version="1"),
        processes={name: dict(file=f"processes/{name}.bpmn", callers=callers) for name, callers in FLOWS.items()}))


class SignIn(through_session.SignIn):
    """Like the real issuer, put a role into a token only if the page asked and the person holds it."""

    held = {COLLEAGUE: {ROLE_SCOPE}}
    # Session takes no role from a token that lives longer than five minutes.
    seconds = 300

    def __init__(self):
        super().__init__()
        self.registered = {PAGES: self.function.public_key()}
        self.audience, self.scope = stored.FLOW, ""
        self.access, self.tokens = {}, []

    def redeem(self, form):
        if form["grant_type"] == "client_credentials":
            return self.page_token(form)
        asked = self.codes[form["code"]]
        subject = asked["login_hint"]
        given = {"openid", "profile"} | self.held.get(subject, set())
        self.scope = " ".join(scope for scope in asked["scope"].split() if scope in given)
        answer = dict(super().redeem(form), scope=self.scope)
        self.access[subject] = answer["access_token"]
        self.tokens += [answer[name] for name in ("access_token", "id_token", "refresh_token")]
        return answer

    def signed_in(self, form):
        """The service client that signed this request with the key registered for it."""
        client = form["client_id"]
        assert form["client_assertion_type"] == through_session.ASSERTION
        claims = jwt.decode(form["client_assertion"], self.registered[client], algorithms=["ES256"],
                            audience=self.issuer, issuer=client)
        assert claims["sub"] == client
        return client

    def page_token(self, form):
        """Session signs in as itself for the calls of a page. No person is in this token."""
        assert self.signed_in(form) == PAGES and form["resource"] == stored.FLOW
        assert set(form["scope"].split()) == set(PAGE_SCOPES)
        token = self.sign(dict(iss=self.issuer, aud=stored.FLOW, sub=PAGES, client_id=PAGES, scope=form["scope"],
                               registry_actor_kind="service", jti=str(uuid.uuid4())), "at+jwt")
        return dict(access_token=token, token_type="Bearer", expires_in=self.seconds, scope=form["scope"])


class OutsideSignIn(through_session.SignIn):
    """A provider that knows nothing of Flow. It claims the role for everybody, and nobody may believe it."""

    audience, scope = "urn:example:outside", "openid flow:role:" + CLAIMANT

    def __init__(self):
        super().__init__()
        self.tokens = []

    def authorize(self, asked):
        assert "resource" not in asked and asked["scope"] == "openid"
        return super().authorize(dict(asked, resource=self.audience))

    def redeem(self, form):
        assert "resource" not in form
        answer = super().redeem(dict(form, resource=self.audience))
        self.tokens += [answer[name] for name in ("access_token", "id_token", "refresh_token")]
        return answer

    def sign(self, claims, kind):
        return super().sign(dict(claims, roles=[CLAIMANT], personRoles=[CLAIMANT]), kind)


class GeneratedSignIn(SignIn):
    """The issuer beside a register. Each sign-in asks for one token there and one for Flow."""

    def __init__(self):
        super().__init__()
        self.outside = {}

    def authorize(self, asked):
        assert asked["resource"] in (REGISTER, stored.FLOW)
        self.audience = asked["resource"]
        return super().authorize(asked)

    def redeem(self, form):
        return self.register_token(form) if form["grant_type"] == EXCHANGE else super().redeem(form)

    def register_token(self, form):
        """Turn the identity from an outside sign-in into a token for the register, without a permission."""
        client = self.signed_in(form)
        provider = self.outside[client]
        person = jwt.decode(form["subject_token"], provider.key.public_key(), algorithms=["ES256"],
                            audience=stored.PORTAL, issuer=provider.issuer)
        assert form["resource"] == REGISTER and "scope" not in form
        token = self.sign(dict(iss=self.issuer, aud=REGISTER, sub=person["sub"], client_id=client,
                               registry_actor_kind="human", jti=str(uuid.uuid4())), "at+jwt")
        return dict(access_token=token, token_type="Bearer", expires_in=self.seconds,
                    issued_token_type="urn:ietf:params:oauth:token-type:access_token")


class PageSession(through_session.Session):
    def __init__(self, root, bin_dir, people, db, outside):
        self.outside = outside
        super().__init__(root, bin_dir, people, db)
        for kind, provider in outside.items():
            exchange_key = through_session.private_key(kind)[1]
            for name, value in {kind: provider.secret, f"{kind}-exchange": json.dumps(exchange_key)}.items():
                (root / "secrets" / name).touch(mode=0o600)
                (root / "secrets" / name).write_text(value)

    def outside_sign_in(self, kind, provider):
        roles = OUTSIDE[kind]
        return dict(
            clientId=stored.PORTAL, clientSecretRef=f"secret:file/{kind}", scopes=[],
            identityProvider=dict(id=provider.issuer, authorization=provider.issuer + "/authorize",
                                  token=provider.issuer + "/token", jwks=provider.issuer + "/jwks"),
            # Required for an outside sign-in. No person's token goes to Flow, so Session never uses it here.
            productTokens=dict(clientId=f"{kind}-exchange", signingKeyRef=f"secret:file/{kind}-exchange",
                               scopes=[]),
            **({} if roles is None else dict(roles=roles)))

    def runtime(self, people):
        config = super().runtime(people)
        for name in ("functions", "personAudience", "passCheckListener"):
            del config[name]
        client = config["signIns"]["citizen"]
        config.update(
            modules=[dict(id="flow", product="flow", prefix=PREFIX + "/", audience=stored.FLOW,
                          signIns=["citizen", "staff", *self.outside],
                          pageCalls=dict(clientId=PAGES, signingKeyRef="secret:file/function",
                                         scopes=list(PAGE_SCOPES)))],
            personRoles={OFFICER: dict(audience=stored.FLOW, scope=ROLE_SCOPE)},
            pages=[dict(prefix="/apply/", signIn="citizen"), dict(prefix="/staff/", signIn="staff"),
                   *(dict(prefix=f"/{kind}/", signIn=kind) for kind in self.outside)],
            signIns=dict(citizen=dict(client, scopes=["profile"]),
                         staff=dict(client, scopes=["profile", ROLE_SCOPE]),
                         **{kind: self.outside_sign_in(kind, provider)
                            for kind, provider in self.outside.items()}))
        return config


class GeneratedSession(PageSession):
    """The office writes a first file for Session. The generator completes it."""

    def __init__(self, root, bin_dir, people, db, outside, register):
        self.register, self.authority = register, db["RSTACK_DEV_DATABASE_CA"]
        super().__init__(root, bin_dir, people, db, outside)
        if not register:
            # The base class makes this key. Here the generator has to make one.
            (root / "secrets/context").unlink()

    def runtime(self, people):
        config = super().runtime(people)
        # The gateway takes https from the browser and passes it on to the listener.
        self.public = ORIGIN
        config["listener"]["tlsTermination"] = "loopback-plaintext"
        signs = config["signIns"]
        del config["personRoles"], config["modules"][0]["pageCalls"], signs["citizen"]
        for provider in signs.values():
            provider.pop("roles", None)
        signs["staff"]["scopes"] = ["profile", *([READ] if self.register else [])]
        config["modules"][0]["signIns"] = list(signs)
        if self.register:
            config["modules"].insert(0, dict(id="register", product="breg", prefix="/api/register/",
                                             audience=REGISTER))
        else:
            del config["callContext"]
        return dict(config, publicOrigin=ORIGIN,
                    pages=[page for page in config["pages"] if page["signIn"] in signs])

    def adopt(self, generated):
        """Give Session the generated file and keys, and compare the file with its receipt.

        Session reads all its secrets in one folder, so an office puts the generated keys there too.
        """
        for key in (generated / "secrets/session").iterdir():
            shutil.copy(key, self.root / "secrets")
        self.command[-1] = generated / "session.yaml"
        run_tool([*self.command, "check", "--identity-receipt", generated / "identity-receipt.json"], os.environ)

    def serving(self):
        # The sign-in services have a certificate of this private authority.
        env = dict(PATH=os.environ["PATH"], SSL_CERT_FILE=self.authority)
        return hosted.serving(self.command, env, self.check, "/readyz", action=())


class Person(through_session.Browser):
    """A signed-in person on one page, with the gateway that sends their calls on to Flow."""

    def __init__(self, session, people, flow, page, subject):
        self.session, self.people, self.flow, self.subject = session, people, flow, subject
        providers = {f"{provider.issuer}/{provider.paths['authorization']}": provider
                     for provider in (people, *session.outside.values())}
        status, _, answer = exchange(session.door, f"/session/sign-in?return={page}", expected=(302,))
        # Session sends the browser to the sign-in service once for each product it needs a token for.
        while status == 302:
            endpoint, _, asked = answer["Location"].partition("?")
            back = urlsplit(providers[endpoint].authorize(dict(parse_qsl(asked), login_hint=subject)))
            assert f"{back.scheme}://{back.netloc}" == session.public
            status, _, answer = exchange(session.door, f"{back.path}?{back.query}",
                                         dict(Cookie=self.cookies(answer)), expected=(200, 302))
        self.cookie = self.cookies(answer)

    def credentials(self, method, path):
        """What Session gives the gateway for one call: its own token, and the proof of the person."""
        answer = self.check(method, PREFIX + path)
        bearer = answer["Authorization"].removeprefix("Bearer ")
        assert bearer not in self.people.tokens
        assert jwt.decode(bearer, options=dict(verify_signature=False))["client_id"] == PAGES
        return {name: answer[name] for name in ("Authorization", "Txn-Token")}

    def press(self, flow, key, expected=202):
        path = f"/v1/flows/{flow}/runs"
        headers = {**self.credentials("POST", path), "Idempotency-Key": key}
        return exchange(self.flow, path, headers, method="POST", body=dict(title="Folding ladder"),
                        expected=(expected,))[1]

    def read(self, path=OWN, expected=200):
        return exchange(self.flow, path, self.credentials("GET", path), expected=(expected,))[1]

    def cases(self):
        """The list names the flow of each case, so that a page can say what the person started."""
        view = self.read()
        assert "nextCursor" not in view
        return [(case["flow"], case["run"]) for case in view["items"]]


class Ledger:
    def __init__(self, db):
        self.db = db

    def count(self):
        [(count,)] = self.db.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchall()
        return count

    @contextmanager
    def grows(self, by):
        before = self.count()
        yield
        assert self.count() == before + by


def refused(answer, code, *people):
    assert answer["code"] == code, answer["code"]
    reject_leaks(answer, *people)
    return answer


def written(args):
    with TemporaryDirectory(prefix="page-start-") as private, ExitStack() as stack:
        root = Path(private)
        build_project(root / "flow")
        with patch.object(through_session, "SignIn", SignIn):
            people = stack.enter_context(through_session.sign_in_service())
        with patch.object(through_session, "SignIn", OutsideSignIn):
            outside = {kind: stack.enter_context(through_session.sign_in_service()) for kind in OUTSIDE}
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        session = PageSession(root / "session", args.bin_dir, people, db, outside)
        stack.enter_context(session.serving())
        roles = service_roles(dict(flow=["pages"]))
        settings = dict(clients={PAGES: dict(pageCalls=True, scopes=PAGE_SCOPES)})
        with serving_flow(args, root, db, session, people, roles, settings) as (host, ledger):
            journey(host, session, people, ledger)
        assert all(provider.tokens for provider in outside.values())
        tokens = people.tokens + [token for provider in outside.values() for token in provider.tokens]
        no_token_kept(tokens, people.access, dict(log=root / "flow.log", audit=root / "audit.jsonl"))


def service_roles(access):
    """An operator and a program for Flow, and the two roles that people hold."""
    human = dict(actorKind="human", **(dict(accessProfiles=access) if access else {}))
    return {"flow-operator": hosted.role(flow=["inspect"]), PROGRAM: hosted.role(flow=["intake"]),
            OFFICER: human, CLAIMANT: human}


def flow_environment(root, db, people):
    """Write the installation file of an office. Return the secrets of its Flow."""
    operator = hosted.operator(documents=True, audience=stored.FLOW, issuer=people.issuer)
    keys = json.loads(operator["JWKS"])["keys"] + json.loads(people.keys())["keys"]
    write_installation(root)
    return stored.environment(db, **dict(operator, JWKS=json.dumps(dict(keys=keys))))


def write_installation(root):
    write(root / "installation.yaml", dict(
        apiVersion=stored.FORMAT.format("installation"), kind="FlowInstallation", capabilityVersion=2,
        secretProviders=dict(environment={}), providers={}, hooks={}))


@contextmanager
def serving_flow(args, root, db, session, people, roles, settings):
    """Install and serve Flow with the entries that `settings` adds to its runtime file."""
    env = flow_environment(root, db, people)
    host = stored.installed_host(args, root, env, roles, session.keys(), (people.issuer, PROGRAM),
                                 trust_domain=session.public)
    runtime = read(root / "runtime.yaml")
    runtime["clients"].update(settings["clients"])
    runtime["authentication"].update(settings.get("authentication", {}))
    write(root / "runtime.yaml", runtime)
    # An operator mounts the public keys of Session under the name that the entry has.
    reference = runtime["authentication"]["callContext"]["jwksSource"]["documentRef"]
    mounted = root / "mounted" / reference.removeprefix("secret:file/")
    mounted.touch(mode=0o600)
    mounted.write_text(session.keys())
    with running(host, root, db) as served:
        yield served


@contextmanager
def running(host, root, db):
    """Activate the installation and serve it."""
    env = host.env
    stored.activate(host)
    log = root / "flow.log"
    # hosted.serving gives the output away, and here it is evidence.
    logged = ["sh", "-c", 'log=$1; shift; exec "$@" >>"$log" 2>&1', "flow-host", log, *host.command]
    with hosted.serving(logged, env, host.origin), psycopg.connect(
            env["DATABASE"], sslmode="verify-full", sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
            autocommit=True, options="-c default_transaction_read_only=on") as reader:
        yield host, Ledger(reader)


def generated(args, register):
    """Only what an office writes goes in. Session and Flow start with what the generator made of it."""
    with TemporaryDirectory(prefix="page-generated-") as private, ExitStack() as stack:
        root = Path(private)
        build_project(root / "flow")
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        # The generator accepts only https. The database has a certificate for this address.
        tls = [root / "postgres" / name for name in ("server.crt", "server.key")]
        with patch.object(through_session, "SignIn", GeneratedSignIn):
            people = stack.enter_context(through_session.sign_in_service(tls))
        with patch.object(through_session, "SignIn", OutsideSignIn):
            national = stack.enter_context(through_session.sign_in_service(tls))
        session = GeneratedSession(root / "session", args.bin_dir, people, db, dict(national=national),
                                   register)
        client = "national-exchange"
        roles = service_roles(dict(breg=["read"]) if register else {})
        write_service(root, roles)
        if not register:
            env = flow_environment(root, db, people)
            office = flow_only_runtime(args, root, env, people, roles)
        made = generate(args, root, people, national, client, register)
        session.adopt(made)
        # What the issuer takes from the generated resources: who signs with which key.
        people.outside = {client: national} if register else {}
        people.registered = {name: public_key(made / f"keys/{name}.jwks.json")
                             for name in (PAGES, *people.outside)}
        stack.enter_context(session.serving())
        if register:
            settings = read(made / "flow-page-calls.yaml")
            flow = serving_flow(args, root, db, session, people, roles, settings)
        else:
            flow = running(completed_host(args, root, env, office, made), root, db)
        with flow as (host, ledger):
            three_calls(host, session, people, ledger)


def write_service(root, roles):
    write(root / "service.yaml", dict(
        apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1", kind="RStackService",
        products=dict(flow=dict(projects=dict(counter=dict(path="flow")))), roles=roles))


def flow_only_runtime(args, root, env, people, roles):
    """The Flow file that the office writes. The generator completes it."""
    office = stored.office_runtime(args, root, env, roles, (people.issuer, PROGRAM))
    # Flow reads the public half of the key where the generator leaves it.
    office["secretProviders"]["file"] = dict(root=str(root / "generated/secrets/flow"))
    write(root / "runtime.yaml", office)
    return office


def completed_host(args, root, env, office, made):
    """Prepare Flow with the file that the generator completed, exactly as it wrote it."""
    completed = read(made / "flow-runtime.yaml")
    added = completed["clients"].pop(PAGES), completed["authentication"].pop("callContext")
    assert all(added) and completed == office, "the generator changed another setting of the office"
    host = stored.prepared_host(args, root, env, made / "flow-runtime.yaml")
    print("The Flow file of the office names only the folder of the generated key. "
          "Flow starts with the file that the generator completed", flush=True)
    return host


def public_key(path):
    [key] = json.loads(path.read_text())["keys"]
    return jwt.algorithms.ECAlgorithm.from_jwk(key)


def run_tool(command, env):
    """Run a program of the operator. It names files and settings, never a secret, so show what it says."""
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=90, check=False)
    assert result.returncode == 0, f"{Path(command[0]).name}: {result.stdout}{result.stderr}"


def generate(args, root, people, national, client, register, *, staff=None, before=None, name="generated"):
    """Run the generator for the accounts in `staff`. With `before` it keeps the keys of that directory."""
    staff = staff or {COLLEAGUE: [OFFICER]}
    products = ["breg", "flow"] if register else ["flow"]
    write(root / "identity-deployment.yaml", dict(
        apiVersion="id.registrystack.org/formats/platform/identity-deployment/v1",
        kind="PlatformIdentityDeployment", organizationUnit=dict(handle="town", name="Town"),
        sessionApps=[dict(id=stored.PORTAL, clientSecretRef="secret:env/PORTAL_SECRET", origin=ORIGIN,
                          redirectUris=[ORIGIN + "/session/callback"],
                          postLogoutRedirectUris=[ORIGIN + "/session/signed-out"], products=products,
                          tokenAttributes=["registry_actor_kind"], roles=[OFFICER])],
        sessionExchangeClients=[dict(id=client, identityProvider=national.issuer, products=products,
                                     roles=[CLAIMANT])],
        users=[dict(id=person, username=person, email=person + "@town.example",
                    passwordRef="secret:env/" + password_name(person), roles=held)
               for person, held in staff.items()]))
    facts, flow = [], ["--flow-runtime-config", root / "runtime.yaml"]
    if register:
        # The tool of the register writes this file in an office.
        write(root / "facts.yaml", dict(
            apiVersion="id.registrystack.org/formats/platform/identity-facts/v1", kind="PlatformIdentityFacts",
            issuer=people.issuer, product="breg", audience=REGISTER, allowedClients=[stored.PORTAL, client],
            claims=dict(registry_actor_kind="string"), accessProfiles=[dict(id="read", scopes=[READ])]))
        facts, flow = ["--facts", root / "facts.yaml"], []
    made = root / name
    kept = ["--reuse-keys-from", before] if before else []
    tools = dict(RSTACK_FLOW_BIN=args.flow_bin_dir / "flow", RSTACK_BREGCTL_BIN=args.bin_dir / "bregctl")
    run_tool([args.bin_dir / "rstack", "--install-root", root / "nothing-installed",
          "identity", "generate", "thunderid", "--deployment", root / "identity-deployment.yaml", *facts,
          "--session-runtime-config", root / "session/session.yaml", *flow, *kept, "--output", made],
         dict(os.environ, **{name: str(path.resolve(strict=True)) for name, path in tools.items()}))
    return made


def three_calls(host, session, people, ledger):
    colleague, resident, claimant = (
        Person(session, people, host.origin, page, subject) for page, subject in
        (("/staff/", COLLEAGUE), ("/staff/", RESIDENT), ("/national/", RESIDENT)))
    with ledger.grows(1):
        colleague.press("assign", "press-1")
    with ledger.grows(0):
        refused(resident.press("assign", "press-1", 403), "flow.start.role-required", RESIDENT)
    with ledger.grows(1):
        claimant.press("claim", "press-1")
    print("With the generated settings the officer and the person from the outside sign-in start their flows. "
          "A resident does not", flush=True)


def journey(host, session, people, ledger):
    def signed_in(page, subject):
        return Person(session, people, host.origin, page, subject)

    resident, neighbour = (signed_in("/apply/", subject) for subject in (RESIDENT, NEIGHBOUR))
    with ledger.grows(1), ThreadPoolExecutor(2) as hands:
        first, second = hands.map(lambda _: resident.press("suggest", "press-1"), range(2))
        later = resident.press("suggest", "press-1")
    run = first["run"]
    assert run == second["run"] == later["run"]
    print("Two presses at once and one afterwards give one case", flush=True)

    with ledger.grows(1):
        other = neighbour.press("suggest", "press-1")["run"]
    case = f"{OWN}/{run}"
    # The operator waits, because Session limits how often one person calls Flow.
    wait_for(lambda: host.status(first)["state"] == "completed", 60)
    view = resident.read(case)
    assert (view["flow"], view["run"], view["outcome"]) == ("suggest", run, "done")
    assert resident.cases() == [("suggest", run)] and neighbour.cases() == [("suggest", other)] and other != run
    refused(neighbour.read(case, 404), "flow.run.not-visible", RESIDENT)
    print("Each resident sees the own case with the name of its flow, and a 404 for the case of the other", flush=True)

    colleague, visitor = (signed_in("/staff/", subject) for subject in (COLLEAGUE, RESIDENT))
    with ledger.grows(0):
        answer = refused(visitor.press("assign", "press-2", 403), "flow.start.role-required", RESIDENT)
    assert "role" in answer["detail"]
    with ledger.grows(1):
        assigned = colleague.press("assign", "press-2")["run"]
    assert colleague.cases() == [("assign", assigned)] and visitor.cases() == [("suggest", run)]
    refused(colleague.read(case, 404), "flow.run.not-visible", RESIDENT)
    print("On one staff page the officer starts the staff flow. A resident gets a reason and no case", flush=True)

    # The same subject at another sign-in is another person.
    claimant, partner = (signed_in(f"/{kind}/", RESIDENT) for kind in OUTSIDE)
    with ledger.grows(1):
        claimed = claimant.press("claim", "press-1")["run"]
    for person, flow in ((partner, "claim"), (resident, "claim"), (colleague, "claim"), (claimant, "assign")):
        with ledger.grows(0):
            refused(person.press(flow, "press-5", 403), "flow.start.role-required", person.subject)
    assert claimant.cases() == [("claim", claimed)] and partner.cases() == []
    assert resident.cases() == [("suggest", run)]
    for person, hidden in ((partner, claimed), (resident, claimed), (claimant, run)):
        refused(person.read(f"{OWN}/{hidden}", 404), "flow.run.not-visible", person.subject)
    with ledger.grows(1):
        partner.press("suggest", "press-1")
    print("Only the outside sign-in that has the role from the office starts the flow for claimants. "
          "The same subject elsewhere is another person", flush=True)

    for person in (resident, colleague, claimant):
        with ledger.grows(0):
            refused(person.press("collect", "press-3", 403), "flow.access.denied", person.subject)
    with ledger.grows(1):
        headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": "press-3"}
        collected = exchange(host.origin, "/v1/flows/collect/runs", headers, method="POST",
                             body=dict(title="Folding ladder"), expected=(202,))[1]["run"]
    refused(resident.read(f"{OWN}/{collected}", 404), "flow.run.not-visible")
    print("A program starts the flow for programs. No person does", flush=True)

    straight(host, people, colleague, ledger)


def straight(host, people, colleague, ledger):
    """The officer's own token names Flow and holds the role. Flow still takes no person's token."""
    token = people.access[COLLEAGUE]
    claims = jwt.decode(token, options=dict(verify_signature=False))
    assert claims["aud"] == stored.FLOW and ROLE_SCOPE in claims["scope"].split()
    start = "/v1/flows/assign/runs"
    own = {"Authorization": "Bearer " + token}
    proof = colleague.credentials("POST", start)["Txn-Token"]
    with ledger.grows(0):
        for headers in (own, {**own, "Txn-Token": proof}):
            refused(exchange(host.origin, start, {**headers, "Idempotency-Key": "press-4"}, method="POST",
                             body=dict(title="Folding ladder"), expected=(401,))[1],
                    "flow.access.unauthenticated", COLLEAGUE)
            refused(exchange(host.origin, OWN, headers, expected=(401,))[1], "flow.access.unauthenticated",
                    COLLEAGUE)
    print("Flow refuses the person's own token, alone and with a genuine proof from Session", flush=True)


def no_token_kept(tokens, names, files):
    """Search also for the parts of each token, because a log can cut it or print it decoded."""
    secret = {part for token in tokens for part in (token, *token.split(".")[1:])}
    assert set(names) == {RESIDENT, NEIGHBOUR, COLLEAGUE}
    for name, path in files.items():
        kept = path.read_bytes()
        assert kept, f"the {name} of Flow is empty and proves nothing"
        reject_leaks(kept, *secret, *names)
    print("No token and no name of a person in Flow's log and audit", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    parser.add_argument("--scene", choices=SCENES, nargs="+", default=SCENES)
    given = parser.parse_args()
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    for scene in given.scene:
        print(f"Scene {scene}", flush=True)
        if scene == "written":
            written(given)
        else:
            generated(given, register=scene == "generated")
