# SPDX-License-Identifier: Apache-2.0
"""Start flows from a page as a resident, as an officer, through an outside sign-in and as a program.

The installed Session proves who signed in and which roles they hold, and the installed Flow
decides from its approved package who may start which flow. The sign-in services and the gateway
between the browser, Session and Flow are stand-ins. Every person and credential is disposable.
"""
import argparse
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

import jwt
import psycopg

import delivery_runs as delivery
import hosted
import session_start_runs as through_session
import stored_access_runs as stored
from delivery import reject_leaks
from projects import write
from receiver import wait_for
from services import database, exchange

PROGRAM = delivery.CLIENT
OFFICER, CLAIMANT = "officer", "claimant"
FLOWS = dict(suggest=dict(page={}), assign=dict(page=dict(roles=[OFFICER])),
             claim=dict(page=dict(roles=[CLAIMANT])),
             collect=dict(machine=dict(roles=[PROGRAM])))
RESIDENT, NEIGHBOUR, COLLEAGUE = "resident-asking", "resident-next-door", "colleague-at-desk"
# Two outside sign-ins. The office gives the role to everybody who uses the first one.
OUTSIDE = dict(national=[CLAIMANT], partner=None)
OWN = "/v1/runs"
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

    def page_token(self, form):
        """Session signs in as itself for the calls of a page. No person is in this token."""
        assert form["client_id"] == PAGES and form["client_assertion_type"] == through_session.ASSERTION
        claims = jwt.decode(form["client_assertion"], self.function.public_key(), algorithms=["ES256"],
                            audience=self.issuer, issuer=PAGES)
        assert claims["sub"] == PAGES and form["resource"] == stored.FLOW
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


class Person(through_session.Browser):
    """A signed-in person on one page, with the gateway that sends their calls on to Flow."""

    def __init__(self, session, people, flow, page, subject):
        self.session, self.people, self.flow, self.subject = session, people, flow, subject
        _, _, answer = exchange(session.public, f"/session/sign-in?return={page}", expected=(302,))
        pending = self.cookies(answer)
        target = urlsplit(answer["Location"] + "&" + urlencode(dict(login_hint=subject)))
        _, _, answer = exchange(f"{target.scheme}://{target.netloc}", f"{target.path}?{target.query}",
                                expected=(302,))
        back = urlsplit(answer["Location"])
        assert f"{back.scheme}://{back.netloc}" == session.public
        _, _, answer = exchange(session.public, f"{back.path}?{back.query}", dict(Cookie=pending))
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


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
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
        operator = hosted.operator(documents=True, audience=stored.FLOW, issuer=people.issuer)
        keys = json.loads(operator["JWKS"])["keys"] + json.loads(people.keys())["keys"]
        env = stored.environment(db, **dict(operator, JWKS=json.dumps(dict(keys=keys))))
        write(root / "installation.yaml", dict(
            apiVersion=stored.FORMAT.format("installation"), kind="FlowInstallation", capabilityVersion=2,
            secretProviders=dict(environment={}), providers={}, hooks={}))
        roles = {"flow-operator": hosted.role(flow=["inspect"]), PROGRAM: hosted.role(flow=["intake"]),
                 **{name: dict(actorKind="human", accessProfiles=dict(flow=["pages"]))
                    for name in (OFFICER, CLAIMANT)}}
        clients = {PAGES: dict(pageCalls=True, scopes=PAGE_SCOPES)}
        host = installed_host(args, root, env, roles, session, people, clients)
        log = root / "flow.log"
        # hosted.serving gives the output away, and here it is evidence.
        logged = ["sh", "-c", 'log=$1; shift; exec "$@" >>"$log" 2>&1', "flow-host", log, *host.command]
        with hosted.serving(logged, env, host.origin), psycopg.connect(
                env["DATABASE"], sslmode="verify-full", sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                autocommit=True, options="-c default_transaction_read_only=on") as reader:
            journey(host, session, people, Ledger(reader))
        assert all(provider.tokens for provider in outside.values())
        tokens = people.tokens + [token for provider in outside.values() for token in provider.tokens]
        no_token_kept(tokens, people.access, dict(log=log, audit=root / "audit.jsonl"))


def installed_host(args, root, env, roles, session, people, clients):
    with patch.object(hosted, "runtime", with_clients(hosted.runtime, clients)):
        host = stored.installed_host(args, root, env, roles, session.keys(), (people.issuer, PROGRAM),
                                     trust_domain=session.public)
    stored.activate(host)
    return host


def with_clients(original, clients):
    def runtime(*args):
        config = original(*args)
        config["clients"].update(clients)
        return config
    return runtime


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
    exercise(parser.parse_args())
