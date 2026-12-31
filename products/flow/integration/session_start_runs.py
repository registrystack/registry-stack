# SPDX-License-Identifier: Apache-2.0
"""Sign in at Session, start a flow through it, and open the letter that the flow made.

The installed Session names the person, the installed Flow keeps the name for its run, and the
installed Document Store decides who opens the letter. No script signs a call context here. The
sign-in service, the gateway and the function around the three programs are stand-ins, and every
person and credential is disposable.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import ssl
import threading
import uuid
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qsl, urlencode, urlsplit

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

import delivery_runs as delivery
import hosted
import stored_access_runs as stored
from projects import write
from services import PLATFORM, database, exchange
from verifier import verified_store

SERVICE = "permits"
CLIENT = f"{SERVICE}-functions-{delivery.CLIENT}"
DECLARATION = "d" * 64
FUNCTION = "/api/functions/apply"
SCOPES = ["flow:start"]
ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"


def private_key(name):
    key = ec.generate_private_key(ec.SECP256R1())
    return key, dict(jwt.algorithms.ECAlgorithm.to_jwk(key, as_dict=True), kid=name, alg="ES256", use="sig")


class SignIn(stored.People):
    """The sign-in service of the people and of the function's own identity."""

    seconds = 600
    paths = dict(authorization="authorize", token="token", jwks="jwks", revocation="revoke",
                 endSession="sign-out")

    def __init__(self):
        super().__init__()
        self.secret = secrets.token_urlsafe(32)
        self.function, self.function_key = private_key("function")
        self.codes = {}
        self.providers = {}

    def authorize(self, asked):
        assert asked["client_id"] == stored.PORTAL and asked["resource"] == self.audience
        assert asked["response_type"] == "code" and asked["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(24)
        self.codes[code] = asked
        answer = dict(code=code, state=asked["state"], iss=self.issuer)
        return asked["redirect_uri"] + "?" + urlencode(answer)

    def redeem(self, form):
        if form["grant_type"] == EXCHANGE:
            return self.document_token(form)
        if form["grant_type"] == "client_credentials":
            return self.function_token(form)
        asked = self.codes.pop(form["code"])
        proof = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(proof).rstrip(b"=").decode() == asked["code_challenge"]
        assert form["grant_type"] == "authorization_code" and form["client_secret"] == self.secret
        assert all(form[name] == asked[name] for name in ("client_id", "redirect_uri", "resource"))
        subject = asked["login_hint"]
        identity = dict(iss=self.issuer, aud=stored.PORTAL, azp=stored.PORTAL, sub=subject, nonce=asked["nonce"])
        return dict(access_token=self.token(subject), id_token=self.sign(identity, "JWT"),
                    token_type="Bearer", expires_in=self.seconds,
                    # Session asks for one. The access token outlives this run, so nobody redeems it.
                    refresh_token=secrets.token_urlsafe(32))

    def document_token(self, form):
        """Exchange a provider's identity for the same subject at the product issuer."""
        client = form["client_id"]
        provider, key = self.providers[client]
        assert form["resource"] == self.audience and form["scope"].split() == self.scope.split()
        assert form["client_assertion_type"] == ASSERTION
        assertion = jwt.decode(form["client_assertion"], key, algorithms=["ES256"],
                               audience=self.issuer, issuer=client)
        assert assertion["sub"] == client
        person = jwt.decode(form["subject_token"], provider.key.public_key(), algorithms=["ES256"],
                            audience=stored.PORTAL, issuer=provider.issuer)
        return dict(access_token=self.token(person["sub"], client), token_type="Bearer",
                    expires_in=self.seconds, scope=self.scope,
                    issued_token_type="urn:ietf:params:oauth:token-type:access_token")

    def function_token(self, form):
        """The function signs in as itself, at Flow alone. No person is in this token."""
        assert form["client_id"] == CLIENT and form["client_assertion_type"] == ASSERTION
        claims = jwt.decode(form["client_assertion"], self.function.public_key(), algorithms=["ES256"],
                            audience=self.issuer, issuer=CLIENT)
        assert claims["sub"] == CLIENT and form["resource"] == stored.FLOW
        assert form["scope"].split() == SCOPES
        token = self.sign(dict(iss=self.issuer, aud=stored.FLOW, sub=CLIENT, client_id=CLIENT,
                               scope=form["scope"], registry_actor_kind="service", jti=str(uuid.uuid4())),
                          "at+jwt")
        return dict(access_token=token, token_type="Bearer", expires_in=self.seconds, scope=form["scope"])


class OutsideProvider(SignIn):
    """The provider signs the person's identity for Session alone."""

    audience, scope = "urn:example:outside", "openid"

    def authorize(self, asked):
        assert "resource" not in asked and asked["scope"] == "openid"
        return super().authorize(dict(asked, resource=self.audience))

    def redeem(self, form):
        assert "resource" not in form
        return super().redeem(dict(form, resource=self.audience))


@contextmanager
def sign_in_service(tls=None, *, provider=None):
    """Serve plain http, or https with the certificate and key in `tls`."""
    people = provider or SignIn()

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, body):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urlsplit(self.path)
            if path.path == "/jwks":
                self.answer(people.keys())
            elif path.path == "/authorize":
                self.send_response(302)
                self.send_header("Location", people.authorize(dict(parse_qsl(path.query))))
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_error(404)

        def do_POST(self):
            if self.path != "/token":
                self.send_error(404)
                return
            form = self.rfile.read(int(self.headers["Content-Length"])).decode()
            self.answer(json.dumps(people.redeem(dict(parse_qsl(form)))))

    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(*tls)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        people.issuer = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield people
        finally:
            server.shutdown()
            thread.join(timeout=5)


class Browser:
    """One person's cookie, and what the gateway and the function ask Session for them."""

    def __init__(self, session, subject, page="/apply/"):
        self.session, self.cookie = session, None
        _, _, answer = exchange(session.public, "/session/sign-in?return=" + page, expected=(302,))
        pending = self.cookies(answer)
        target = urlsplit(answer["Location"] + "&" + urlencode(dict(login_hint=subject)))
        _, _, answer = exchange(f"{target.scheme}://{target.netloc}", f"{target.path}?{target.query}",
                                expected=(302,))
        back = urlsplit(answer["Location"])
        assert f"{back.scheme}://{back.netloc}" == session.public
        _, _, answer = exchange(session.public, f"{back.path}?{back.query}", dict(Cookie=pending))
        self.cookie = self.cookies(answer)

    @staticmethod
    def cookies(answer):
        """What a browser sends back. A cookie that is taken away has an empty value."""
        pairs = [line.split(";")[0] for line in answer.get_all("Set-Cookie", [])]
        return "; ".join(pair for pair in pairs if not pair.endswith("="))

    def check(self, method, path):
        return exchange(self.session.check, "/check" + path, {
            "Cookie": self.cookie, "Origin": self.session.public, "Registry-Client": "page"},
            method=method)[2]

    def credentials(self):
        """One call of the function to Flow, with what Session gives the gateway for it."""
        call = self.check("POST", FUNCTION)["Registry-Call-Pass"]
        answer = exchange(self.session.passes, "/pass/products/flow" + stored.START, {
            "Authorization": "Bearer " + call, "Registry-Function-Authority": "service",
            "Registry-Declaration-Digest": DECLARATION}, method="POST")[2]
        return {name: answer[name] for name in ("Authorization", "Txn-Token")}

    def read(self, store, document, version, expected=(200,)):
        path = f"/v1/documents/{document}/versions/{version}/content"
        answer = self.check("GET", "/api/documents" + path)
        headers = {name: answer[name] for name in ("Authorization", "Txn-Token")}
        return exchange(store.origin, path, headers, expected=expected)[1]


class Session:
    def __init__(self, root, bin_dir, people, db, outside=None):
        self.root = root
        root.mkdir(mode=0o700)
        self.public, self.check, self.passes = (f"http://127.0.0.1:{PLATFORM['port']()}" for _ in range(3))
        self.door = self.public
        files = root / "secrets"
        for folder in (files, root / "audit"):
            folder.mkdir(mode=0o700)
        self.command = [bin_dir / "registry-session"]
        PLATFORM["checked"](*self.command, "call-context", "generate-key", "--output", files / "context")
        address = db["RSTACK_DEV_DATABASE_URL"]
        with psycopg.connect(address, sslmode="verify-full", sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                             autocommit=True) as admin:
            admin.execute("CREATE DATABASE people_sessions")
        for name, value in dict(
                portal=people.secret.encode(), function=json.dumps(people.function_key).encode(),
                seal=secrets.token_bytes(32), audit=secrets.token_hex(32).encode(),
                ca=Path(db["RSTACK_DEV_DATABASE_CA"]).read_bytes(),
                database=(address.rsplit("/", 1)[0] + "/people_sessions").encode()).items():
            (files / name).touch(mode=0o600)
            (files / name).write_bytes(value)
        config = self.runtime(people)
        for kind, provider in (outside or {}).items():
            client = kind + "-exchange"
            private, key = private_key(kind)
            people.providers[client] = provider, private.public_key()
            for name, value in {kind: provider.secret, client: json.dumps(key)}.items():
                (files / name).touch(mode=0o600)
                (files / name).write_text(value)
            config["signIns"][kind] = outside_sign_in(kind, provider, people.scope.split())
            config["pages"].append(dict(prefix=f"/{kind}/", signIn=kind))
            config["functions"]["entries"]["apply"]["callers"]["page"]["signIns"].append(kind)
        write(root / "session.yaml", config)
        self.command += ["--posture", "development", "--runtime-config", root / "session.yaml"]

    def runtime(self, people):
        public, check, passes = (urlsplit(address).netloc
                                 for address in (self.public, self.check, self.passes))
        return dict(
            apiVersion="id.registrystack.org/formats/platform/session-runtime/v1alpha1",
            kind="PlatformSessionRuntimeConfig",
            listener=dict(bind=public, tlsTermination="development-loopback"),
            checkListener=check, passCheckListener=passes, publicOrigin=self.public,
            secretProviders=dict(file=dict(root=str(self.root / "secrets"))),
            issuer=dict(id=people.issuer, **{name: f"{people.issuer}/{path}" for name, path in people.paths.items()}),
            personAudience=people.audience,
            modules=[dict(id="documents", product="documents", prefix="/api/documents/", audience="person"),
                     dict(id="flow", product="flow", prefix="/api/flow/", audience=stored.FLOW, signIns=[])],
            functions=dict(
                serviceId=SERVICE, declarationDigest="sha256:" + DECLARATION,
                serviceIdentities=[dict(role=delivery.CLIENT, clientId=CLIENT,
                                        signingKeyRef="secret:file/function",
                                        requiredScopes=dict(flow=SCOPES))],
                entries=dict(apply=dict(
                    prefix=FUNCTION, callers=dict(page=dict(signIns=["citizen"], roles=[])),
                    asService=dict(role=delivery.CLIENT, products=[dict(product="flow", module="flow")])))),
            pages=[dict(prefix="/apply/", signIn="citizen")],
            signIns=dict(citizen=dict(clientId=stored.PORTAL, clientSecretRef="secret:file/portal",
                                      scopes=people.scope.split())),
            session=dict(store=dict(
                database=dict(runtimeUrlRef="secret:file/database", migrationUrlRef="secret:file/database",
                              transport="verified-tls", caBundleRef="secret:file/ca"),
                sealingKeys=dict(current=dict(version=1, keyRef="secret:file/seal")))),
            audit=dict(hashKeyRef="secret:file/audit", path=str(self.root / "audit/audit.jsonl"),
                       retentionDays=90),
            callContext=dict(signingKeyRef="secret:file/context"))

    def keys(self):
        """The public keys as an operator hands them to Flow."""
        return PLATFORM["checked"](*self.command, "call-context", "public-jwks").decode()

    def serving(self):
        return hosted.serving(self.command, dict(PATH=os.environ["PATH"]), self.check, "/readyz", action=())


def outside_sign_in(kind, provider, scopes):
    return dict(
        clientId=stored.PORTAL, clientSecretRef=f"secret:file/{kind}", scopes=[],
        identityProvider=dict(id=provider.issuer, authorization=provider.issuer + "/authorize",
                              token=provider.issuer + "/token", jwks=provider.issuer + "/jwks"),
        productTokens=dict(clientId=f"{kind}-exchange", signingKeyRef=f"secret:file/{kind}-exchange",
                           scopes=scopes))


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with TemporaryDirectory(prefix="session-start-") as private, ExitStack() as stack:
        root = Path(private)
        owners = stored.build_project(root / "flow")
        people = stack.enter_context(sign_in_service())
        outside = {kind: stack.enter_context(sign_in_service(provider=OutsideProvider()))
                   for kind in ("national", "partner")}
        people.reader_clients = [stored.PORTAL, *(kind + "-exchange" for kind in outside)]
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir,
                                                      prepare=people.prepare))
        session = Session(root / "session", args.bin_dir, people, db, outside)
        stack.enter_context(verified_store(service, root, expected="Membership", issuers=people.issuers,
                                           session=session))
        letter = delivery.reference_pdf(service, delivery.SUMMARY)
        stack.enter_context(session.serving())
        operator = hosted.operator(cancel=True, reconcile=True, audience=stored.FLOW, issuer=people.issuer)
        keys = json.loads(operator["JWKS"])["keys"] + json.loads(people.keys())["keys"]
        env = stored.environment(db, **dict(operator, JWKS=json.dumps(dict(keys=keys))))
        starter = (people.issuer, CLIENT)
        directory = stored.clerks(env, starter, recipientIssuer=people.issuer, recipientSignInIssuer=people.issuer)
        rows = json.loads(env["CLERKS"])
        del rows[3]["recipientSignInIssuer"]
        earlier = delivery.prepare_directory(env, "CLERKS_EARLIER", rows)
        config, roles = stored.configuration(service, root / "flow", env, owners, earlier)
        write(root / "installation.yaml", config)
        host = stored.installed_host(args, root, env, roles, session.keys(), starter, trust_domain=session.public)
        plan = host.cli("plan")
        note = plan["recipientsWithoutSignInIssuer"]
        assert note["lists"] == [dict(process=stored.PROCESS, step="inform", rows=[4])]
        assert "recipientSignInIssuer" in note["remedy"]
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        runs = stored.Runs(host, service, people)
        applicant = Browser(session, stored.APPLICANT, "/national/")
        clerk = Browser(session, stored.CLERK)
        with hosted.serving(host.command, env, host.origin):
            run = runs.request("case-elsewhere", applicant.credentials())
            hosted.wait_for(lambda: host.status(run)["state"] == "blocked", 90)
            assert host.status(run)["reason"] == "recipient-sign-in-issuer-missing"
            access, = runs.access(run).values()
            document = access["document"]
            grant, = runs.grants(document)
            assert grant["grantee"]["subject"] == stored.APPLICANT
            clerk.read(service.documents, document, grant["versionId"], expected=(404,))
            assert not delivery.inbox(service)
        corrected, _ = stored.configuration(service, root / "flow", env, owners, directory)
        with hosted.correct_list(host, corrected, root):
            host.reconcile(run)
            same, version, grants = runs.given(run, outside["national"].issuer)
            assert same == document and grants[stored.APPLICANT]["id"] == grant["id"]
            assert clerk.read(service.documents, document, version) == letter
            assert not delivery.inbox(service)
            print("Row four names the clerk's sign-in provider. One grant opens the same letter", flush=True)
            journey(runs, session, service.documents, letter, outside)


def journey(runs, session, store, letter, outside):
    applicant, stranger = (Browser(session, subject) for subject in (stored.APPLICANT, stored.STRANGER))

    credentials = applicant.credentials()
    run = runs.request("case-open", credentials)
    repeated = runs.request("case-late", credentials, expected=(409,))
    assert repeated["code"] == "flow.start.context-used", repeated["code"]
    print("One call of the function starts one case. The same context starts no second one", flush=True)

    document, version, _ = runs.given(run)
    assert applicant.read(store, document, version) == letter
    stranger.read(store, document, version, expected=(404,))
    print("The person whom Session named opens the letter. Another person gets a 404", flush=True)

    national, partner = (Browser(session, stored.APPLICANT, f"/{kind}/") for kind in outside)
    run = runs.request("case-dated", national.credentials())
    document, version, _ = runs.given(run, outside["national"].issuer)
    assert national.read(store, document, version) == letter
    for other in (partner, applicant):
        other.read(store, document, version, expected=(404,))
    print("Only the person at the sign-in provider that started the case opens the letter", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    exercise(parser.parse_args())
