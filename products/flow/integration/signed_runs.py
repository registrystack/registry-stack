# SPDX-License-Identifier: Apache-2.0
"""Run the signed renewal with the official Casework custodian test installation."""
import importlib.util
import json
import threading
import time
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import human_runs as office
import register_runs as register
from projects import PRODUCTS, read, write

# Logical issuer ID only. Signing keys and the token endpoint use fresh ports.
ISSUER = "http://127.0.0.1:49157"
AUDIENCE = "urn:example:licensing-office"
STAFF = {"administrator": "casework:admin", "staff": "casework:staff",
         "relief": "casework:staff", office.WORKER: "casework:request"}


def terms(root):
    location = root / "breg/registry.yaml"
    model = read(location)
    action = model["actions"]["renew_licence"]
    action["inputs"].append(register._field("report", "string", minimumLength=1, maximumLength=16384))
    action["commitGuards"]["approval"].update(resultFields=["new-expiry"], resultFiles=["report"])
    write(location, model)


def custody_fixture():
    source = PRODUCTS / "casework/scripts/report-file-journey.py"
    spec = importlib.util.spec_from_file_location("custody_fixture", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def authority(source, owner, base, register_key):
    """Use a separate, one-run client only for the register's approval lookup."""
    client = base.Key(owner.work / "review-client.pem", "review-client")
    public = jwt.PyJWK.from_dict(client.public).key
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(register_key.public_key(), as_dict=True)
    jwk.update(kid="register-test", use="sig", alg="RS256")
    base.private_file(source / "fixture/review-key", json.dumps(client.private))
    seen = set()
    lock = threading.Lock()

    class Tokens(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/keys":
                self.send_error(404)
                return
            payload = json.dumps({"keys": [jwk]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            if self.path != "/token":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length < 16384:
                self.send_error(400)
                return
            try:
                fields = parse_qs(self.rfile.read(length).decode(), strict_parsing=True)
                claims = jwt.decode(fields["client_assertion"][0], public, algorithms=["ES256"],
                                    issuer=office.WORKER, audience=ISSUER,
                                    options={"require": ["sub", "exp", "jti"]})
                if (claims["sub"] != office.WORKER or fields["resource"] != [AUDIENCE]
                        or fields["scope"] != [STAFF[office.WORKER]]):
                    self.send_error(403)
                    return
                with lock:
                    if claims["jti"] in seen:
                        self.send_error(403)
                        return
                    seen.add(claims["jti"])
            except (KeyError, ValueError, jwt.PyJWTError):
                self.send_error(400)
                return
            payload = json.dumps(dict(access_token=token(base, owner, office.WORKER),
                                      token_type="Bearer", expires_in=300)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Tokens) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield dict(id="licensing", endpoint=owner.casework_origin, profile="licensing_producer",
                       producerId="flow", recoveryDays=90, clientId=office.WORKER,
                       tokenEndpoint=f"http://127.0.0.1:{server.server_port}/token", resource=AUDIENCE,
                       scopes=[STAFF[office.WORKER]], assertionKeyRef="secret:file/review-key")
        finally:
            server.shutdown()
            thread.join(timeout=5)


def token(base, owner, person):
    kind = "service" if person == office.WORKER else "human"
    return base.mint(owner.key, ISSUER, person, AUDIENCE, STAFF[person], kind)


@contextmanager
def launch(root, source, binaries, postgres, *, prepare_custody=None):
    """Start Casework and Documents using native packaging, provisioning and migrations.

    rstack starts the register with its documented external review binding.
    Casework runs separately so its runtime explicitly selects a Document Store.
    """
    base = custody_fixture()
    private = root / "custody"
    private.mkdir(mode=0o700)
    if prepare_custody:
        prepare_custody(private, base)
    owner = base.Journey(private)
    owner.native = str(postgres)
    try:
        owner.infrastructure()
        owner.configure()
        application = read(source / "casework/casework.yaml")
        write(private / "casework/project/casework.yaml", application)
        runtime = read(owner.casework_config)
        runtime["authentication"]["oidc"]["issuers"]["main"].update(
            issuer=ISSUER, audience=AUDIENCE, allowedClients=list(STAFF))
        write(owner.casework_config, runtime)
        owner.install({name: binaries / name for name in ("caseworkctl", "casework", "documentsctl", "documents")})
        with enrollment(source, owner, base) as binding:
            yield binding
    finally:
        owner.close()
        if hasattr(owner, "outside"):
            owner.outside.shutdown()
            owner.outside.server_close()


@contextmanager
def enrollment(source, owner, base):
    """Register the real Casework review endpoint on this private BReg run."""
    # rstack uses RS256 for an external BReg issuer. The separate
    # Casework and Documents runtime fixtures have their own ES256 key.
    register_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with authority(source, owner, base, register_key) as review:
        service = read(source / "service.yaml")
        dev = read(source / "dev.yaml")
        del service["products"]["casework"], dev["audiences"]["casework"], dev["bindings"]
        service["roles"] = {key: role for key, role in service["roles"].items()
                            if "breg" in role["accessProfiles"]}
        dev["people"] = {key: person for key, person in dev["people"].items() if key not in STAFF}
        dev["externalBreg"]["reviewAuthority"] = review
        dev["externalJwksUri"] = review["tokenEndpoint"].removesuffix("/token") + "/keys"
        scenario = read(source / "dev-journeys.yaml")
        scenario["journeys"] = []
        write(source / "dev-journeys.yaml", scenario)
        write(source / "service.yaml", service)
        headers = {p: {"Authorization": "Bearer " + token(base, owner, p)} for p in STAFF}
        profiles = read(source / "breg/registry.yaml")["accessProfiles"]
        for alias, person in dev["people"].items():
            role, = person["roles"]
            profile = profiles[role]
            now = int(time.time())
            bearer = jwt.encode(dict(
                iss=ISSUER, sub=person["subject"], client_id=person["client"], aud=dev["audiences"]["breg"],
                scope=" ".join(profile["requiredScopes"]), registry_actor_kind=profile["actorKind"],
                iat=now, exp=now+300, jti=str(uuid.uuid4()),
                registry_posture="development"), register_key, algorithm="RS256",
                headers={"typ": "at+jwt", "kid": "register-test"})
            headers[alias] = {"Authorization": "Bearer " + bearer}
        base.private_file(source / "fixture/inspector-header",
                          "Authorization: " + headers["inspector"]["Authorization"] + "\n")
        dev["externalBreg"]["schemaTestHeaders"] = {"inspector": "secret:file/inspector-header"}
        write(source / "dev.yaml", dev)
        yield owner.casework_origin, headers
