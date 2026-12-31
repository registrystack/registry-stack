# SPDX-License-Identifier: Apache-2.0
"""Run the ThunderID that this repository pins, with the files that the generator wrote for an office.

First the setup of ThunderID, then its command that registers the generated clients, then the server
with the generated resources behind the generated front gateway. Only the certificate in front and the
SQLite files are of this test. The containers and their network carry one label, and only what has
this label is removed.
"""
import http.client
import json
import os
import secrets
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

import yaml

from projects import read, write
from receiver import wait_for
from services import STACK

IMAGE = json.loads((STACK / "crates/registry-thunderid-tooling/thunderid-version.json").read_text())["image"]
GATEWAY = next(part for part in yaml.safe_load_all((STACK / "deploy/identity/front-gateway.yaml").read_text())
               if part["kind"] == "Deployment")["spec"]["template"]["spec"]["containers"][0]
HOME = "/opt/thunderid"
STORES = dict(config="configdb", entity="entitydb", runtime_transient="runtime_transient",
              runtime_persistent="runtime_persistent")


def key_files(name, identifier):
    return dict(id=identifier, cert_file=f"config/certs/{name}.cert", key_file=f"config/certs/{name}.key")


# What the office brings itself: the port, the databases and the keys. `setup.sh` makes the keys.
ENVIRONMENT = dict(
    server=dict(http_only=True, hostname="0.0.0.0", port=8090,
                security=dict(direct_auth_secret="file://config/secrets/direct_auth_secret")),
    database={name: dict(type="sqlite", sqlite=dict(path=f"database/{file}.db")) for name, file in STORES.items()},
    crypto=dict(encryption=dict(key="file://config/certs/crypto.key"),
                password_hashing=dict(algorithm="PBKDF2"),
                keys=[key_files("signing", "default-key"), key_files("ecdsa-signing", "ecdsa-key")]),
    jwt=dict(preferred_key_id="default-key"))


class StayHere(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class ThunderId:
    """The sign-in service of an office. It gives Session the same names as the stand-ins do."""

    scope = ""
    paths = {name: "oauth2/" + path for name, path in dict(
        authorization="authorize", token="token", jwks="jwks", revocation="revoke", endSession="logout").items()}
    # The stand-in keeps a key for a function here. No function runs, and the generator makes the key for pages.
    function_key = {}

    def __init__(self, root, issuer, audience, authority):
        self.root, self.issuer, self.audience = root, issuer, audience
        self.authority = ssl.create_default_context(cafile=authority)
        self.label = "registry-flow-test=" + secrets.token_hex(8)
        self.secret = secrets.token_urlsafe(32)
        self.given, self.tokens = {"ADMIN_PASSWORD": secrets.token_urlsafe(24)}, []
        self.port = self.server = None
        for folder in (root, *(root / name for name in ("database", "certs", "secrets"))):
            folder.mkdir(mode=0o700)

    def docker(self, *args):
        """Show the exit status only, because the setup prints the password of the administrator."""
        result = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True, check=False, timeout=180,
                                env={**os.environ, **self.given})
        assert result.returncode == 0, f"docker {args[0]} ended with status {result.returncode}"
        return result.stdout.strip()

    def run(self, *options, image=IMAGE, command=(), mounts=None):
        binds = (part for host, inside in (mounts or {}).items()
                 for part in ("--mount", f"type=bind,src={host},dst={inside}"))
        return self.docker("run", "--pull", "never", "--label", self.label, "--user", f"{os.getuid()}:{os.getgid()}",
                           *options, *binds, image, *command)

    def own(self):
        """The environment and the files of ThunderID, for the setup and for the server."""
        names = [part for name in self.given for part in ("--env", name)]
        return names, {self.root / name: f"{HOME}/{inside}" for name, inside in dict(
            database="database", certs="config/certs", secrets="config/secrets",
            **{"deployment.yaml": "deployment.yaml"}).items()}

    def install(self, made, passwords):
        """Set ThunderID up once. `passwords` has the values that the receipt of the generator asks for."""
        assert set(json.loads((made / "identity-receipt.json").read_text())["requiredEnvironment"]) == set(passwords)
        generated = read(made / "deployment.yaml")
        write(self.root / "deployment.yaml", {
            **ENVIRONMENT, **generated, "server": {**ENVIRONMENT["server"], **generated["server"]}})
        self.run("--rm", "--entrypoint", "cp", mounts={self.root / "database": "/new"},
                 command=("-r", HOME + "/database/.", "/new"))
        names, mounts = self.own()
        self.run("--rm", *names, mounts=mounts, command=("./setup.sh",))

        self.given.update(passwords)
        names, mounts = self.own()
        # Without this step people sign in, and Session gets no token of its own for Flow.
        schema = made / "registry-schema"
        clients = [schema / "agent-type.yaml", *sorted((schema / "agents").iterdir())]
        self.run("--rm", "--entrypoint", "./thunderid", *names, command=("bootstrap", "--defaults", "/clients"),
                 mounts={**mounts, made / "resources": HOME + "/config/resources",
                         **{file: f"/clients/{file.name}" for file in clients}})

        self.network = self.docker("network", "create", "--label", self.label, self.label.replace("=", "-"))
        self.serve(made)
        front = self.run("--detach", "--network", self.network, "--publish", "127.0.0.1::8080",
                         "--entrypoint", GATEWAY["command"][0], image=GATEWAY["image"],
                         mounts={made / "front-gateway": "/etc/envoy"}, command=GATEWAY["command"][1:])
        self.port = int(self.docker("port", front, "8080/tcp").rpartition(":")[2])
        self.wait()

    def serve(self, made):
        _, mounts = self.own()
        names = [part for name in self.given if name != "ADMIN_PASSWORD" for part in ("--env", name)]
        self.server = self.run("--detach", "--network", self.network, "--network-alias", "thunderid", *names,
                               mounts={**mounts, made / "resources": HOME + "/config/resources"})

    def restart(self, made):
        """Give ThunderID the new resources, and start it again."""
        self.docker("rm", "--force", self.server)
        self.serve(made)
        self.wait()

    def wait(self):
        def ready():
            status, _, body = self.ask(self.browser(), "/.well-known/openid-configuration")
            return status == 200 and json.loads(body)["issuer"] == self.issuer
        wait_for(ready, 60)

    def remove(self):
        """Remove by id what carries the label of this run."""
        mine = ("--quiet", "--no-trunc", "--filter", "label=" + self.label)
        for kind, listed in (("container", ("--all", *mine)), ("network", mine)):
            for identifier in self.docker(kind, "ls", *listed).split():
                self.docker(kind, "rm", *(["--force", "--volumes"] if kind == "container" else []), identifier)

    def keys(self):
        status, _, body = self.ask(self.browser(), "/oauth2/jwks")
        assert status == 200
        return body.decode()

    def browser(self):
        return build_opener(HTTPSHandler(context=self.authority), HTTPCookieProcessor(CookieJar()), StayHere())

    def ask(self, browser, path, body=None):
        request = Request(self.issuer + path, None if body is None else json.dumps(body).encode(),
                          {"Content-Type": "application/json"})
        try:
            answer = browser.open(request, timeout=30)
        except HTTPError as refusal:
            answer = refusal
        with answer:
            return answer.status, answer.headers, answer.read()

    def authorize(self, asked):
        """Answer the sign-in page of ThunderID as a person does. Return where it sends the browser."""
        person = asked["login_hint"]
        asked = {name: value for name, value in asked.items() if name != "login_hint"}
        browser = self.browser()

        def step(path, body):
            status, _, answer = self.ask(browser, path, body)
            assert status == 200, f"{path} answered {person} with HTTP {status}"
            return json.loads(answer)

        status, headers, _ = self.ask(browser, "/oauth2/authorize?" + urlencode(asked))
        page = dict(parse_qsl(urlsplit(headers["Location"] or "").query))
        assert status == 302 and "executionId" in page, f"no sign-in page for {person}: {page.get('error', status)}"
        shown = step("/flow/execute", dict(executionId=page["executionId"]))
        [button] = [action["ref"] for action in shown["data"]["actions"]
                    if action.get("nextNode") == "credentials_auth"]
        proof = {name: shown[name] for name in ("challengeToken",) if shown.get(name)}
        done = step("/flow/execute", dict(
            proof, executionId=shown["executionId"], action=button,
            inputs=dict(username=person, password=self.given[password_name(person)])))
        assert done["flowStatus"] == "COMPLETE", f"ThunderID did not sign {person} in"
        return step("/oauth2/auth/callback", dict(authId=page["authId"], assertion=done["assertion"]))["redirect_uri"]


def password_name(person):
    return person.upper().replace("-", "_") + "_PASSWORD"


@contextmanager
def thunder_id(root, tls, audience, authority):
    """Serve https with the certificate and key in `tls`. ThunderID runs behind it after `install`."""
    class Front(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            size = int(self.headers.get("Content-Length", 0))
            # Nobody listens until the generated gateway runs.
            line = http.client.HTTPConnection("127.0.0.1", office.port, timeout=30)
            try:
                line.request(self.command, self.path, self.rfile.read(size), dict(self.headers))
                answer = line.getresponse()
                body = answer.read()
                self.send_response(answer.status)
                for name in ("Content-Type", "Location", "Set-Cookie"):
                    for value in answer.headers.get_all(name, []):
                        self.send_header(name, value)
            except (OSError, http.client.HTTPException):
                body = b""
                self.send_response(502)
            finally:
                line.close()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Front) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(*tls)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        office = ThunderId(root, f"https://127.0.0.1:{server.server_port}", audience, authority)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield office
        finally:
            office.remove()
            server.shutdown()
            thread.join(timeout=5)
