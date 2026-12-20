# SPDX-License-Identifier: Apache-2.0
"""Carry a real reviewed-notice run across local development process changes."""

from argparse import ArgumentParser
from contextlib import ExitStack, contextmanager
from email import message_from_bytes, policy
from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
from socketserver import StreamRequestHandler, TCPServer
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from types import SimpleNamespace
from uuid import uuid4

import yaml

from bench import PreparedService, servers
from common import Issuer
from database import cluster
from peer import token_service
from qualify import closed
from qualify_installation import cli, invoke
from services import PRODUCTS, activate_breg, client_key, role, tool, write

FLOW = "reviewed-notice"
SOURCE = PRODUCTS / "coordinator/examples/reviewed-notice-service"
REFERENCE = PRODUCTS.parent / "deploy/examples/business-registration/reviewed-notice"
SNAPSHOT = {
    "applicantName": "Amina Example",
    "benefitProgram": "housing-support",
    "requestedAmount": 1200,
}
ADDRESS = "amina@example.invalid"


def load_fixture():
    scripts = PRODUCTS / "coordinator/scripts"
    spec = importlib.util.spec_from_file_location(
        "real_services", scripts / "test-real-services.py"
    )
    fixture = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(scripts))
    try:
        spec.loader.exec_module(fixture)
    finally:
        sys.path.pop(0)
    return fixture


native = load_fixture()


class Sink(StreamRequestHandler):
    """Accept just the synthetic envelope on loopback. Never forward mail."""

    timeout = 5

    def handle(self):
        self.wfile.write(b"220 localhost\r\n")
        for verb in (
            b"EHLO ",
            b"MAIL FROM:<notices@example.invalid>",
            b"RCPT TO:<amina@example.invalid>",
            b"DATA",
        ):
            if not self.rfile.readline(1024).lower().startswith(verb.lower()):
                self.wfile.write(b"550 refused\r\n")
                return
            self.wfile.write(
                b"354 send\r\n" if verb == b"DATA" else b"250 localhost\r\n"
            )
        body = bytearray()
        while len(body) < 65536:
            line = self.rfile.readline(2048)
            if not line:
                return
            if line == b".\r\n":
                self.server.mail.append(
                    message_from_bytes(bytes(body), policy=policy.default)
                )
                if self.server.lose_reply:
                    # The effect happened. The sender never receives its 250.
                    return
                self.wfile.write(b"250 accepted\r\n")
                if self.rfile.readline(1024) == b"QUIT\r\n":
                    self.wfile.write(b"221 bye\r\n")
                return
            body.extend(line)


@contextmanager
def mailbox(*, lose_reply=False):
    with TCPServer(("127.0.0.1", 0), Sink) as server:
        server.mail = []
        server.lose_reply = lose_reply
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1], server.mail
        finally:
            server.shutdown()
            worker.join()


def check_mail(messages, application, output):
    assert len(messages) == 1, "expected exactly one captured notice"
    message = messages[0]
    result = output["resultId"]
    assert str(message["Message-ID"]) == f"<{output['messageId']}@example.invalid>"
    assert (
        str(message["To"]) == ADDRESS
        and str(message["Subject"]) == "Application approved"
    )
    assert (
        message.get_body().get_content().strip()
        == f"Application {application} was approved in review {result}"
    )


def connect(stack, keys, issuer, connection, url):
    connection["baseUrl"] = url
    auth = connection["authorization"]
    client = auth["clientId"]
    (scope,) = auth["scopes"]
    resource = auth["resource"]
    key = client_key(keys / auth["signingKeyRef"].removeprefix("secret:file/"))
    issue = partial(
        issuer.token, resource, client, scope=scope, registry_actor_kind="service"
    )
    endpoint = stack.enter_context(
        token_service(key, resource, issue, client=client, scope=scope)
    )
    auth.update(clientAssertionAudience=endpoint, tokenEndpoint=endpoint + "/token")


def prepare(root, bins, databases, stack, smtp_port):
    # Keep all project inputs within the declaration's directory. The reference
    # service points at its sibling workflow, which needs a local policy pin.
    source = shutil.copytree(SOURCE, root / "service")
    path = source / "service.yaml"
    declaration = yaml.safe_load(path.read_text())
    declaration["products"]["coordinator"]["projects"][FLOW]["path"] = "coordinator"
    path.write_text(yaml.safe_dump(declaration, sort_keys=False))
    project = source / "coordinator"
    project.mkdir()
    for file in ("workflow.yaml", "functions.rhai"):
        shutil.copyfile(SOURCE.parent / FLOW / file, project / file)
    policy_report = tool(bins / "caseworkctl", "check", source / "casework")
    (binding,) = policy_report["policyBindings"]
    native.bind_review_policy(project, binding)
    policy = yaml.safe_load((source / "casework/casework.yaml").read_text())
    issuer = Issuer(policy["trustedProducers"]["coordinator"]["issuer"])
    completion_key = secrets.token_hex(32)
    fixtures = PreparedService(path, {})
    names = ("breg", "casework", "messaging", "coordinator")
    ports = dict(zip(names, native.free_ports(len(names)), strict=True))
    coordinator_url = f"http://127.0.0.1:{ports['coordinator']}"
    for name, port in ports.items():
        directory = root / name
        keys = directory / "secrets"
        keys.mkdir(mode=0o700, parents=True)
        cfg = yaml.safe_load((REFERENCE / f"{name}-runtime.yaml").read_text())
        cfg["secretProviders"]["file"]["root"] = str(keys)
        cfg["database"].pop("caBundleRef")
        cfg["database"]["transport"] = "loopback-plaintext"
        deployment = cfg.get("deployment", cfg)
        bind = f"127.0.0.1:{port}"
        deployment["listener"] = {"bind": bind}
        if name != "breg":
            deployment["listener"]["tlsTermination"] = "loopback-plaintext"
        auth = deployment["authentication"]
        entry = auth.get("oidc", auth)["issuers"]["thunderid"]
        entry.update(
            issuer=issuer.issuer,
            jwksSource={"type": "static", "documentRef": "secret:file/jwks"},
        )
        write(keys / "jwks", json.dumps(issuer.jwks))
        client = SimpleNamespace(
            config=directory / "runtime.yaml",
            url="http://" + bind,
            ready="http://" + bind + "/ready",
            token=partial(issuer.token, entry["audience"]),
            issuer=issuer.issuer,
        )
        fixtures[name] = client
        ctl = bins / f"{name}ctl"
        audit = str(directory / "audit.ndjson")
        if name != "coordinator":
            cfg["audit"]["path"] = audit
            write(keys / "audit-key", secrets.token_hex(32))
        if name == "breg":
            write(keys / "cursor-key", secrets.token_hex(32))
            cfg["package"]["root"] = str(directory / "build/package")
            claims = yaml.safe_load((source / "breg/tests/journeys.yaml").read_text())[
                "journeys"
            ][0]["steps"][0]["claims"]
            intake = client.token(
                claims["principal"],
                client_id=claims["requesterClient"],
                scope=" ".join(claims["scopes"]),
                registry_actor_kind=claims["actorKind"],
            )
            activate_breg(
                directory, ctl, databases[name], source / name, cfg, {"intake": intake}
            )
            continue
        write(keys / "migration-database-url", databases[name])
        write(keys / "runtime-database-url", role(databases[name], f"{name}_runtime"))
        package = directory / "package"
        packaged = tool(ctl, "package", source / name, "--output", package)
        if name == "coordinator":
            deployment["auditFile"] = audit
            for key in ("audit-key", "state-key-1", "admission-key"):
                write(keys / key, b"\0" + os.urandom(31))
            deployment["workflows"][FLOW]["package"] = {
                "root": str(package),
                "expectedDigest": packaged["packageDigest"],
            }
            for alias, target in (
                ("applications", "breg"),
                ("review", "casework"),
                ("notices", "messaging"),
            ):
                connect(
                    stack, keys, issuer, cfg["connections"][alias], fixtures[target].url
                )
        else:
            cfg["package"]["root"] = str(package)
            if name == "messaging":
                cfg["providers"]["mail-relay"]["port"] = smtp_port
            else:
                cfg["destinations"]["hooks"]["coordinator"]["url"] = (
                    coordinator_url + "/v1/review-completions"
                )
        if name in ("casework", "coordinator"):
            write(keys / "review-completion-key", completion_key)
        write(client.config, cfg)
        tool(
            ctl, "apply", "--posture", "development", "--runtime-config", client.config
        )
        (keys / "migration-database-url").unlink()
    return fixtures


def match(item):
    return {"If-Match": f'"{item["revision"]}"', "Idempotency-Key": str(uuid4())}


def bootstrap(casework):
    admin = casework.token(
        "review-admin", scope="casework:admin", registry_actor_kind="human"
    )
    directory = casework.url + "/v1/directory"
    current = native.http("GET", directory + "?accessProfile=administrator", admin)
    native.http(
        "POST",
        directory + "/bootstrap?accessProfile=administrator",
        admin,
        {
            "teamId": "reviewers",
            "queueId": "applications",
            "supervisors": [],
            "staff": [{"issuer": casework.issuer, "subject": "review-desk"}],
        },
        match(current),
    )


def approve(casework, application):
    staff = casework.token(
        "review-desk", scope="casework:staff", registry_actor_kind="human"
    )
    tasks = casework.url + "/v1/review-tasks"
    page = native.http("GET", tasks + "?queue=applications&accessProfile=staff", staff)
    (item,) = page["items"]
    assert item["state"] == "open"
    task = tasks + "/" + item["taskId"]
    context = native.http("GET", task + "/context?accessProfile=staff", staff)
    assert context["requesterReference"] == application
    assert context["context"]["snapshot"] == SNAPSHOT
    native.http("POST", task + "/claim?accessProfile=staff", staff, headers=match(item))
    current = native.http("GET", task + "?accessProfile=staff", staff)
    native.http(
        "POST",
        task + "/decisions?accessProfile=staff",
        staff,
        {"decision": {"type": "approve", "outcome": "approved"}},
        match(current),
        (204,),
    )


def start(root, bins, service):
    register = service["breg"]
    token = register.token(
        "application-intake",
        scope="registry:applications:file",
        registry_actor_kind="service",
    )
    record = native.http(
        "POST",
        register.url + "/v1/records/applications?accessProfile=intake",
        token,
        {"data": {**SNAPSHOT, "email": ADDRESS, "noticeAllowed": True}},
        {"Idempotency-Key": str(uuid4())},
        (201,),
    )
    application = record["data"]["recordId"]
    output = root / "input.json"
    with TemporaryDirectory(dir=root) as private:
        token_file = write(Path(private) / "token", token)
        subprocess.run(
            [
                bins / "examples/reviewed-notice-input",
                "--breg-url",
                register.url,
                "--record-id",
                application,
                "--access-profile",
                "intake",
                "--token-file",
                token_file,
                "--output",
                output,
            ],
            env={**os.environ, "REGISTRY_STACK_POSTURE": "development"},
            timeout=30,
            capture_output=True,
            check=True,
        )
    coordinator = service["coordinator"]
    starter = coordinator.token(
        "application-intake", scope="coordinator:start", registry_actor_kind="service"
    )
    contract = native.http("GET", coordinator.url + "/v1/workflows/" + FLOW, starter)
    assert contract["workflow"] == FLOW
    request = {
        "workflow": FLOW,
        "workflowRevision": contract["workflowRevision"],
        "input": json.loads(output.read_text()),
    }
    submit = partial(
        native.http,
        "POST",
        coordinator.url + "/v1/runs",
        starter,
        request,
        {"Idempotency-Key": str(uuid4())},
    )
    return application, submit, submit()["runId"]


def progress(coordinator, run_id, *, waiting):
    token = coordinator.token(
        "application-intake", scope="coordinator:start", registry_actor_kind="service"
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        run = native.http("GET", coordinator.url + "/v1/runs/" + run_id, token)
        assert run["runId"] == run_id
        if run["state"] != "running":
            assert (
                not waiting
                and run["state"] == "finished"
                and run["outcome"] == "notice-accepted"
            ), "unexpected terminal state"
            return run["output"]
        if waiting and run["step"] == "await-review":
            return None
        time.sleep(0.15)
    raise RuntimeError("the review did not reach its expected state")


def delivery(messaging, messages, application, output, expected="submitted"):
    token = messaging.token(
        "coordinator-notices", scope="messaging:send", registry_actor_kind="service"
    )
    message = output["messageId"]
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status = native.http("GET", messaging.url + "/v1/messages/" + message, token)
        assert status["id"] == message
        if status["status"] == expected:
            check_mail(messages, application, output)
            return
        assert len(messages) <= 1, "unexpected duplicate dispatch"
        time.sleep(0.1)
    raise RuntimeError("the accepted notice did not reach the loopback mail sink")


@contextmanager
def installed(bins, service, layout):
    plan = invoke(cli(bins, service, layout))
    command = cli(bins, service, layout, "run", "--approved", plan["digest"])
    with servers([command], service):
        yield
    closed(service)


def qualify(bins, *, lose_reply=False):
    if not __debug__:
        raise RuntimeError("enable Python assertions")
    os.umask(0o077)
    with TemporaryDirectory(prefix="notice-") as temp, ExitStack() as stack:
        root = Path(temp).resolve()
        db, _ = stack.enter_context(cluster(root))
        port, messages = stack.enter_context(mailbox(lose_reply=lose_reply))
        service = prepare(root, bins, db, stack, port)
        flow = service["coordinator"]
        with installed(bins, service, "split"):
            bootstrap(service["casework"])
            application, submit, run_id = start(root, bins, service)
            progress(flow, run_id, waiting=True)
            assert not messages
        print("Four separate processes stopped at the saved review wait", flush=True)
        with installed(bins, service, "compact"):
            progress(flow, run_id, waiting=True)
            assert not messages
            approve(service["casework"], application)
            output = progress(flow, run_id, waiting=False)
            delivery(
                service["messaging"],
                messages,
                application,
                output,
                "unknown" if lose_reply else "submitted",
            )
        if lose_reply:
            # Establish the outcome at the recipient and match the exact id
            # before settling. An unknown send must never trigger a blind retry.
            check_mail(messages, application, output)
            action = (
                "messages",
                "settle",
                output["messageId"],
                "--posture",
                "development",
                "--runtime-config",
                service["messaging"].config,
                "--outcome",
                "sent",
            )
            tool(bins / "messagingctl", *action)
            tool(bins / "messagingctl", *action, "--apply")
            print(
                "Lost SMTP reply left one unknown delivery, settled from the exact receipt",
                flush=True,
            )
        else:
            print(
                "One process resumed the review and submitted the approved notice",
                flush=True,
            )
        with installed(bins, service, "split"):
            assert submit()["runId"] == run_id
            assert progress(flow, run_id, waiting=False) == output
            delivery(service["messaging"], messages, application, output)
        listing = tool(
            bins / "messagingctl",
            "messages",
            "list",
            "--posture",
            "development",
            "--runtime-config",
            service["messaging"].config,
        )
        assert [item["id"] for item in listing["messages"]] == [output["messageId"]]
        check_mail(messages, application, output)
        print(
            "Restart and replay retained the same result and one local notice",
            flush=True,
        )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", required=True, type=Path)
    parser.add_argument(
        "--lose-reply",
        action="store_true",
        help="drop the SMTP acknowledgement after receipt",
    )
    args = parser.parse_args()
    qualify(args.binaries.resolve(strict=True), lose_reply=args.lose_reply)
