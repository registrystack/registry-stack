# SPDX-License-Identifier: Apache-2.0
"""Run the quotation examples against a revision-pinned pure Python HTTP read.

Set FLOW_PG_BIN and FLOW_TEST_EXTERNAL_IP to the disposable test machine's
PostgreSQL binaries and existing private interface. Run with
python3 -B python_service.py --flow-bin-dir FLOW_BIN.
"""

import argparse
from base64 import b32encode
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import inspect
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import re
import socket
from socketserver import TCPServer
import subprocess
import tempfile
from threading import Thread

import function_runs
from function_runs import CASES, FORMAT, HANDLER, SERVICE, WORKER

# Full reviewed SHA-256, encoded to fit a LocalId without truncation.
PIN = "rfeq46gqnjaicpv5ce7hn2fwcndgg4gwhlelu5cwlahjwbx7wlcmq"
WAIT = 7


def revision(function):
    digest = sha256(inspect.getsource(function).encode()).digest()
    return "r" + b32encode(digest).decode().lower().rstrip("=")


def round_amount(amount):
    return amount - amount % 100


def round_tens(amount):
    return amount - amount % 10


class Calculator:
    def __init__(self):
        self.calculate = round_amount
        self.calls = []
        self.requests = []
        self.received = 0

    def get(self, target):
        match = re.fullmatch(r"/round_amount/([a-z2-7]+)\?amount=(0|[1-9][0-9]{0,6})", target)
        if not match or (amount := int(match[2])) > 1_000_000:
            return 400, {}
        calculate = self.calculate
        current = revision(calculate)
        self.requests.append((match[1], amount))
        if match[1] != current:
            return 412, {}
        self.calls.append((current, amount))
        return 200, dict(rounded=calculate(amount), revision=current)


def interface(value):
    # The installed transport independently checks the selected destination.
    ip = ip_address(value)
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
    metadata = {"100.100.100.200", "fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe"}
    if "%" in value or str(ip) in metadata or not any(ip in ip_network(net) for net in private):
        raise ValueError("Set FLOW_TEST_EXTERNAL_IP to an existing private test interface")
    return ip


def project(root):
    """Reuse the reviewed quotation inputs, role, BPMN and independent expectations."""
    source = function_runs.project(root, None)
    providers = source / "contracts/providers"

    def update(path, data):
        path.write_text(json.dumps(data, indent=2) + "\n")

    identity = "python." + SERVICE
    manifest = json.loads((source / "flow.yaml").read_text())
    manifest["connections"]["analytics"] = identity
    update(source / "flow.yaml", manifest)
    intake = providers / "service.quote.json"
    contract = json.loads(intake.read_text())
    contract["requests"]["quote"]["fields"]["privateTag"] = dict(type="code", codes=["local-only"], basis="confirmed")
    update(intake, contract)

    path = (providers / f"functions.{SERVICE}.json").rename(providers / f"{identity}.json")
    export = json.loads(path.read_text())
    export["provider"] = identity
    operation, = export["operations"][HANDLER]
    del operation["function"]
    operation["settings"]["version"] = PIN
    operation["outputs"]["revision"] = dict(type="code", codes=[PIN], basis="derived")
    fields = dict(rounded=dict(type="integer", pointer="/rounded"), revision=dict(type="code", pointer="/revision"))
    operation["http"] = dict(type="fixed-read", method="GET", path=f"/{HANDLER}/{PIN}",
                             query=[dict(name="amount", value={"from": "amount"})],
                             headers=dict(Accept=dict(value="application/json")),
                             responses={"200": dict(status="computed", fields=fields)})
    update(path, export)

    process = source / "processes/round.bpmn"
    text = process.read_text().replace('ref="analytics.round_amount" version="1"',
                                       f'ref="analytics.round_amount" version="{PIN}"')
    process.write_text(text.replace('<sequenceFlow id="request" sourceRef="start" targetRef="round"/>',
                                    f'''<intermediateCatchEvent id="delay"><timerEventDefinition>
      <timeDuration>PT{WAIT}S</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <sequenceFlow id="request" sourceRef="start" targetRef="delay"/>
    <sequenceFlow id="ready" sourceRef="delay" targetRef="round"/>'''))
    for name in CASES:
        path = source / f"examples/{name}.json"
        example = json.loads(path.read_text())
        example["input"]["privateTag"] = "local-only"
        example["events"].insert(0, dict(advanceSeconds=WAIT))
        example["events"][-1]["response"]["revision"] = PIN
        disclosure = dict(operation="analytics.round_amount", recipient="estimates", purpose="quotation",
                          settings=dict(version=PIN), fields=["amount"], verifiedInitiator=False)
        example["expect"]["disclosures"] = {"round": disclosure}
        update(path, example)
    return source


def check(flow, source):
    def report(command):
        return json.loads(subprocess.check_output([flow, command, source, "--format", "json"], timeout=30))

    test = report("test")
    assert test["simulation"]["passed"] == len(CASES) and test["simulation"]["liveCalls"] == 0
    review = report("review")["review"]
    assert review["digest"] == test["digest"]
    lines = review["summary"]["services"]["estimate"]["statements"]
    sent, = [line for line in lines if line.startswith("Fields sent to ")]
    action, = [line for line in lines if line.startswith("estimate.round sends to ")]
    assert "estimates for quotation" in action and PIN in action
    assert sent == "Fields sent to estimates at estimate.round — amount from start.amount (confirmed)."
    print(action, sent, flush=True)
    return test["digest"]


@contextmanager
def listener(ip):
    """Serve only this machine, on the selected non-loopback private address."""
    peer = Calculator()

    class Server(TCPServer):
        address_family = socket.AF_INET if ip.version == 4 else socket.AF_INET6

        def verify_request(self, request, address):
            request.settimeout(5)
            return ip_address(address[0]) == ip

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            peer.received += 1
            if (sorted(k.lower() for k in self.headers) != ["accept", "host"]
                    or self.headers["Accept"] != "application/json" or self.headers["Host"] != authority):
                status, result = 400, {}
            else:
                status, result = peer.get(self.path)
            body = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with Server((str(ip), 0), Handler) as server:
        address = str(ip) if ip.version == 4 else f"[{ip}]"
        authority = f"{address}:{server.server_address[1]}"
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://{authority}", peer
        finally:
            server.shutdown()
            thread.join()


def install(args, root, stack, ip, endpoint):
    import hosted
    import issuance_runs
    import upgrade
    from projects import read, write

    flow = args.flow_bin_dir / "flow"
    source = project(root)
    digest = check(flow, source)
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True))
    assert upgrade.build(flow, source, root / "package", env) == digest
    providers = {}
    for alias, identity in read(source / "flow.yaml")["connections"].items():
        data = (source / "contracts/providers" / f"{identity}.json").read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = data.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + sha256(data).hexdigest())
    variant = dict(settings=dict(version=PIN),
                   external=dict(allowedPrivateCidrs=[f"{ip}/{ip.max_prefixlen}"], maximumResponseBytes=512))
    grant = dict(profile=HANDLER, role=WORKER, attemptTimeoutMilliseconds=3000, variants=[variant])
    providers["analytics"].update(endpoint=endpoint, audience="python", operations={HANDLER: grant})
    write(root / "installation.yaml", dict(apiVersion=f"{FORMAT}/installation/v1alpha2",
          kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
          providers=providers, hooks={}))
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(python=[HANDLER])}
    host = issuance_runs.create_host(args, root, env, address, origin, None, roles, digest)
    runtime = read(root / "runtime.yaml")
    runtime["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest and plan["operations"] == ["analytics." + HANDLER]
    host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    print("Approved package", digest, "binding", plan["bindingRevision"], flush=True)
    return host, plan


def exercise(args, ip):
    import psycopg
    import upgrade
    from receiver import wait_for
    from services import exchange

    if not __debug__ or revision(round_amount) != PIN:
        raise RuntimeError("Enable assertions and check the approved calculation revision")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-python-")))
        endpoint, peer = stack.enter_context(listener(ip))
        host, plan = install(args, root, stack, ip, endpoint)
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))

        def admit(name, amount):
            headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": name}
            return exchange(host.origin, "/v1/flows/estimate/runs", headers, method="POST",
                            body=dict(amount=amount, privateTag="local-only"), expected=(202,))[1]

        def state(admission, expected):
            def poll():
                status = host.status(admission)
                assert status["state"] not in ("failed", "completed")
                return status if status["state"] == expected else None
            return wait_for(poll, 60)

        def effect(admission, amount):
            row, = ledger.execute(
                "SELECT operation_key, attempts, request->'call', disposition, output, evidence, reason, next_check "
                "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='read'", (admission["run"],)).fetchall()
            key, attempts, call, disposition, output, evidence, reason, due = row
            assert attempts == 1 and call["version"] == PIN and call["values"] == {"amount": amount}
            assert call["operation"] == "analytics." + HANDLER
            return key, disposition, output, evidence, reason, due

        with upgrade.worker(host, plan):
            admissions = {name: admit(name, amount) for name, (amount, _) in CASES.items()}
            receipts = {}
            for name, admission in admissions.items():
                amount, rounded = CASES[name]
                final = host.completed(admission, "quoted", None)
                assert host.output(final) == dict(rounded=rounded)
                assert final["occurrences"]["byDisposition"] == {"committed": 1}
                key, disposition, output, evidence, _, _ = effect(admission, amount)
                assert disposition == "committed" and output == dict(status="computed", rounded=rounded, revision=PIN)
                assert evidence["key"] == key and evidence["recipient"] == SERVICE and evidence["responseDigest"]
                receipts[name] = final["receipt"]

            pending = admit("changed-revision", 299)
            waiting = state(pending, "waiting")
            assert waiting["waitingFor"] == "timer" and waiting["dueAt"] and not waiting["receipt"]
            peer.calculate = round_tens
            assert ledger.execute(
                "SELECT state='waiting' AND due_at>clock_timestamp() AND NOT EXISTS "
                "(SELECT 1 FROM registry_flow.flow_effects WHERE run_id=r.run_id) "
                "FROM registry_flow.flow_runs r WHERE run_id=%s", (pending["run"],)).fetchone() == (True,)
            print("Changed owner during durable wait to", revision(peer.calculate), flush=True)

        with upgrade.worker(host, plan):
            for name, admission in admissions.items():
                assert admit(name, CASES[name][0]) == admission
                assert host.status(admission)["receipt"] == receipts[name]
            assert admit("changed-revision", 299) == pending
            blocked = state(pending, "blocked")
            # A plain read has no proof of who refused the revision, so the refusal only uses the attempt.
            assert blocked["reason"] == "attempt-budget" and not blocked["receipt"] and not blocked["outcome"]
            assert effect(pending, 299)[1:] == (None, None, None, "attempt-budget", None)

        expected = sorted((PIN, amount) for amount, _ in CASES.values())
        assert sorted(peer.calls) == expected
        assert peer.received == len(CASES) + 1
        assert sorted(peer.requests) == sorted(expected + [(PIN, 299)])
        print("GET attempts", peer.received, "calculations", len(peer.calls),
              "unchanged terminal receipts", len(receipts), "held", blocked["reason"], flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    options = parser.parse_args()
    options.flow_bin_dir = options.flow_bin_dir.resolve()
    if not options.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    try:
        private_ip = interface(os.getenv("FLOW_TEST_EXTERNAL_IP", ""))
    except ValueError:
        parser.error("set FLOW_TEST_EXTERNAL_IP to an existing private test interface")
    exercise(options, private_ip)
