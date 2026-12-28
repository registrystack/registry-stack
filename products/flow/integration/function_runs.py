# SPDX-License-Identifier: Apache-2.0
"""Exercise a pinned JavaScript Function through the stock SDK machine gateway.

Use Node 24, npm ci and npm run build in clients/typescript, then npm ci
--omit=dev --ignore-scripts in deploy/examples/business-registration.
Run python3 -B function_runs.py --bin-dir STACK_BIN --flow-bin-dir FLOW_BIN
with FLOW_PG_BIN set. The optional --owner-only check needs no Flow or PG.
The deployment host startup test is separate from preview gateway traffic.
"""

import argparse
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import selectors
import subprocess
import tempfile
import time

import jwt
import yaml
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path(__file__).resolve().with_suffix("")
STACK = HERE.parents[3]
SERVICE = "estimates"
HANDLER = "round_amount"
FORMAT = "id.registrystack.org/formats/flow"
WORKER = "quotation-worker"
CASES = {"zero": (0, 0), "round": (299, 200), "maximum": (1_000_000, 1_000_000)}


def project(root, pin):
    """Use one native provider contract, including the reviewed exported bundle."""
    source = root / "calculator"

    def write(path, kind, **data):
        target = source / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(dict(apiVersion=f"{FORMAT}/{kind}/v1alpha2",
                                          kind="Flow" + kind.title(), **data), indent=2) + "\n")

    estimate = dict(file="processes/round.bpmn", runDeadlineDays=1,
                    callers=dict(machine=dict(roles=["counter-intake"])),
                    asService=dict(role=WORKER, products=["analytics"]))
    provider = "functions." + SERVICE
    write("flow.yaml", "project", project=dict(id="calculator", version="1"),
          processes=dict(estimate=estimate), connections=dict(intake="service.quote", analytics=provider))
    (source / "processes").mkdir()
    shutil.copyfile(HERE / "round.bpmn", source / "processes/round.bpmn")
    amount = dict(type="integer", minimum=0, maximum=1_000_000, basis="confirmed")
    write("contracts/providers/service.quote.json", "provider", provider="service.quote", version="1",
          requests=dict(quote=dict(version="1", fields=dict(amount=amount))))
    op = dict(activity="call-external", recipient=SERVICE, purpose="quotation", function=pin,
              settings=dict(version="1"), inputs=dict(amount=amount),
              origins=dict(amount=dict(group="quote", field="amount", start=True)),
              outputs=dict(status=dict(type="code", codes=["computed"], basis="derived"),
                           rounded=dict(amount, basis="derived", publish=True)),
              recovery=dict(method="read", protection="none", maximumAttempts=1,
                            retryDelaySeconds=1, windowSeconds=30, evidenceSeconds=86400))
    write(f"contracts/providers/{provider}.json", "provider", provider=provider, version="1",
          operations={HANDLER: [op]})
    for name, (value, result) in CASES.items():
        call = dict(step="round", operation="analytics." + HANDLER, values=dict(amount=value))
        write(f"examples/{name}.json", "example", process="estimate", input=dict(amount=value),
              events=[dict(step="round", response=dict(status="computed", rounded=result))],
              expect=dict(calls=[call], end="quoted", output=dict(rounded=result)))
    return source


def export(root, stack, binaries):
    """Build the operator's export with the stock rstack generator and locked client."""
    client = stack / "clients/typescript"
    starter = stack / "products/platform/examples/service-previews/business-registration"
    source = root / "service"
    shutil.copytree(starter / "project", source / "project")
    shutil.copytree(HERE / HANDLER, source / "functions" / HANDLER)
    (source / "node_modules/@registrystack").mkdir(parents=True)
    (source / "node_modules/@registrystack/client").symlink_to(client.resolve(), target_is_directory=True)
    shutil.copyfile(starter / "package.json", source / "package.json")
    (source / "web/public").mkdir(parents=True)
    (source / "web/public/index.html").write_text("<title>Estimates</title>\n")
    (source / "web/src").mkdir()
    (source / "web/src/page.ts").write_text("export {}\n")
    shutil.copyfile(starter / "web/tsconfig.json", source / "web/tsconfig.json")

    def load(file):
        return yaml.safe_load((starter / file).read_text())

    def save(file, value):
        (source / file).write_text(yaml.safe_dump(value, sort_keys=False))

    service = load("service.yaml")
    service["service"]["publicService"] = SERVICE
    service["roles"] = dict(registrar=service["roles"]["registrar"])
    service["functions"] = {HANDLER: dict(callers=dict(machine={}),
                                          limits=dict(timeoutSeconds=5, bodyBytes=4096))}
    save("service.yaml", service)
    save("manifest.yaml", dict(public_services=[dict(id=SERVICE, title="Estimates")]))
    dev = load("dev.yaml")
    dev["people"] = dict(registrar=dev["people"]["registrar"])
    dev["preview"]["actors"] = dict(registrar={})
    save("dev.yaml", dev)
    journeys = load("dev-journeys.yaml")
    journeys["journeys"] = journeys["journeys"][:1]
    save("dev-journeys.yaml", journeys)
    target = root / "bundle"
    env = dict(PATH=os.environ["PATH"], HOME=str(root), RSTACK_BREGCTL_BIN=str(binaries / "bregctl"),
               RSTACK_DEV_STATE_DIR=str(root / "state"))
    command = [binaries / "rstack", "--format", "json", "dev", "export-preview", source, "--output", target]
    report = json.loads(subprocess.check_output(command, cwd=root, env=env, timeout=90))
    assert report["status"] == "exported"
    return dict(service=SERVICE, handler=HANDLER, bundleDigest="sha256:" + report["bundleDigest"])


@contextmanager
def machine(root, pin):
    """Match the SDK machine gateway's test issuer with one disposable service client."""
    from services import loopback

    private = ec.generate_private_key(ec.SECP256R1())
    issuer = "https://estimates.example.test"
    audience = f"urn:registry:service:{pin['service']}:functions"
    client = pin["service"] + "-functions-caller"
    public = dict(issuer=issuer, jwk=json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private.public_key())))

    def credential(**overrides):
        now = int(time.time())
        claims = dict(iss=issuer, aud=audience, client_id=client, registry_actor_kind="service",
                      scope="function:" + pin["handler"], iat=now, exp=now + 300)
        claims.update(overrides)
        return jwt.encode(claims, private, algorithm="ES256", headers={"typ": "at+jwt"})

    command = ["node", HERE / "machine.mjs", root / "bundle", pin["bundleDigest"].removeprefix("sha256:"),
               pin["service"], pin["handler"]]
    with subprocess.Popen(command, cwd=root, env={"PATH": os.environ["PATH"]},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as host:
        try:
            print(json.dumps(public), file=host.stdin, flush=True)
            with selectors.DefaultSelector() as selector:
                selector.register(host.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=30):
                    raise TimeoutError("Function gateway did not become ready")
            ready = json.loads(host.stdout.readline())
            origin = ready.pop("origin")
            loopback(origin)
            assert ready == pin, "running service differs from the approved deployment"
            results = []
            yield origin, credential, results
        finally:
            host.stdin.close()
            try:
                code = host.wait(timeout=10)
            except subprocess.TimeoutExpired:
                host.terminate()
                raise
            if code:
                raise RuntimeError(f"Function gateway exited with {code}")
        results.extend(json.loads(host.stdout.readline()))


def verify_machine(origin, credential, pin):
    from services import exchange

    key = "quotation-request"
    tag = '"' + pin["bundleDigest"][7:19] + '"'

    def send(expected, amount, *, request_key=key, revision=tag, extra=None, **claims):
        headers = {"Authorization": "Bearer " + credential(**claims), "If-Match": revision}
        if request_key:
            headers["Idempotency-Key"] = request_key
        body = {"amount": amount, **(extra or {})}
        return exchange(origin, "/api/machine/functions/" + HANDLER, headers,
                        method="POST", body=body, expected=(expected,))

    observed = []
    for name, (amount, rounded) in CASES.items():
        _, result, headers = send(200, amount, request_key=name)
        assert result == dict(status="computed", rounded=rounded)
        assert headers["ETag"] == tag and headers["Idempotency-Key"] == name
        assert len(headers["Registry-Call-Id"]) == 32
        observed.append(dict(callId=headers["Registry-Call-Id"], key=name))
    send(401, 299, client_id="not-assigned")
    send(401, 299, scope="function:other")
    send(401, 299, aud="urn:registry:service:other:functions")
    send(400, 299, request_key=None)
    send(412, 299, revision='"other"')
    for invalid in (-1, 1_000_001, 0.1, None, "99", True):
        send(400, invalid)
    send(400, 299, extra=dict(unknown=3))
    print("Reference host accepted the full pin and refused a changed digest.", flush=True)
    print("Stock preview gateway served", len(CASES), "positive and 12 negative cases.", flush=True)
    return observed


def hosted_runs(args, root, source, pin, gateway, credential):
    import hosted
    import issuance_runs
    import licensing
    import psycopg
    import upgrade
    from projects import write, read
    from services import exchange

    flow = args.flow_bin_dir / "flow"
    report = licensing.report(flow, "test", source)
    assert report["simulation"]["passed"] == len(CASES) and report["simulation"]["liveCalls"] == 0
    with ExitStack() as stack:
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        env.update(hosted.operator(documents=True))
        digest = upgrade.build(flow, source, root / "package", env)
        assert digest == report["digest"]
        providers = {}
        for alias, identity in read(source / "flow.yaml")["connections"].items():
            data = (source / "contracts/providers" / (identity + ".json")).read_bytes()
            ref = alias.upper() + "_EXPORT"
            env[ref] = data.decode()
            providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                    expectedDigest="sha256:" + sha256(data).hexdigest())
        choice = dict(settings=dict(version="1"), function=pin)
        grant = dict(hosted.grant(HANDLER, WORKER, "FUNCTION_TOKEN"), variants=[choice])
        providers["analytics"].update(endpoint=gateway, audience=f"urn:registry:service:{SERVICE}:functions",
                                      operations={HANDLER: grant})
        env["FUNCTION_TOKEN"] = credential()
        config = dict(apiVersion=f"{FORMAT}/installation/v1alpha2", kind="FlowInstallation",
                      capabilityVersion=2, secretProviders=dict(environment={}), providers=providers, hooks={})
        write(root / "installation.yaml", config)
        roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
                 WORKER: hosted.role(functions=[HANDLER])}
        host = issuance_runs.create_host(args, root, env, address, origin, None, roles, digest)
        runtime = read(root / "runtime.yaml")
        runtime["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
        write(root / "runtime.yaml", runtime)
        host.cli("migrate")
        plan = host.cli("plan")
        assert plan["packageDigest"] == digest and plan["operations"] == ["analytics." + HANDLER]
        # An installation changed only in the last digit shares the SDK's short
        # version, yet must refuse this exact export before a handler can run.
        wrong = deepcopy(config)
        changed = pin["bundleDigest"][:-1] + ("a" if pin["bundleDigest"][-1] != "a" else "b")
        wrong["providers"]["analytics"]["operations"][HANDLER]["variants"][0]["function"]["bundleDigest"] = changed
        write(root / "changed.yaml", wrong)
        hosted.run(host.command[:-1] + [root / "changed.yaml", "plan"], env, denied=True)
        host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
        print("Flow refused the changed installation. Approved package", digest, flush=True)

        def admit(name, amount):
            headers = {"Authorization": "Bearer " + env["INTAKE"], "Idempotency-Key": name}
            return exchange(origin, "/v1/flows/estimate/runs", headers, method="POST",
                            body=dict(amount=amount), expected=(202,))[1]

        ledger = stack.enter_context(psycopg.connect(
            env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        history = {}
        observed = []
        with upgrade.worker(host, plan):
            for name, (amount, rounded) in CASES.items():
                admission = admit(name, amount)
                final = host.completed(admission, "quoted", None)
                assert host.output(final) == dict(rounded=rounded)
                assert final["occurrences"]["byDisposition"] == {"committed": 1}
                [(key, attempts, inputs, output, evidence)] = ledger.execute(
                    "SELECT operation_key, attempts, request #> '{call,values}', output, evidence "
                    "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='read' AND disposition='committed'",
                    (admission["run"],)).fetchall()
                assert attempts == 1 and inputs == dict(amount=amount)
                assert output == dict(status="computed", rounded=rounded)
                assert evidence["key"] == key and evidence["function"] == pin
                observed.append(dict(key=key, callId=evidence["callId"]))
                history[name] = admission, final["receipt"]
        with upgrade.worker(host, plan):
            for name, (admission, receipt) in history.items():
                assert admit(name, CASES[name][0]) == admission and host.status(admission)["receipt"] == receipt
        assert len({row["key"] for row in observed}) == len(CASES)
        return observed


def exercise(args):
    if not __debug__:
        raise RuntimeError("Enable assertions for the acceptance checks")
    with tempfile.TemporaryDirectory(prefix="flow-functions-") as work:
        root = Path(work)
        pin = export(root, STACK, args.bin_dir)
        print("Exported Function bundle", pin["bundleDigest"], flush=True)
        source = project(root, pin)
        with machine(root, pin) as (origin, credential, results):
            expected = verify_machine(origin, credential, pin)
            if not args.owner_only:
                expected.extend(hosted_runs(args, root, source, pin, origin, credential))
        assert results == expected
        print("Confirmed", len(results), "keyed results at the generated JavaScript handler.", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path, help="directory with rstack and bregctl")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--owner-only", action="store_true", help="run the stock gateway checks without Flow")
    options = parser.parse_args()
    options.bin_dir = options.bin_dir.resolve()
    options.flow_bin_dir = (options.flow_bin_dir or options.bin_dir).resolve()
    if not options.owner_only and not options.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    exercise(options)
