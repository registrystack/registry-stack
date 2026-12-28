# SPDX-License-Identifier: Apache-2.0
"""One local issuer and an independently authenticated filing in a fresh BReg."""
from contextlib import contextmanager
import json
import os
import shutil
import subprocess
import sys
import uuid

import register_runs as register
from projects import PRODUCTS, project, read, write
from services import Owners, PLATFORM, exchange

SAMPLE = PRODUCTS / "evidence/examples/standalone"
SOURCE = PRODUCTS / "evidence/tests/fixtures/serve-source.py"
DEFINITION = "adult-status"
PURPOSE = "age-check"
AUDIENCE = "urn:example:audience:standalone-app"
RESOURCE = "urn:example:resource:standalone-evidence"
FIELDS = {"binding": "subjectBinding", "selector": "selector", "filingRef": "filingRef",
          "asset": "credentialRef"}
SYSTEM = ["submitterIssuer", "submitterClaim", "submitterSubject", "firstSubmittedAt"]


@contextmanager
def source(port, issuer, *, unavailable=False):
    token = issuer.source / ".generated/secrets/synthetic-source-token"
    args = [sys.executable, SOURCE, "--port", str(port), "--token-file", token]
    if unavailable:
        args.append("--person-source-unavailable")
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        assert process.stdout.readline().strip() == b"Synthetic source ready on loopback"
        exchange(f"http://127.0.0.1:{port}", "/healthz")
        yield
    finally:
        process.terminate()
        process.wait(timeout=10)
        process.stdout.close()


@contextmanager
def issuer(root, binaries, port):
    """Use the product's authored project, real signer and disposable rstack dev issuer."""
    directory = shutil.copytree(SAMPLE, root / "issuer")
    # The public client-registration tree has required modes even under a private umask.
    access = directory / "access"
    for path in (access, *access.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    plan = read(directory / "dev.yaml")
    del plan["sourceMocks"], plan["askOnStart"]
    plan["journeyFile"] = "dev-discovery-journeys.yaml"
    write(directory / "dev.yaml", plan)
    target = read(directory / "local-target.yaml")
    endpoint = target["connections"]["synthetic-register"]["endpoints"]["register"]
    endpoint["origin"] = f"http://127.0.0.1:{port}"
    target["authentication"]["oidc"]["requiredScopes"] = ["evidence:invoke"]
    write(directory / "local-target.yaml", target)
    secrets = directory / ".generated/secrets"
    for kind, flag, path in (("signing", "--output-dir", secrets),
                             ("secret", "--output", secrets / "audit-hmac-key"),
                             ("secret", "--output", secrets / "subject-binding-hmac-key"),
                             ("token", "--output", secrets / "synthetic-source-token")):
        subprocess.run([binaries / "evidencectl", "keygen", kind, flag, path],
                       check=True, capture_output=True, timeout=30)
    state = root / "issuer-runs"
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
    env.update(RSTACK_DEV_STATE_DIR=str(state), RSTACK_EVIDENCE_BIN=str(binaries / "evidence"),
               RSTACK_EVIDENCECTL_BIN=str(binaries / "evidencectl"),
               EVIDENCE_BIN=str(binaries / "evidence"))
    try:
        owner = Owners(directory, binaries, env)
        yield owner
    finally:
        for run in PLATFORM["live_runs"](state):
            PLATFORM["dev"](binaries, env, directory, "stop", run.name)
        PLATFORM["nothing_left_behind"](state)


def ctl(owner, *args):
    reply = subprocess.run([owner.bin_dir / "evidencectl", *args], env=owner.env,
                           capture_output=True, timeout=45, check=False)
    if reply.returncode:
        raise RuntimeError(f"evidencectl {args[0]} failed ({reply.returncode})")


def prepare(root, owner, alias, selector):
    """Retain only the owner's pre-response verification context as the trust source."""
    cred, = owner.dev("token", owner.run, "--as", "caller")["credentials"]
    ctl(owner, "request", "prepare", "--definition", DEFINITION, "--posture", "development",
        "--evidence-url", owner.origins["evidence"], "--header", "@" + cred["header_file"],
        "--runtime-config", owner.report["runtimeConfigs"]["evidence"], "--purpose", PURPOSE,
        "--subject", "subject:record-id=" + selector, "--name", alias, root)
    directory = root / ".evidence/requests" / alias
    context = json.loads((directory / "verification.json").read_text())
    return directory, context


def probe(owner, directory, answer):
    """Check both registered problems and validate signed Booleans with the real verifier."""
    request = json.loads((directory / "request.json").read_text())
    status, data, _ = owner.request("evidence", "/v1/evidence", "caller", method="POST",
                                    body=request, headers={"Accept": "application/jose+json"},
                                    expected=(200, 422, 503))
    if type(answer) is bool:
        assert status == 200
        response = directory / "response.json"
        response.write_text(json.dumps(data))
        response.chmod(0o600)
        output = directory / "verified.json"
        ctl(owner, "verify", response, "--context", directory / "verification.json", "--output", output)
        result = json.loads(output.read_text())
        value, = result["supportedValues"]
        assert value["value"] is answer and result["purpose"] == PURPOSE
    else:
        assert (status, data["code"]) == ((422, "evidence.unavailable") if answer is None
                                           else (503, "source.unavailable"))


def filing_project(root, binaries, _):
    """Keep the human filing guard and its system-populated initiator fields."""
    directory = project(root, "renewal", None, binaries)
    dev = read(directory / "dev.yaml")
    del dev["externalBreg"]
    write(directory / "dev.yaml", dev)
    model = read(directory / "breg/registry.yaml")
    record = model["recordTypes"]["licence"]
    del record["hooks"]
    create = model["actions"]["create_licence"]
    guard = model["actions"]["renew_licence"]["commitGuards"]["approval"]
    reader = model["accessProfiles"]["licensing_read"]["permissions"]["records"][0]
    for name, field in FIELDS.items():
        ident = {"filingRef": "filing-ref"}.get(name, name)
        entry = register._field(ident, "string", api=field, minimumLength=1, maximumLength=200)
        record["fields"].append(entry)
        create["inputs"].append(entry)
        create["plan"]["effects"][0]["set"][ident] = dict(fromInput=ident)
        reader["readableFields"].append(ident)
        guard["subjectFields"].append(ident)
    write(directory / "breg/registry.yaml", model)
    return directory


def file(register_owner, binding, selector, filing_ref, asset):
    """Create and submit via BReg Actions, then check exactly what the read grant sees."""
    def invoke(action, body):
        path = "/v1/actions/" + action
        key = str(uuid.uuid4())
        receipt = register_owner.request("breg", path, "clerk", method="POST", key=key, body=body)[1]
        repeat = register_owner.request("breg", path, "clerk", method="POST", key=key,
                                        body={"lookupReceipt": body})[1]
        assert receipt == repeat
        return receipt["results"]["licence"]

    details = dict(subjectBinding=binding, selector=selector, filingRef=filing_ref, credentialRef=asset)
    issued = invoke("create_licence", dict(input=dict(registrationNumber=str(uuid.uuid4()),
                                                     category="retail", currentExpiry=register.CURRENT,
                                                     **details)))
    record = issued["recordId"]
    conditions = register_owner.request("breg", "/v1/actions/file_renewal/target-conditions", "clerk",
                                        method="POST", body=dict(input=dict(licenceId=record)))[1]
    filed = invoke("file_renewal", dict(input=dict(licenceId=record, proposedExpiry="2029-01-31"),
                                        preconditions=conditions["preconditions"]))
    assert filed["recordId"] == record and filed["revision"] == 2
    row = register_owner.request("breg", f"/v1/records/licences/{record}?accessProfile=licensing_read",
                                 "read-worker")[1]["data"]
    assert row["revisionId"] == "2" and row["recordId"] == record
    assert all(row["domainData"][k] == v for k, v in details.items())
    assert all(row["domainData"][k] for k in SYSTEM)
    return dict(recordId=record, revision=2)
