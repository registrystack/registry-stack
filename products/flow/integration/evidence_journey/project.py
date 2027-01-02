# SPDX-License-Identifier: Apache-2.0
"""Build a v2 project from a native register explanation and fixed Evidence profiles."""
import json
import re
import subprocess

from delivery import digest
from delivery_runs import Journey, confirmed
from licensing import report
from projects import read, write

from .owners import FIELDS, PURPOSE, SYSTEM

PREFIX = "id.registrystack.org/formats/flow/"
WORKER = "filing-worker"
REGISTER = "breg.licensing"
PROVIDER = "evidence.authority"
INTAKE = "service.filing"
READ = dict(projection="filing")
INPUTS = dict(recordId=dict(type="reference"),
              revision=dict(type="integer", minimum=1, maximum=9007199254740991))
RECOVERY = dict(method="read", protection="none", maximumAttempts=2,
                retryDelaySeconds=1, windowSeconds=120, evidenceSeconds=180)
OPERATIONS = {
    "check": ("check-evidence", ["verified", "not-established"]),
    "present": ("request-presentation", ["verified", "declined", "not-verified", "presentation-expired"]),
    "offer": ("offer-credential", ["issued", "offer-expired"]),
    "status": ("check-credential-status", ["current", "suspended", "revoked"]),
    "unchecked": ("check-credential-status", ["not-checked"]),
}


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())


def read_contract():
    origin = dict(group="admission", start=True, trigger=dict(provider=INTAKE, request="request", version="1"))
    ref = dict(type="reference")
    outputs = confirmed(dict(status=dict(type="code", codes=["current"]), filing=ref, applicant=ref))
    return dict(activity="read-record", recipient="licensing", purpose="submitted-record", settings=READ,
                inputs=INPUTS, origins={k: dict(origin, field=k) for k in INPUTS}, recovery=RECOVERY,
                outputs=outputs)


def operation(name, selection):
    activity, codes = OPERATIONS[name]
    outputs = dict(status=dict(type="code", codes=codes))
    requires = ["filing", "applicant"]
    if name in ("check", "present"):
        outputs.update(answer=dict(type="boolean", on=["verified"]),
                       verifiedAt=dict(type="instant", on=["verified"]),
                       usableUntil=dict(type="instant", on=["verified"]))
    if activity == "check-credential-status":
        requires.append("asset")
    recovery, answer = RECOVERY, {}
    if name in ("present", "offer"):
        answer = dict(decision="none")
        recovery = dict(RECOVERY, method="lookup", protection="business-key", settlement="by-key",
                        reconciliationIntervalSeconds=1)
    return dict(activity=activity, recipient="authority", purpose=selection["purpose"], evidence=selection,
                settings=dict(evidence=name), inputs={}, origins={}, outputs=confirmed(outputs),
                requires=[dict(group="record", provider=REGISTER, operation="read", settings=READ, field=k)
                          for k in requires], recovery=recovery, **answer)


def provider(identity, **fields):
    return dict(apiVersion=PREFIX + "provider/v1alpha2", kind="FlowProvider", provider=identity,
                version="1", **fields)


def export_register(root, service, flow):
    """Pin the actual registry revision and derive the private projection through flow export."""
    selection = dict(contract=read_contract(), recordType="licence", inputs={}, outputs=FIELDS)
    write(root / "mapping.json", dict(apiVersion=PREFIX + "mapping/v1alpha2", kind="FlowMapping",
                                        provider=REGISTER, version="1", operations=dict(read=[selection]),
                                        owner=dict(product="breg", project="licensing")))
    write(root / "model.json", report(service.bin_dir / "bregctl", "explain", "model",
                                     service.source / "breg"))
    path = root / "flow/contracts/providers" / (REGISTER + ".json")
    path.parent.mkdir(parents=True)
    result = report(flow, "export", root / "mapping.json", "--owner-report", root / "model.json",
                    "--output", path)
    assert result["digest"] == digest(path.read_bytes())
    live = service.request("breg", "/v1/registry?accessProfile=licensing_read", "read-worker")[1]
    read_op, = read(path)["operations"]["read"]
    assert live["revision"] == read_op["native"]["revision"]
    assert read_op["native"]["outputs"] == FIELDS
    assert all(not read_op["outputs"][k].get("publish") for k in FIELDS)
    return live["revision"]


def author(project, profiles):
    """Use one confirmed read per run. A status after consent is a new owner operation."""
    operations = {k: [operation(k, config["selection"])] for k, config in profiles.items()}
    providers = project / "contracts/providers"
    connections = dict(intake=INTAKE, register=REGISTER)
    if profiles:
        connections["authority"] = PROVIDER
        write(providers / (PROVIDER + ".json"), provider(PROVIDER, operations=operations))
    write(providers / (INTAKE + ".json"),
          provider(INTAKE, requests=dict(request=dict(version="1", fields=confirmed(INPUTS)))))
    paths = {("unchecked_status" if name == "unchecked" else OPERATIONS[name][0].replace("-", "_")):
             [(name, name)] for name in profiles} or {"filing": []}
    if "status" in profiles:
        paths["change"] = [("before", "status"), ("consent", "present"), ("after", "status")]
    processes = {}
    for process, calls in paths.items():
        journey = Journey(process)
        journey.call("load", "register", "read", read_contract())
        for step, name in calls:
            journey.call(step, "authority", name, operations[name][0], sources={"record": "load"})
        journey.end("done")
        path = "processes/" + process + ".bpmn"
        (project / "processes").mkdir(exist_ok=True)
        (project / path).write_text(
            '<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
            'xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:filing" '
            'expressionLanguage="urn:registry:flow:condition:1">\n'
            f'<process id="{process}" isExecutable="true">\n'
            + "\n".join(journey.nodes + journey.edges) + "\n</process></definitions>\n")
        processes[process] = dict(file=path, callers=dict(machine=dict(roles=["counter-intake"])),
                                  asService=dict(role=WORKER, products=[k for k in connections if k != "intake"]))
    write(project / "flow.yaml", dict(apiVersion=PREFIX + "project/v1alpha2", kind="FlowProject",
                                       project=dict(id="filings", version="1"), processes=processes,
                                       connections=connections))


def build(flow, root):
    project = root / "flow"
    result = subprocess.run([flow, "check", project, "--format", "json"], capture_output=True, timeout=60, check=False)
    if result.returncode:
        codes = sorted(set(re.findall(rb'"code"\s*:\s*"([a-z0-9.-]+)"', result.stdout + result.stderr)))
        raise RuntimeError("flow check refused the Evidence project " +
                           ", ".join(code.decode() for code in codes))
    pin = json.loads(result.stdout)["digest"]
    package = root / "package"
    assert report(flow, "build", project, "--output", package)["digest"] == pin
    assert report(flow, "verify", package, "--digest", pin)["digest"] == pin
    return pin


def profile(service, policy, keys, name="check", exchange=None):
    wallet = name != "check"
    owner = policy["providedBy"]
    issuer = read(service.source / "dev.yaml")["issuer"]
    selection = dict(profile=name, audience=policy["audience"], purpose="holder-check" if wallet else PURPOSE,
                     maximumAgeSeconds=120,
                     issuer=owner if wallet else policy["issuedBy"], statusPolicy="not-checked",
                     source="record", applicant="applicant", filing="filing", answerType="boolean",
                     verifier="approved")
    selectors = {"filingRef": dict(output="filingRef", field="filingRef")} if wallet else {
        "record-id": dict(output="selector", field="selector")}
    origin = dict(registry="licensing", recordType="licence", applicantIssuer=issuer, principalClaim="sub",
                  filingDigest=fingerprint(dict(version=1, fields=SYSTEM)), selectors=selectors,
                  bindingField=dict(output="binding", field="subjectBinding"))
    config = dict(provider=PROVIDER, accessProfile="private" if wallet else "standalone-service",
                  selection=selection, read=origin, question=policy["requirement"],
                  questionDigest=policy["configurationRevision"], owner=owner,
                  evidenceType=policy["evidenceType"], concept=policy["expectedOutputs"][0]["concept"],
                  subjectRole="primary" if wallet else "subject", assuranceProfile="local",
                  subjectSelectorProfile="record-lookup-v1" if wallet else "record-by-id",
                  maximumLifetimeSeconds=3600 if wallet else 300, freshnessSeconds=60, jwksRef="secret:env/EVIDENCE_KEYS",
                  jwksDigest=digest(keys.encode()), revokedKeyIds=[])
    if wallet:
        config["operations"] = dict(exchange)
        if name in ("status", "unchecked"):
            selectors["credentialRef"] = dict(output="asset", field="credentialRef")
            selection.update(statusPolicy="required" if name == "status" else "not-checked", credential="record")
        else:
            channel = dict(channel="portal", walletExpirySeconds=30)
            selection.update(channel)
            config["operations"].update(channel)
            if name == "offer":
                selection["until"] = "issued"
    return config
