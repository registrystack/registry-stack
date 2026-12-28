# SPDX-License-Identifier: Apache-2.0
"""Compare real operator snapshots, offline checks and plans without activating a service.

python3 compatibility.py --bin-dir /path/to/installed/binaries
Use the disposable PostgreSQL and product prerequisites from the integration README.
"""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile

import hosted
import licensing
from authoring import digest, inventory
from projects import read, write
from services import database, launch, STACK


EXAMPLES = STACK / "products/flow/examples"
VARIANT = "renewal-business"
PROCESS = "renewal_business"


def rename(project, config):
    """Keep the live policy, hook destination and provider bytes. Change local aliases."""
    path = project / "flow.yaml"
    model = read(path)
    process = model["processes"][PROCESS]
    bpmn = project / process["file"]
    for old, new in (("register", "licences"), ("offices", "reviewers")):
        config["providers"][new] = config["providers"].pop(old)
        model["connections"][new] = model["connections"].pop(old)
        bpmn.write_text(bpmn.read_text().replace(f'ref="{old}.', f'ref="{new}.'))
        for example in (project / "examples").glob("*.json"):
            value = read(example)
            for call in value["expect"]["calls"]:
                call["operation"] = call["operation"].replace(old + ".", new + ".")
            write(example, value)
    config["hooks"][PROCESS]["provider"] = "licences"
    process["asService"]["products"] = list(model["connections"])
    write(path, model)


def competing_root(source, project):
    """Each root passes alone. In combination both want the same exclusive action."""
    shutil.copytree(source, project)
    path = project / "flow.yaml"
    model = read(path)
    extra = deepcopy(model["processes"][PROCESS])
    bpmn = (project / extra["file"]).read_text()
    extra["file"] = "processes/second.bpmn"
    (project / extra["file"]).write_text(bpmn.replace(f'id="{PROCESS}"', 'id="second"'))
    model["processes"]["second"] = extra
    write(path, model)
    for example in list((project / "examples").glob("*.json")):
        write(example.with_name("second_" + example.name), dict(read(example), process="second"))


def nested(project, depth):
    """Use one real request contract and a linear chain of local procedures."""
    contract = "contracts/requests/quote.schema.json"
    (project / contract).parent.mkdir(parents=True)
    shutil.copyfile(EXAMPLES / "quote" / contract, project / contract)
    (project / "processes").mkdir()
    processes = {}
    for i in range(depth):
        name = f"layer{i}"
        path = f"processes/{name}.bpmn"
        processes[name] = dict(file=path, callable=dict(inputs={}, returns=dict(done={}))) if i else dict(
            file=path, callers=dict(machine=dict(roles=["counter"])))
        start = '' if i else '<extensionElements><flow:request ref="local.quote"/></extensionElements>'
        body = '<sequenceFlow id="last" sourceRef="start" targetRef="done"/>'
        if i + 1 < depth:
            body = (f'<callActivity id="delegate" calledElement="layer{i + 1}"/>'
                    '<sequenceFlow id="enter" sourceRef="start" targetRef="delegate"/>'
                    '<sequenceFlow id="leave" sourceRef="delegate" targetRef="done"/>')
        (project / path).write_text(
            '<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" '
            'xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:depth">'
            f'<process id="{name}" isExecutable="true"><startEvent id="start">{start}</startEvent>'
            f'{body}<endEvent id="done"/></process></definitions>')
    write(project / "flow.yaml", dict(apiVersion="id.registrystack.org/formats/flow/project/v1alpha2",
          kind="FlowProject", project=dict(id="depth", version="1"), processes=processes))
    write(project / "examples/normal.json", dict(apiVersion="id.registrystack.org/formats/flow/example/v1alpha2",
          kind="FlowExample", process="layer0", input={"level": 1}, events=[],
          expect=dict(calls=[], end="done", output={})))


class Matrix:
    def __init__(self, root, binaries, address, env, service, config):
        self.root, self.address, self.env = root, address, env
        self.flow = binaries / "flow"
        self.host = [binaries / "flow-host", "--posture", "development",
                     "--installation", root / "installation.yaml"]
        self.worker = self.host + ["--runtime", root / "runtime.yaml"]
        self.catalogue = self.host + ["catalogue", "--service", root / "service.yaml", "--for-check"]
        hook = config["hooks"][PROCESS]
        self.private = [str(root), "secret:env/", "tokenRef", "endpoint", "127.0.0.1", "private-projection",
                        "data.recordId", hook["source"], hook["schema"], service.run,
                        *service.origins.values(),
                        *(p["audience"] for p in config["providers"].values()),
                        *(v for k, v in env.items() if not k.endswith("_EXPORT"))]

    def safe(self, data, *, operator_plan=False):
        if any(value.encode() in data for value in self.private if value):
            raise AssertionError("operator-only value disclosed")
        # Only the operator's plan names the installed access profiles.
        if not operator_plan:
            assert not any(value in data for value in (b"licensing_read", b"licensing_write",
                                                       b"licensing_producer"))

    def cli(self, command, env, expected=0, *, text=False):
        result = subprocess.run(command, cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=90, check=False)
        output = result.stdout + result.stderr
        if command[:len(self.host) + 1] == self.host + ["check"]:
            # Only this operator-facing diagnostic names the source file.
            output = output.replace(os.fsencode(self.root / "installation.yaml"), b"installation.yaml")
        self.safe(output, operator_plan=command == self.worker + ["plan"] and not expected)
        assert result.returncode == expected, (Path(command[0]).name, result.returncode, expected)
        if text:
            return output.decode()
        if expected and command[0] != self.flow:
            assert not result.stdout
            return json.loads(result.stderr)
        assert not result.stderr
        return json.loads(result.stdout)

    def build(self, project):
        package = self.root / (project.name + "-package")
        built = self.cli([self.flow, "build", project.name, "--format", "json", "--output", package.name], {})
        settings = hosted.runtime(self.root, built["digest"], self.address)
        settings["package"]["root"] = str(package)
        write(self.root / "runtime.yaml", settings)
        self.project, self.digest = project, built["digest"]

    def offline(self, project, target, status):
        before = inventory(project), target.read_bytes()
        cmd = [self.flow, "check", project.name, "--target", target.name]
        code = 0 if status == "match" else 1
        report = self.cli([*cmd, "--format", "json"], {}, code)
        text = self.cli(cmd, {}, code, text=True)
        assert before == (inventory(project), target.read_bytes())
        verdict = report["target"]
        assert verdict["status"] == status and verdict["liveChecks"]
        assert ("Matches snapshot." if not code else f"Target {status}.") in text
        for finding in verdict["findings"]:
            assert finding["requirement"] in text and finding["remedy"] in text
            for key in ("process", "step", "field", "revision", "requiredRevision"):
                if key in finding:
                    assert finding[key] in text
        return report

    def case(self, name, config, roles, requirement=None, *, reject=None, env=None, unresolved=False):
        print(name, end=" ", flush=True)
        write(self.root / "installation.yaml", config)
        write(self.root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                                kind="RStackService", roles=roles))
        environment = env or self.env
        public = {key: value for key, value in environment.items() if key.endswith("_EXPORT")}
        target = self.root / f"{name}.json"
        result = self.cli(self.catalogue + [target], public, int(bool(reject)))
        assert not list(self.root.glob(".flow-*.tmp"))
        if reject:
            assert result["code"] == "flow.target." + reject and not target.exists(), result["code"]
            print("catalogue refused", result["code"], flush=True)
            return result
        self.safe(target.read_bytes())
        snapshot = json.loads(target.read_bytes())
        assert target.stat().st_mode & 0o777 == 0o600
        status = "unresolved" if unresolved else "mismatch" if requirement else "match"
        report = self.offline(self.project, target, status)
        assert report["projectStatus"] == "valid" and report["digest"] == self.digest
        assert report["simulation"]["liveCalls"] == 0
        verdict = report["target"]
        assert result == {k: verdict[k] for k in ("build", "installationRevision")}
        findings = verdict["findings"]
        if requirement:
            relevant = [f for f in findings if f["requirement"] == requirement and f["status"] == status]
            assert relevant
            if requirement == "settings":
                assert {f["step"] for f in relevant} == {"company", "later"}
                assert all("grant" in f["remedy"] and "support" in f["remedy"] for f in relevant)
            if requirement == "sequence":
                assert [(f["process"], f["step"], f["field"]) for f in relevant] == [("second", "renew", "action")]
            if requirement == "provider-digest":
                assert relevant[0]["requiredRevision"] == digest(self.env["OFFICES_EXPORT"].encode())
                assert relevant[0]["revision"] == digest(environment["OFFICES_EXPORT"].encode())
            error = self.cli(self.worker + ["plan"], environment, 1)
            assert error["code"] in ("flow.deployment.incompatible", "flow.access.denied"), error["code"]
            print(status, requirement, error["code"], flush=True)
        else:
            assert not findings and report["ok"]
            if name == "renamed":
                assert self.cli(self.worker + ["migrate"], environment)["migrated"]
            plan = self.cli(self.worker + ["plan"], environment)
            assert plan["packageDigest"] == self.digest
            if name == "boundary":
                assert plan["maximumDemand"]["layer0"]["depth"] == 16
            print(status, self.digest, digest(target.read_bytes()), flush=True)
        return snapshot


def exercise(root, binaries, address, env, service):
    project = licensing.authored(root, EXAMPLES / VARIANT, service, binaries / "flow")
    config, roles, _ = hosted.installation(VARIANT, service, project, env, None)
    rename(project, config)
    matrix = Matrix(root, binaries, address, env, service, config)
    matrix.build(project)
    matrix.case("renamed", config, roles)
    original = root / "renamed.json"
    saved = original.read_bytes()

    def compare(name, edit, requirement=None, **options):
        changed = deepcopy(config)
        edit(changed)
        result = matrix.case(name, changed, roles, requirement, **options)
        assert original.read_bytes() == saved
        return result

    # A previous approval and a compatible file prove nothing about the live
    # installation after its operator changes a grant or removes a handler.
    approved = matrix.cli(matrix.worker + ["plan"], env)["planDigest"]

    def still_blocked(label):
        assert matrix.offline(project, original, "match")["digest"] == matrix.digest
        attempt = matrix.cli(matrix.worker + [
            "apply", "--approved-plan", approved, "--operator", "supervisor"], env, 1)
        assert attempt["code"] in ("flow.request.invalid", "flow.access.denied",
                                   "flow.deployment.incompatible", "flow.deployment.conflict"), attempt["code"]
        print(label, "did not activate", attempt["code"], flush=True)

    compare("withheld", lambda c: c["providers"]["licences"]["operations"].pop("action"), "operation")
    unavailable = matrix.offline(project, root / "withheld.json", "mismatch")
    assert any(f.get("step") == "renew" and f["requirement"] == "operation" and f["remedy"] ==
               "Not offered to this service. Ask the operator to check the grant and installed support."
               for f in unavailable["target"]["findings"])
    still_blocked("withheld")

    def alias(site):
        providers = site["providers"]
        providers["clerks"] = providers.pop("reviewers")

    compare("alias", alias, "provider")
    public = {k: v for k, v in env.items() if k.endswith("_EXPORT")}
    collision = matrix.cli(matrix.catalogue + [original], public, 1)
    assert collision["code"] == "flow.target.exists" and original.read_bytes() == saved
    print("changed catalogue refused replacement, original snapshot unchanged", flush=True)
    compare("providers", lambda c: c["providers"].pop("reviewers"), "provider")
    compare("hook", lambda c: c["hooks"].update(elsewhere=c["hooks"].pop(PROCESS)), "trigger")
    compare("projection", lambda c: c["hooks"][PROCESS]["projection"].update(recordId="private-projection"),
            reject="invalid")

    def grant(site, op):
        alias = "reviewers" if op == "review" else "licences"
        return site["providers"][alias]["operations"][op]

    changed = deepcopy(config)
    grant(changed, "review")["role"] = "deputy"
    matrix.case("role", changed, dict(roles, deputy=roles["licensing-worker"]), "service-role")
    denied = matrix.case("unassigned", changed, roles, reject="denied")
    review = "/providers/reviewers/operations/review"
    assert denied["path"] == review + "/role" and "grant" in denied["message"]
    assert "role" in denied["suggestedAction"]

    # The read grant still exists, but the service no longer offers its
    # company handler. Developers get the same advice as for a missing grant.
    compare("tuple", lambda c: grant(c, "read")["variants"].pop(), "settings")
    still_blocked("tuple")

    # An incomplete selector fails the shape check before handler resolution.
    compare("incomplete", lambda c: grant(c, "review")["variants"][0].pop("human"), reject="invalid")
    check = matrix.host + ["check"]
    [diagnostic] = json.loads(matrix.cli(check + ["--format", "json"], {}, 1, text=True))["diagnostics"]
    assert diagnostic["path"] == review + "/variants/0" and diagnostic["code"] == "config.invalid-value"
    assert "exactly one component" in diagnostic["message"] and diagnostic["suggestedAction"]
    text = matrix.cli(check, {}, 1, text=True)
    assert all(diagnostic[field] in text for field in ("code", "path", "message", "suggestedAction"))

    # Omit the entire handler selection while preserving the service grant.
    missing = compare("handler", lambda c: grant(c, "review").pop("variants"), reject="unsupported")
    assert missing["path"] == review and "handler" in missing["message"] and "variant" in missing["suggestedAction"]
    assert matrix.cli(matrix.catalogue + [original], public, 1) == missing
    assert original.read_bytes() == saved
    still_blocked("handler")
    # Inspect the disposable ledgers directly. No business effect is allowed
    # even if an old snapshot would still match every static requirement.
    import psycopg
    (root / "flow-ca.pem").write_text(env["CA"])
    with psycopg.connect(env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "flow-ca.pem"),
                         autocommit=True, options="-c default_transaction_read_only=on") as ledger:
        assert ledger.execute("SELECT (SELECT count(*) FROM registry_flow.flow_activations), "
                              "(SELECT count(*) FROM registry_flow.flow_runs), "
                              "(SELECT count(*) FROM registry_flow.flow_effects)").fetchone() == (0, 0, 0)
    with hosted.register_observer(service) as db:
        assert db.execute("SELECT count(*) FROM registry_internal.registry_immediate_action_applications "
                          "WHERE action_id='renew_licence'").fetchone() == (0,)
    with hosted.owner_observer(service, "casework") as db:
        assert db.execute("SELECT count(*) FROM casework_review_requests").fetchone() == (0,)
    print("0 activations, 0 admissions, 0 effects, 0 review requests, 0 renewal writes", flush=True)
    compare("unavailable", lambda c: c["providers"]["reviewers"].pop("endpoint"), "handler", unresolved=True)
    # Whitespace keeps identical semantics but changes the operator-approved byte digest.
    changed = dict(env, OFFICES_EXPORT=env["OFFICES_EXPORT"] + " ")
    matrix.case("stale", config, roles, reject="digest", env=changed)
    compare("digest", lambda c: c["providers"]["reviewers"].update(
        expectedDigest=digest(changed["OFFICES_EXPORT"].encode())), "provider-digest", env=changed)

    second = root / "competing"
    competing_root(project, second)
    matrix.build(second)
    compare("sequence", lambda c: c["hooks"].update(second=deepcopy(c["hooks"][PROCESS])), "sequence")

    # The host publishes the interpreter's fixed ceiling. It accepts no private override.
    simple = dict(config, providers={}, hooks={})
    callers = {"flow-operator": roles["flow-operator"], "counter": hosted.role(flow=["intake"])}
    matrix.case("override", dict(simple, executionLimits=dict(maximumDepth=1)), callers, reject="invalid")
    deep = root / "deep"
    nested(deep, 16)
    matrix.build(deep)
    snapshot = matrix.case("boundary", simple, callers)
    assert snapshot["capabilities"]["execution"]["maximumDepth"] == 16
    too_deep = root / "deeper"
    nested(too_deep, 17)
    failure = matrix.offline(too_deep, root / "boundary.json", "unresolved")
    assert failure["projectStatus"] == "invalid"
    assert "flow.call.limit" in {d["code"] for d in failure["diagnostics"]}
    assert original.read_bytes() == saved
    print("depth 17 refused by project check, original snapshot unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"))
    args = parser.parse_args()
    if not __debug__ or not args.postgres_bin_dir:
        parser.error("Enable assertions and supply the PostgreSQL binary directory")
    binaries = args.bin_dir.resolve()
    with tempfile.TemporaryDirectory(prefix="compatibility-") as directory, socket.socket() as sock:
        root = Path(directory)
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
        pg = root / "database"
        pg.mkdir(mode=0o700)
        with database(pg, args.postgres_bin_dir) as db, launch(
                VARIANT, binaries, args.postgres_bin_dir, hook_origin="http://" + address) as service:
            env = dict(hosted.operator(), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                       CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
            exercise(root, (args.flow_bin_dir or binaries).resolve(), address, env, service)


if __name__ == "__main__":
    main()
