#!/usr/bin/env python3
"""Native BReg-to-Evidence composition proof with matching binaries.

Requires bregctl, evidencectl, evidence and PyYAML. With breg and rstack, also
serve a synthetic licence public check against a disposable PostgreSQL database.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import time
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import build_opener, ProxyHandler, Request

import yaml

INPUTS = Path(__file__).resolve().parents[1]
BREG_DEFINITIONS = {"record-active", "record-status-pair"}
PUBLIC_CHECK = INPUTS / "public-check"
OFFLINE_REQUESTER_HEADER = "b2ZmbGluZS1maXh0dXJlLXByaW5jaXBhbA"
OFFLINE_PURPOSE_HEADER = "cmVjb3JkLXZlcmlmaWNhdGlvbg"


def run(binary: Path, *args: object, environment: dict[str, str], refused: bool = False) -> str:
    result = subprocess.run(
        [str(binary), *map(str, args)], env=environment, capture_output=True,
        text=True, timeout=120, check=False,
    )
    if refused:
        assert result.returncode, f"{binary.name} {args[0]} unexpectedly succeeded"
        return result.stderr + result.stdout
    if result.returncode:
        raise RuntimeError(
            f"{binary.name} {args[0]} failed ({result.returncode}):\n"
            + result.stderr[-8192:] + result.stdout[-8192:]
        )
    return result.stdout


def read(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def write(path: Path, value: dict) -> None:
    path.write_text(yaml.safe_dump(value, sort_keys=False))


def authored_snapshot(project: Path) -> dict[str, bytes]:
    """Ignore the importer's private lock/state; compare all authored bytes."""
    return {
        str(path.relative_to(project)): path.read_bytes()
        for path in project.rglob("*")
        if path.is_file() and not set(path.relative_to(project).parts) & {".evidence", ".generated"}
    }


def reflow_import_collections(project: Path) -> None:
    """Give the owned maps multiline flow values with formatter-style trailing commas."""
    path = project / "evidence.yaml"
    text = path.read_text()
    keys = {"lookups", "derivations", "sources"}
    values = yaml.safe_load(text)
    members = yaml.compose(text).value
    for key, node in reversed(members):
        if key.value not in keys:
            continue
        start = key.start_mark.index
        end = node.end_mark.index
        value = values[key.value]
        entries = "".join(
            f"    {json.dumps(name)}: {json.dumps(entry)},\n"
            for name, entry in value.items()
        )
        # A block node ends at the next key, while a flow node ends at its brace.
        separator = "" if text[end:end + 1] == "\n" else "\n"
        text = f"{text[:start]}{key.value}:\n  {{\n{entries}  }}{separator}{text[end:]}"
    path.write_text(text)


def verify_source_edit_roundtrip(project: Path, export: Path, target: Path,
                                 binary: Path, environment: dict[str, str]) -> None:
    path = project / "evidence.yaml"
    before = path.read_text()
    content = yaml.safe_load(before)
    reflow_import_collections(project)
    formatted = path.read_text()
    assert formatted != before and yaml.safe_load(formatted) == content
    authored = authored_snapshot(project)
    run(binary, "check", project, "--posture", "development", environment=environment)
    for command in ["diff", "update"]:
        report = json.loads(run(binary, "--format", "json", "source", command,
            "--export", export, "--target", target, "--posture", "development", project,
            environment=environment))
        assert report["noOp"] and not report["conflicts"] and not report["affectedDefinitions"]
        assert authored_snapshot(project) == authored


def check_fixtures(project: Path, binaries: dict[str, Path], environment: dict[str, str],
                   *, target: Path, expected: dict[str, int]) -> dict:
    report = json.loads(run(
        binaries["evidencectl"], "--format", "json", "test", project,
        "--target", target, "--posture", "development", environment=environment,
    ))
    assert report["passed"], report
    actual = {item["path"]: item["evaluatedCases"] for item in report["fixtures"]}
    assert actual == expected, report
    assert all(item["passed"] for item in report["fixtures"]), report
    return report


def bind_logged_fixture_headers(project: Path) -> None:
    """Record the fixed host-owned attribution used by offline fixture replay."""
    for name in ["record-active.yaml", "record-status-pair.yaml"]:
        path = project / "fixtures" / name
        fixture = read(path)
        for case in fixture["cases"]:
            acquisition = case.get("acquisition")
            if acquisition is None:
                continue
            for exchange in acquisition["exchanges"]:
                headers = exchange["request"].setdefault("headers", {})
                assert "registry-access-requester" not in headers
                assert "registry-access-purpose" not in headers
                headers["registry-access-requester"] = OFFLINE_REQUESTER_HEADER
                headers["registry-access-purpose"] = OFFLINE_PURPOSE_HEADER
        write(path, fixture)


def bind_int64_fixture_field(project: Path) -> None:
    """Replay the expanded BReg projection with an unset optional fact."""
    for path in (project / "fixtures").glob("record-*.yaml"):
        fixture = read(path)
        for query in fixture["common"]["expectedRequestParts"]["query"]:
            if query["name"] == "$select":
                query["value"] = query["value"].replace(",status", ",sequence,status")
        for case in fixture["cases"]:
            for exchange in case.get("acquisition", {}).get("exchanges", []):
                request = exchange["request"]
                if "query" in request:
                    request["query"] = request["query"].replace("%2Cstatus", "%2Csequence%2Cstatus")
                body = exchange["response"].get("body")
                data = body.get("data") if isinstance(body, dict) else None
                record = data.get("domainData") if isinstance(data, dict) else None
                if isinstance(record, dict):
                    record["sequence"] = None
        write(path, fixture)


def new_local_target(project: Path, target: Path, binaries: dict[str, Path],
                     environment: dict[str, str]) -> None:
    """Generate a complete local target and bind the synthetic registry connection."""
    run(binaries["evidencectl"], "target", "new", target, project, "--local",
        environment=environment)
    settings = read(target / "target.yaml")
    settings["connections"]["record-status-extract"] = {"endpoints": {}}
    settings["connections"]["registry"] = {
        "endpoints": {
            "registry": {
                "origin": "http://127.0.0.1:8090",
                "authentication": {
                    "type": "oauth2-private-key-jwt",
                    "tokenEndpoint": "http://127.0.0.1:8091/oauth2/token",
                    "clientIdRef": "secret:file/registry-client-id",
                    "clientAssertionKeyRef": "secret:file/registry-client-key",
                    "clientAssertionAudience": "http://127.0.0.1:8091",
                    "scope": "registry:evidence:lookup", "maximumCacheSeconds": 60,
                },
            },
        },
    }
    # A target binds every extract profile its Sources use. `target new --local`
    # already carries the starter's binding from the project's local-target.yaml;
    # the script states it again beside the connections it writes.
    settings["extracts"] = {"record-status-extract": {"path": "extracts/record-status.sqlite"}}
    write(target / "target.yaml", settings)


def facts_schema(pack_root: Path) -> dict:
    pack = read(pack_root / "pack.yaml")
    return read(pack_root / pack["sourceRoutes"][0]["evidence"]["factsSchema"]["path"])


def public_check_registry(registry: Path) -> None:
    shutil.copytree(INPUTS / "registry", registry)
    model = read(registry / "registry.yaml")
    model["recordTypes"]["record"]["fields"].append({
        "id": "check-code", "apiName": "checkCode", "type": "string",
        "minimumLength": 24, "maximumLength": 24, "classification": "internal",
    })
    for profile in model["accessProfiles"].values():
        for permission in profile["permissions"]["records"]:
            permission["readableFields"].append("check-code")
            if "create" in permission["operations"]:
                permission["writableFields"].append("check-code")
    write(registry / "registry.yaml", model)


def public_check_arguments(registry: Path, authentication: str) -> tuple:
    return (
        "generate", "evidence-source", registry,
        "--access-profile", "evidence-source", "--record-type", "record",
        "--selector", "by-code", "--fields", "status,check-code",
        "--source-id", "registry-check", "--connection", "registry",
        "--authentication", authentication,
    )


def author_public_check(project: Path, export: Path, binaries: dict[str, Path],
                        environment: dict[str, str], *,
                        evidencectl_version: str | None = None) -> None:
    if evidencectl_version == "0.49.0":
        init_args = ("init", project, "--starter", INPUTS / "offline-starter",
                     "--profile", "local")
        import_args = ("source", "import", export, "--project", project)
    else:
        init_args = ("init", project, "--template-dir", INPUTS / "offline-starter",
                     "--profile", "local")
        import_args = ("source", "import", "--export", export, project)
    run(binaries["evidencectl"], *init_args, environment=environment)
    run(binaries["evidencectl"], *import_args, environment=environment)
    authored = read(project / "evidence.yaml")
    fragment = read(PUBLIC_CHECK / "definitions.yaml.fragment")
    authored["derivations"].update(fragment["derivations"])
    authored["assertionDefinitions"].update(fragment["assertionDefinitions"])
    write(project / "evidence.yaml", authored)
    for name in ["functions", "fixtures", "schemas"]:
        shutil.copytree(PUBLIC_CHECK / name, project / name, dirs_exist_ok=True)


def verify_public_check(workspace: Path, binaries: dict[str, Path],
                        environment: dict[str, str], offline_cases: dict[str, int]) -> dict:
    """A public check reads the registry through a `--public-check` export.

    Evidence compares the check code only after the Source lookup succeeds, so
    this export states types only and the definition's derivation checks content.
    """
    registry, project = workspace / "check-registry", workspace / "check-evidence"
    target, candidate = workspace / "check-target", workspace / "check-candidate"
    public_check_registry(registry)
    arguments = public_check_arguments(registry, "oauth2-private-key-jwt")
    ordinary, exported = workspace / "check-ordinary-export", workspace / "check-export"
    run(binaries["bregctl"], *arguments, "--output", ordinary, environment=environment)
    run(binaries["bregctl"], *arguments, "--public-check", "--output", exported,
        environment=environment)
    # The ordinary export refuses a record on its content before Evidence sees
    # the check code. The public check export keeps the types and nothing else.
    ordinary_facts = facts_schema(ordinary / "adapter-packs/registry-check")
    assert ordinary_facts["properties"]["status"]["enum"] == ["active", "retired"]
    assert ordinary_facts["properties"]["check-code"]["maxLength"] == 24
    assert ordinary_facts["required"] == ["check-code", "status"]
    facts = facts_schema(exported / "adapter-packs/registry-check")
    assert facts["properties"] == {
        "check-code": {"type": "string"}, "status": {"type": "string"},
    }, facts
    assert not facts.get("required"), "a public check Source requires no fact"
    revisions = [
        json.loads((export / "source-export.json").read_text())["provenance"]["behaviorRevision"]
        for export in [ordinary, exported]
    ]
    assert revisions[0] != revisions[1], "a public check export is another pack version"
    refused = run(binaries["bregctl"], *arguments, "--public-check", "--optional-fields",
                  "status", "--output", workspace / "check-refused-export",
                  environment=environment, refused=True)
    assert "breg.evidence-source.refused" in refused, refused
    assert not (workspace / "check-refused-export").exists()

    # Evidence refuses the same definition over the ordinary export.
    mistaken = workspace / "check-ordinary-evidence"
    author_public_check(mistaken, ordinary, binaries, environment)
    refused = run(binaries["evidencectl"], "check", mistaken, environment=environment,
                  refused=True)
    assert "public-check-facts-content" in refused, refused

    author_public_check(project, exported, binaries, environment)
    new_local_target(project, target, binaries, environment)
    # Declaring publicCheck opens nothing. The target authority activates it.
    settings = read(target / "target.yaml")
    authority_path = target / settings["authority"]
    authority = read(authority_path)
    authority["publicCheck"] = {"definition": "record-check"}
    write(authority_path, authority)
    run(binaries["evidencectl"], "check", project, "--target", target,
        "--posture", "development", environment=environment)
    fixtures = check_fixtures(project, binaries, environment, target=target, expected={
        **offline_cases, "fixtures/record-check.yaml": 10,
    })
    run(binaries["evidencectl"], "package", project, "--target", target,
        "--posture", "development", "--output", candidate, environment=environment)
    bundle = read(candidate / "bundle/evidence.yaml")
    source = bundle["sources"]["registry-check"]
    assert source["pack"]["version"] == revisions[1]
    requirement = next(item for item in bundle["requirements"] if item["handle"] == "record-check")
    assert requirement["publicCheck"] == {
        "checkCodeFact": "check-code", "statusOutput": "status", "fieldsOutput": "printed",
    }
    assert facts_schema(candidate / "bundle" / source["pack"]["artifactPrefix"]) == facts
    report = json.loads(run(binaries["evidence"], "bundle-check", "--bundle",
                            candidate / "bundle", "--json", "--posture", "development",
                            environment=environment))
    assert len(report["requirements"]) == 2
    return {
        "publicCheckBehaviorRevision": revisions[1],
        "publicCheckFixtureCases": sum(
            item["evaluatedCases"] for item in fixtures["fixtures"]
            if item["path"] == "fixtures/record-check.yaml"
        ),
    }


class DevCleanupPending(RuntimeError):
    """Keep the private launcher state available for recovery."""


def start_development(command: list[str], env: dict[str, str]):
    interrupted = None
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as process:
        try:
            # The released launcher owns the first deadline (360 seconds).
            stdout, stderr = process.communicate(timeout=390)
        except (KeyboardInterrupt, subprocess.TimeoutExpired) as error:
            interrupted = error
            process.send_signal(signal.SIGINT)
            try:
                stdout, stderr = process.communicate(timeout=30)
            except (KeyboardInterrupt, subprocess.TimeoutExpired) as cleanup:
                process.kill()
                process.wait()
                raise DevCleanupPending("launcher cancellation did not settle") from cleanup
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), interrupted


@contextmanager
def dev_workspace(parent: Path):
    scratch = Path(tempfile.mkdtemp(prefix="licence-run-", dir=parent))
    preserve = False
    try:
        yield scratch
    except DevCleanupPending as error:
        preserve = True
        raise DevCleanupPending(f"{error}. Private recovery state: {scratch}") from error
    finally:
        if not preserve:
            shutil.rmtree(scratch)


@contextmanager
def managed_product(binaries: dict[str, Path], state: Path, project: Path, product: str):
    env = dict(os.environ)
    env.pop("RSTACK_DEV_DATABASE_URL", None)
    env.pop("RSTACK_DEV_DATABASE_CA", None)
    env["RSTACK_DEV_STATE_DIR"] = str(state)
    env["EVIDENCE_BIN"] = str(binaries["evidence"])
    for name in ("breg", "bregctl", "evidence", "evidencectl"):
        env[f"RSTACK_{name.upper()}_BIN"] = str(binaries[name])
    command = [str(binaries["rstack"]), "--install-root", str(state.parent / "install"),
               "--format", "json", "dev"]

    def decode(result: subprocess.CompletedProcess, action: str) -> dict:
        report = json.loads(result.stdout)
        if result.returncode:
            detail = report.get("error", {}).get("message") if action != "token" else None
            raise RuntimeError(f"{product} dev {action} exited {result.returncode}: {detail}")
        return report

    def dev(action: str, *args: object) -> dict:
        result = subprocess.run(
            [*command, action, *map(str, args)], env=env, capture_output=True, timeout=180, check=False,
        )
        return decode(result, action)

    start, interrupted = start_development([*command, "start", str(project), "--ttl", "5m"], env)
    if interrupted is not None and start.returncode:
        if start.returncode < 0:
            raise DevCleanupPending(f"{product} launcher exited on a signal") from interrupted
        raise interrupted
    try:
        started = decode(start, "start")
        run_id = started["run_id"]
    except (ValueError, KeyError) as error:
        raise DevCleanupPending(f"{product} launcher returned no recoverable run ID") from error

    try:
        if interrupted is not None:
            # Readiness can race cancellation. Stop a run whose ID was returned.
            raise interrupted
        assert started["status"] == "ready"
        origin = started["products"][product]
        assert origin.startswith("http://127.0.0.1:")
        yield origin, lambda alias: dev("token", run_id, "--as", alias)
    finally:
        try:
            clean = ["--clean"] if started["database"]["mode"] == "managed" else []
            stopped = dev("stop", run_id, *clean)
            assert stopped["status"] == "stopped"
        except (Exception, KeyboardInterrupt) as error:
            raise DevCleanupPending(f"{product} run {run_id} could not be confirmed stopped") from error


def verify_live_public_check(workspace: Path, binaries: dict[str, Path]) -> dict:
    environment = dict(os.environ)
    versions = {
        name: run(path, "--version", environment=environment).strip().split()[-1]
        for name, path in binaries.items()
    }
    assert len(set(versions.values())) == 1, versions
    expected_file = PUBLIC_CHECK / f"bregctl-v{versions['bregctl']}.SHA256SUMS"
    assert expected_file.is_file(), f"no reviewed export for bregctl {versions['bregctl']}"
    expected = {
        name: digest
        for digest, name in (line.split(maxsplit=1) for line in expected_file.read_text().splitlines())
    }
    registry = workspace / "licence-registry"
    public_check_registry(registry)
    # Keep release-specific fixture authoring paired with the checked binaries.
    version = versions["rstack"]
    shutil.copyfile(PUBLIC_CHECK / f"dev-v{version}.yaml", registry / "dev.yaml")
    shutil.copyfile(PUBLIC_CHECK / f"breg-journeys-v{version}.yaml", registry / "tests/journeys.yaml")
    journey_path = registry / "dev-journeys.yaml"
    journey = read(journey_path)
    active, no_code, _ = journey["journeys"][0]["steps"]
    code = "K7QWM4XRT5PZ3NB6VHJYDC2A"
    number, legacy_number = "SYNTHETIC-LICENCE-001", "SYNTHETIC-LICENCE-LEGACY"
    active["body"]["data"].update(code=number, checkCode=code)
    no_code["body"]["data"]["code"] = legacy_number
    write(journey_path, journey)

    arguments = public_check_arguments(registry, "static-authorization")
    exported = workspace / "licence-source"
    repeated = workspace / "licence-source-repeat"
    for output in (exported, repeated):
        run(binaries["bregctl"], *arguments, "--public-check", "--output", output,
            environment=environment)
    export_bytes = authored_snapshot(exported)
    snapshot = {
        name: hashlib.sha256(content).hexdigest()
        for name, content in sorted(export_bytes.items())
    }
    assert export_bytes == authored_snapshot(repeated)
    assert snapshot == expected, "the native export differs from the reviewed release inventory"
    facts = facts_schema(exported / "adapter-packs/registry-check")
    assert facts["properties"] == {
        "check-code": {"type": "string"}, "status": {"type": "string"},
    }
    assert not facts.get("required")
    project = workspace / "licence-evidence"
    author_public_check(project, exported, binaries, environment,
                        evidencectl_version=versions["evidencectl"])
    project_path = project / "evidence.yaml"
    authored = read(project_path)
    authored["assertionDefinitions"].pop("extract-record-active")
    authored["derivations"].pop("extract-record-active")
    authored["lookups"].pop("record-by-code-v1")
    authored["sources"].pop("record-status")
    write(project_path, authored)
    fixture_path = project / "fixtures/record-check.yaml"
    fixture = read(fixture_path)
    for case in fixture["cases"]:
        acquisition = case.get("acquisition")
        if acquisition is not None:
            acquisition["intercepts"] = [
                entry for entry in acquisition["intercepts"] if entry["type"] != "token-endpoint"
            ]
            acquisition["exchanges"] = [
                exchange for exchange in acquisition["exchanges"]
                if not exchange["request"].get("tokenRequest")
            ]
    write(fixture_path, fixture)

    with dev_workspace(workspace.parent) as scratch:
        local = scratch / "evidence"
        shutil.copytree(project, local)
        with managed_product(binaries, scratch / "breg-state", registry, "breg") as (origin, token):
            target_path = local / "local-target.yaml"
            target = read(target_path)
            authority_path = local / target["authority"]
            authority = read(authority_path)
            authority["publicCheck"] = {"definition": "record-check"}
            # Packaging also exercises signed synthetic fixtures. They enter
            # through the ordinary relying-service profile.
            [grant] = authority["accessProfiles"]["local-service"]["grants"]
            grant["definition"] = "record-check"
            [subject] = grant["subjects"]
            subject["lookup"] = "breg-8-registry-6-record-7-by-code"
            write(authority_path, authority)
            target.pop("extracts")
            target["connections"].pop("record-status-extract")
            target["connections"]["registry"] = {"endpoints": {"registry": {
                "origin": origin,
                "authentication": {"type": "static-authorization",
                                   "tokenRef": "secret:file/licence-source-token"},
            }}}
            write(target_path, target)
            write(local / "dev.yaml", {
                "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
                "kind": "RStackDev", "issuer": "run",
                "products": [{"product": "evidence", "project": ".",
                              "audience": "urn:example:licence-public-check"}],
                "journeyFile": "dev-journeys.yaml",
                "people": {"caller": {
                    "subject": "urn:example:caller:public-check-fixture",
                    "client": "caller",
                    "grants": {"evidence": {
                        "profile": "local-service",
                        "scopes": ["evidence:request"],
                        "claims": {"evidence_audience": "urn:example:audience:local-evidence"},
                    }},
                }},
            })
            write(local / "dev-journeys.yaml", {
                "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
                "kind": "RStackJourneys",
                "journeys": [{"id": "public-check-ready", "steps": [{
                    "id": "definitions", "product": "evidence", "as": "caller",
                    "method": "GET", "path": "/v1/evidence-definitions",
                    "expect": {"status": 200},
                }]}],
            })
            # rstack creates this short-lived fixture credential. Keep it
            # out of retained authoring artifacts and diagnostic output.
            [credential] = token("source")["credentials"]
            header = Path(credential["header_file"]).read_text().strip()
            name, scheme, value = header.split(maxsplit=2)
            assert name.lower() == "authorization:" and scheme == "Bearer"
            secret_path = local / ".generated/secrets/licence-source-token"
            secret_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(secret_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as secret:
                secret.write(value)

            with managed_product(binaries, scratch / "evidence-state", local, "evidence") as (evidence, _):
                client = build_opener(ProxyHandler({}))

                def check(document_number: str, **fields: str) -> tuple[int, dict]:
                    request = Request(
                        evidence + "/v1/public-check",
                        data=json.dumps({"documentNumber": document_number, **fields}).encode(),
                        headers={"Content-Type": "application/json"},
                    )
                    try:
                        with client.open(request, timeout=15) as result:
                            assert "Authorization" not in result.headers
                            assert "Registry-Session-Answer" not in result.headers
                            return result.status, json.load(result)
                    except HTTPError as error:
                        with error:
                            return error.code, json.load(error)

                status, result = check(number, checkCode=code)
                observed_at = result.pop("observedAt", None)
                assert status == 200 and observed_at, (status, observed_at, result)
                assert result == {"schema": "registry.evidence.public-check/v1alpha1",
                                  "status": "valid", "fields": {"recordStatus": "active"}}
                missing_status, missing = check(number)
                assert (missing_status, missing["code"]) == (400, "evidence.invalid-request")
                unresolved = []
                for document_number, check_code in [
                    (number, "A" * 24), (legacy_number, code), ("SYNTHETIC-LICENCE-ABSENT", code),
                ]:
                    status, problem = check(document_number, checkCode=check_code)
                    assert (status, problem["code"]) == (404, "resource.not-found")
                    problem.pop("traceId", None)
                    unresolved.append(problem)
                assert unresolved[0] == unresolved[1] == unresolved[2]
    return {"versions": versions, "publicCheckExportSha256": snapshot, "servedCases": 5}


def verify(workspace: Path, binaries: dict[str, Path]) -> dict:
    environment = dict(os.environ)
    environment.pop("REGISTRY_EVIDENCE_RUNTIME", None)
    environment.pop("BREGCTL_BIN", None)
    environment["EVIDENCE_BIN"] = str(binaries["evidence"])
    environment["PATH"] = os.pathsep.join([
        *(str(binaries[name].parent) for name in ["bregctl", "evidencectl", "evidence"]),
        environment.get("PATH", ""),
    ])
    registry, project = workspace / "registry", workspace / "evidence"
    target, candidate = workspace / "target", workspace / "candidate"
    shutil.copytree(INPUTS / "registry", registry)

    # A complete independent native project precedes the optional BReg source.
    run(binaries["evidencectl"], "init", project, "--template-dir", INPUTS / "offline-starter",
        "--profile", "local", environment=environment)
    run(binaries["evidencectl"], "check", project, environment=environment)
    offline_cases = {"fixtures/extract-record-active.yaml": 13}
    check_fixtures(project, binaries, environment, target=project / "local-target.yaml",
                   expected=offline_cases)

    export_arguments = (
        "generate", "evidence-source", registry,
        "--access-profile", "evidence-source", "--record-type", "record",
        "--selector", "by-code", "--selector", "by-registration-number",
        "--fields", "status", "--source-id", "registry-status", "--connection", "registry",
        # The pack declares the authentication the target below selects; the
        # runtime refuses a pack and target that name different types.
        "--authentication", "oauth2-private-key-jwt",
    )
    for name in ["export", "repeated-export"]:
        run(binaries["bregctl"], *export_arguments, "--output", workspace / name,
            environment=environment)
    exported = workspace / "export"
    manifest = json.loads((exported / "source-export.json").read_text())
    assert (exported / "source-export.json").read_bytes() == (
        workspace / "repeated-export/source-export.json"
    ).read_bytes(), "same compiled inputs must yield the same export"
    for artifact in manifest["artifacts"]:
        content = (exported / artifact["path"]).read_bytes()
        assert "sha256:" + hashlib.sha256(content).hexdigest() == artifact["digest"]
        assert content == (workspace / "repeated-export" / artifact["path"]).read_bytes()
    original_registry = authored_snapshot(registry)
    denied_export = workspace / "denied-export"
    denied_arguments = tuple("label" if arg == "status" else arg for arg in export_arguments)
    refused = run(binaries["bregctl"], *denied_arguments, "--output", denied_export,
                  environment=environment, refused=True)
    assert "breg.evidence-source.refused" in refused, refused
    assert not denied_export.exists()
    assert authored_snapshot(registry) == original_registry, "export grants no Registry authority"

    # A modified export must fail its inventory before changing authored files.
    tampered = workspace / "tampered-export"
    shutil.copytree(exported, tampered)
    damaged = tampered / manifest["artifacts"][0]["path"]
    damaged.write_bytes(damaged.read_bytes() + b"\n# altered after export\n")
    before = authored_snapshot(project)
    refused = run(binaries["evidencectl"], "source", "import", "--export", tampered,
                  project, environment=environment, refused=True)
    assert "checksum" in refused, refused
    assert authored_snapshot(project) == before, "refused import must preserve authored files"
    run(binaries["evidencectl"], "source", "import", "--export", exported, project,
        environment=environment)
    imported = read(project / "evidence.yaml")
    assert set(imported["sources"]) == {"record-status", "registry-status"}
    assert set(imported["assertionDefinitions"]) == {"extract-record-active"}, (
        "source import must create no assertion meaning or caller grant"
    )
    assert not (project / "sources").exists(), "Sources belong to EvidenceProject"
    assert not any(name.startswith("registry-status-") for name in imported["derivations"]), (
        "source preparation and extraction remain in the pinned pack closure"
    )
    assert (project / "adapter-packs/registry-status/pack.yaml").is_file()
    assert (project / "adapter-packs/registry-status/scripts/lookup.rhai").is_file()

    # Ordinary authoring follows import. This fragment is never passed as a project.
    fragment = read(INPUTS / "starter/definitions.yaml.fragment")
    imported["derivations"].update(fragment["derivations"])
    imported["assertionDefinitions"].update(fragment["assertionDefinitions"])
    write(project / "evidence.yaml", imported)
    for directory in ["functions", "fixtures"]:
        shutil.copytree(INPUTS / "starter" / directory, project / directory, dirs_exist_ok=True)
    new_local_target(project, target, binaries, environment)
    run(binaries["evidencectl"], "check", project, "--target", target,
        "--posture", "development", environment=environment)
    fixtures = check_fixtures(project, binaries, environment, target=target, expected={
        **offline_cases, "fixtures/record-active.yaml": 12,
        "fixtures/record-status-pair.yaml": 12,
    })
    run(binaries["evidencectl"], "package", project, "--target", target,
        "--posture", "development", "--output", candidate, environment=environment)
    bundle_path = candidate / "bundle"
    bundle = read(bundle_path / "evidence.yaml")
    assert set(bundle["sources"]) == {"record-status", "registry-status"}
    assert list(bundle["sourceConnections"]) == ["record-status-extract", "registry"]
    assert bundle["sourceConnections"]["record-status-extract"]["endpoints"] == []
    source = bundle["sources"]["registry-status"]
    owner = bundle["sourceConnections"]["registry"]
    assert source["connection"] == "registry"
    assert "baseUrl" not in source and "authentication" not in source
    assert len(owner["endpoints"]) == 1
    reviewed_endpoint = owner["endpoints"][0]
    assert reviewed_endpoint["endpoint"] == "registry"
    assert reviewed_endpoint["authentication"]["type"] == "oauth2-private-key-jwt"
    requirements = {item["handle"]: item for item in bundle["requirements"]}
    assert len(requirements) == 3
    assert all(requirements[name]["acquisition"]["source"] == "registry-status"
               for name in BREG_DEFINITIONS)
    assert source["pack"]["version"] == manifest["provenance"]["behaviorRevision"]
    assert source["pack"]["digest"].startswith("sha256:")
    pack_root = bundle_path / source["pack"]["artifactPrefix"]
    pack = read(pack_root / "pack.yaml")
    assert pack["id"] == "registry-status"
    assert pack["version"] == source["pack"]["version"]
    assert pack["sourceRoutes"][0]["id"] == source["route"] == "lookup"
    assert pack["sourceRoutes"][0]["evidence"]["acquisitionPosture"] == "field-projected"
    assert pack["endpoints"][0]["hostProtocol"]["id"] == "registry-lookup-v1"
    facts = read(
        pack_root
        / pack["sourceRoutes"][0]["evidence"]["factsSchema"]["path"]
    )
    assert list(facts["properties"]) == ["status"], "identity must not become a fact"
    assert source["posture"] == "field-projected"
    assert len(source["inputs"]) == 2
    assert {item["selector"]["profile"] for item in source["inputs"].values()} == {
        "breg-8-registry-6-record-7-by-code",
        "breg-8-registry-6-record-22-by-registration-number",
    }
    report = json.loads(run(binaries["evidence"], "bundle-check", "--bundle", bundle_path,
                            "--json", "--posture", "development", environment=environment))
    assert len(report["requirements"]) == 3

    public_check = verify_public_check(workspace, binaries, environment, offline_cases)

    # The same generated pack must execute when the Registry model requires
    # host-owned access attribution. A copied project keeps this proof isolated
    # from the unlogged source and records only the fixed synthetic host values.
    logged_registry = workspace / "logged-registry"
    shutil.copytree(registry, logged_registry)
    logged_model_path = logged_registry / "registry.yaml"
    logged_model = read(logged_model_path)
    logged_model["recordTypes"]["record"]["accessLog"] = {
        "subjectField": "code",
        "retentionDays": 90,
        "trustedIntermediaries": ["evidence-service"],
    }
    write(logged_model_path, logged_model)
    logged_export = workspace / "logged-export"
    logged_arguments = list(export_arguments)
    logged_arguments[2] = logged_registry
    run(binaries["bregctl"], *logged_arguments, "--output", logged_export,
        environment=environment)
    logged_protocol = json.loads(
        (logged_export / "adapter-packs/registry-status/protocols/registry-lookup.json")
        .read_text()
    )
    assert logged_protocol["forwardAccessAttribution"] is True
    logged_project, logged_target = workspace / "logged-evidence", workspace / "logged-target"
    shutil.copytree(project, logged_project)
    shutil.copytree(target, logged_target)
    bind_logged_fixture_headers(logged_project)
    run(binaries["evidencectl"], "source", "update", "--export", logged_export,
        "--target", logged_target, "--posture", "development", logged_project,
        environment=environment)
    logged_fixtures = check_fixtures(
        logged_project, binaries, environment, target=logged_target,
        expected={
            **offline_cases, "fixtures/record-active.yaml": 12,
            "fixtures/record-status-pair.yaml": 12,
        },
    )

    # An unrelated Registry field changes provenance only, never assertion meaning.
    model_path = registry / "registry.yaml"
    model = read(model_path)
    fields = model["recordTypes"]["record"]["fields"]
    fields.append({"id": "operator-note", "type": "string", "maximumLength": 32,
                   "classification": "internal"})
    write(model_path, model)
    unrelated_export = workspace / "unrelated-export"
    run(binaries["bregctl"], *export_arguments, "--output", unrelated_export,
        environment=environment)
    unrelated_manifest = json.loads((unrelated_export / "source-export.json").read_text())
    assert unrelated_manifest["provenance"]["registryRevision"] != manifest["provenance"]["registryRevision"]
    assert unrelated_manifest["provenance"]["behaviorRevision"] == source["pack"]["version"]
    unrelated = json.loads(run(binaries["evidencectl"], "--format", "json", "source", "diff",
        "--export", unrelated_export, "--target", target, "--posture", "development", project,
        environment=environment))
    assert unrelated["provenanceChanged"] == ["registry-status"]
    assert not unrelated["affectedDefinitions"]
    assert len(unrelated["definitionRevisions"]) == 3
    assert all(item["change"] == "unchanged" for item in unrelated["definitionRevisions"])

    # An existing project may have formatter-style flow mappings when the
    # export changes. Keep the unowned authored suffix across the real update.
    reflow_import_collections(project)
    project_path = project / "evidence.yaml"
    boundary = "\n# Keep this authored comment and its surrounding blank lines.\n\n"
    formatted = project_path.read_text()
    authored_prefix = formatted.split("\nlookups:", 1)[0].encode()
    project_path.write_text(formatted.replace(
        "\nassertionDefinitions:", boundary + "assertionDefinitions:", 1))
    authored_suffix = project_path.read_bytes().split(boundary.encode(), 1)[1]

    # A consumed identity bound changes only the two definitions sharing that Source.
    next(field for field in fields if field["id"] == "code")["maximumLength"] = 63
    write(model_path, model)
    changed_export = workspace / "changed-export"
    run(binaries["bregctl"], *export_arguments, "--output", changed_export,
        environment=environment)
    for command in ["diff", "update"]:
        changed = json.loads(run(binaries["evidencectl"], "--format", "json", "source", command,
            "--export", changed_export, "--target", target, "--posture", "development", project,
            environment=environment))
        assert not changed["conflicts"]
        assert set(changed["affectedDefinitions"]) == BREG_DEFINITIONS
        changes = {item["requirement"]: item["change"] for item in changed["definitionRevisions"]}
        assert changes == {
            "urn:example:requirement:extract-record-active:v1": "unchanged",
            "urn:example:requirement:record-active:v1": "changed",
            "urn:example:requirement:record-status-pair:v1": "changed",
        }, changes

    updated = project_path.read_bytes()
    assert updated.startswith(authored_prefix + b"\nlookups:")
    assert updated.endswith(boundary.encode() + authored_suffix)
    members = {key.value: node for key, node in yaml.compose(updated).value}
    assert all(members[key].flow_style is False for key in ("lookups", "derivations", "sources"))
    verify_source_edit_roundtrip(project, changed_export, target, binaries["evidencectl"], environment)

    # A renamed consumed fact refuses before changing any authored input.
    field = next(field for field in fields if field["id"] == "status")
    field.update(id="lifecycle-status", apiName="lifecycleStatus")
    for profile in model["accessProfiles"].values():
        for permission in profile["permissions"]["records"]:
            for key in ["readableFields", "writableFields"]:
                if key in permission:
                    permission[key] = ["lifecycle-status" if name == "status" else name
                                       for name in permission[key]]
    write(model_path, model)
    renamed_export = workspace / "renamed-export"
    renamed_arguments = tuple("lifecycle-status" if arg == "status" else arg for arg in export_arguments)
    run(binaries["bregctl"], *renamed_arguments, "--output", renamed_export, environment=environment)
    before = authored_snapshot(project)
    for command in ["diff", "update"]:
        refused = run(binaries["evidencectl"], "source", command, "--export", renamed_export,
                      "--target", target, "--posture", "development", project,
                      environment=environment, refused=True)
        assert "reads fact `status`" in refused, refused
        assert authored_snapshot(project) == before
    return {
        "proofBoundary": "offline export/import, fixtures and package; no live services",
        "exportArtifacts": len(manifest["artifacts"]),
        "fixtureCases": sum(item["evaluatedCases"] for item in fixtures["fixtures"]),
        "definitions": 3, "sources": 2, "behaviorRevision": source["pack"]["version"],
        "packageDigest": report["packageDigest"], "tamperedImport": "refused without authored changes",
        "unreadableFactExport": "refused", "provenanceOnlyRevisions": "unchanged",
        "consumedChangeRevisions": "both BReg definitions changed; offline definition unchanged",
        "nativeSourceUpdate": "passed", "renamedFactUpdate": "refused without authored changes",
        "loggedFixtureCases": sum(item["evaluatedCases"] for item in logged_fixtures["fixtures"]),
        **public_check,
    }


def verify_dev_source(workspace: Path, binaries: dict[str, Path], renewal: bool,
                      preview_client: Path | None) -> dict:
    """Start one native run with the maintained lookup-only profile."""
    environment = dict(os.environ)
    environment.pop("RSTACK_DEV_DATABASE_URL", None)
    environment.pop("RSTACK_DEV_DATABASE_CA", None)
    for name in ("breg", "bregctl", "evidence", "evidencectl"):
        environment[f"RSTACK_{name.upper()}_BIN"] = str(binaries[name])
    environment["EVIDENCE_BIN"] = str(binaries["evidence"])
    environment["REGISTRY_STACK_POSTURE"] = "development"
    registry, project = workspace / "registry", workspace / "evidence"
    target, export = workspace / "target", workspace / "export"
    shutil.copytree(INPUTS / "registry", registry)
    model_path = registry / "registry.yaml"
    model = read(model_path)
    model["recordTypes"]["record"]["fields"].append({
        "id": "sequence", "type": "int64", "classification": "internal",
    })
    source_permission = model["accessProfiles"]["evidence-source"]["permissions"]["records"][0]
    source_permission["readableFields"].append("sequence")
    write(model_path, model)
    run(binaries["evidencectl"], "init", project, "--template-dir", INPUTS / "offline-starter",
        "--profile", "local", environment=environment)
    run(binaries["bregctl"], "generate", "evidence-source", registry,
        "--access-profile", "evidence-source", "--record-type", "record",
        "--selector", "by-code", "--selector", "by-registration-number",
        "--fields", "status,sequence", "--optional-fields", "sequence",
        "--source-id", "registry-status", "--connection", "registry",
        "--authentication", "oauth2-private-key-jwt", "--output", export, environment=environment)
    run(binaries["evidencectl"], "source", "import", "--export", export, project,
        environment=environment)
    authored = read(project / "evidence.yaml")
    fragment = read(INPUTS / "starter/definitions.yaml.fragment")
    authored["sources"].pop("record-status")
    authored["assertionDefinitions"] = fragment["assertionDefinitions"]
    authored["derivations"] = fragment["derivations"]
    write(project / "evidence.yaml", authored)
    for directory in ("functions", "fixtures"):
        shutil.copytree(INPUTS / "starter" / directory, project / directory, dirs_exist_ok=True)
    bind_int64_fixture_field(project)

    run(binaries["evidencectl"], "target", "new", target, project, "--local",
        environment=environment)
    settings = read(target / "target.yaml")
    settings.pop("extracts", None)
    settings["signer"] = read(project / "local-target.yaml")["signer"]
    settings["connections"] = {"registry": {"endpoints": {"registry": {
        "origin": "https://registry.example.invalid",
        "authentication": {
            "type": "oauth2-private-key-jwt",
            "clientIdRef": "secret:file/deployed-client-id",
            "clientAssertionKeyRef": "secret:file/deployed-client-key",
            "clientAssertionAudience": "https://identity.example.invalid",
            "scope": "deployment:placeholder",
            "resource": "urn:deployment:placeholder",
            "maximumCacheSeconds": 600,
        },
    }}}}
    authority = read(target / settings["authority"])
    for name, profile in authority["accessProfiles"].items():
        profile["requesterTags"] = [name]
    caller_profile = next(name for name, profile in authority["accessProfiles"].items()
                          if any(grant["definition"] == "record-active"
                                 for grant in profile["grants"]))
    settings["authority"] = "dev-authority.yaml"
    write(project / "dev-authority.yaml", authority)
    target_file = project / "local-target.yaml"
    write(target_file, settings)
    native_check = json.loads(run(
        binaries["evidencectl"], "--format", "json", "check", project,
        "--posture", "development", environment=environment,
    ))
    registry_source = next(source for source in native_check["sources"]
                           if source["id"] == "registry-status")
    maximum = registry_source["facts"]["properties"]["sequence"]["maximum"]
    assert type(maximum) is int and maximum == 2**63 - 1

    dev = read(registry / "dev.yaml")
    dev.pop("products")
    dev["issuer"] = "run"
    dev["audiences"]["evidence"] = "urn:example:audience:local-evidence"
    dev["bindings"] = {"evidenceSource": {"connection": "registry", "identity": "source"}}
    dev["people"]["caller"] = {
        "subject": "synthetic-caller", "client": "synthetic-caller", "roles": ["evidence-caller"],
        "claims": {"evidence": {"evidence_audience": "urn:example:audience:local-evidence"}},
    }
    write(workspace / "dev.yaml", dev)
    shutil.copyfile(registry / "dev-journeys.yaml", workspace / "dev-journeys.yaml")
    service = read(registry / "service.yaml")
    service["products"] = {
        product: {"projects": {product: {"path": path}}}
        for product, path in (("breg", "registry"), ("evidence", "evidence"))
    }
    service["roles"]["evidence-caller"] = {
        "actorKind": "service", "claims": ["evidence_audience"],
        "accessProfiles": {"evidence": [caller_profile]},
    }
    if preview_client:
        subprocess.run(["npm", "install", "--no-audit", "--no-fund", "--ignore-scripts", str(preview_client)],
                       cwd=workspace, check=True, stdout=subprocess.DEVNULL, timeout=120)
        preview_root = workspace / "web"
        (preview_root / "src").mkdir(parents=True)
        (preview_root / "public").mkdir()
        (preview_root / "src/page.ts").write_text('document.title = "Bound Evidence source";\n')
        (preview_root / "public/index.html").write_text('<!doctype html><title>Evidence</title>\n')
        write(workspace / "manifest.yaml", {
            "public_services": [{"id": "record-verification", "title": "Check record status"}],
        })
        service["service"] = {"manifest": "manifest.yaml", "publicService": "record-verification"}
        service["ui"] = {"project": "web", "output": "dist"}
        second = dict(deepcopy(dev["people"]["operator"]), subject="second-operator", client="second-operator")
        dev["people"]["second-operator"] = second
        dev["preview"] = {"page": "/", "actors": {
            name: {"breg": {"post": ["/v1/records/records"]}}
            for name in ("operator", "second-operator")
        }}
        write(workspace / "dev.yaml", dev)
    write(workspace / "service.yaml", service)
    shutil.copytree(project, workspace / "second-evidence")

    def snapshot() -> tuple:
        return (
            authored_snapshot(registry), authored_snapshot(project),
            *((workspace / name).read_bytes() for name in ("dev.yaml", "service.yaml", "dev-journeys.yaml")),
        )

    with dev_workspace(workspace) as state:
        environment["RSTACK_DEV_STATE_DIR"] = str(state / "state")
        stack = ["--install-root", state / "install", "--format", "json", "dev"]
        def dev_command(action: str, *args: object, refused: bool = False) -> dict:
            return json.loads(run(binaries["rstack"], *stack, action, *args,
                                  environment=environment, refused=refused))

        original_target = target_file.read_bytes()
        original_dev = (workspace / "dev.yaml").read_bytes()
        original_service = (workspace / "service.yaml").read_bytes()
        binding = dev["bindings"]["evidenceSource"]
        endpoint = settings["connections"]["registry"]["endpoints"]["registry"]
        for file, document, original, mapping, key, value, diagnostic in [
            (target_file, settings, original_target, endpoint, "authentication",
             {"type": "bearer", "tokenRef": "secret:file/token"}, "oauth2-private-key-jwt"),
            (workspace / "dev.yaml", dev, original_dev, binding, "connection",
             "absent", "no HTTP endpoints"),
            (workspace / "dev.yaml", dev, original_dev, binding, "identity",
             "absent", "does not name a test person"),
            (workspace / "dev.yaml", dev, original_dev, dev["people"]["operator"], "client",
             dev["people"]["source"]["client"], "client must be dedicated"),
            (workspace / "service.yaml", service, original_service, service["products"]["evidence"],
             "projects", {"evidence": {"path": "evidence"}, "second": {"path": "second-evidence"}},
             "exactly one Evidence"),
        ]:
            previous = mapping[key]
            mapping[key] = value
            write(file, document)
            if key == "projects":
                dev["audiences"]["second"] = "urn:example:second-evidence"
                write(workspace / "dev.yaml", dev)
            try:
                refusal = dev_command("check", workspace, refused=True)
                assert diagnostic in json.dumps(refusal), refusal
            finally:
                mapping[key] = previous
                file.write_bytes(original)
                if key == "projects":
                    del dev["audiences"]["second"]
                    (workspace / "dev.yaml").write_bytes(original_dev)

        before = snapshot()
        assert dev_command("check", workspace)["ok"] is True
        assert before == snapshot()
        started, interrupted = start_development(
            [str(binaries["rstack"]), *map(str, stack), "start", str(workspace), "--ttl", "15m"],
            environment,
        )
        report = json.loads(started.stdout)
        if started.returncode:
            raise DevCleanupPending(f"development start refused: {report.get('error', {})}")
        run_id = report["run_id"]
        try:
            if interrupted:
                raise interrupted
            assert report["status"] == "ready"
            project_status = dev_command("status", workspace)
            assert Path(project_status["project"]) == workspace.resolve()
            assert project_status["runs"] == [{"run_id": run_id, "status": "ready"}]
            assert dev_command("status", run_id)["run_id"] == run_id
            run_root = state / "state" / run_id
            rendered = read(run_root / "evidence-target/target.yaml")
            source = rendered["connections"]["registry"]["endpoints"]["registry"]
            assert source["origin"] == report["products"]["breg"]
            token = urlparse(source["authentication"]["tokenEndpoint"])
            secret_root = Path(rendered["secretProviders"]["file"]["root"])
            assert secret_root == run_root / "evidence-project/.generated/secrets"
            key = secret_root / source["authentication"]["clientAssertionKeyRef"].removeprefix("secret:file/")
            assert key.stat().st_mode & 0o777 == 0o600
            assert secret_root.stat().st_mode & 0o777 == 0o700
            assert key.is_file()
            assert source["authentication"]["scope"] == "registry:evidence:lookup"
            assert source["authentication"]["resource"] == dev["audiences"]["breg"]

            refused = dev_command("token", run_id, "--as", "source", refused=True)
            assert "run-local token endpoint" in json.dumps(refused)
            headers = dev_command("token", run_id, "--as", "caller")["credentials"][0]["header_file"]
            origin = report["products"]["evidence"]
            runtime = report["runtimeConfigs"]["evidence"]
            for name in ["record-active", "record-active-renewed"] if renewal else ["record-active"]:
                if name.endswith("-renewed"):
                    # Run-local machine tokens have a five-minute lifetime.
                    time.sleep(301)
                prepared = project / ".evidence" / "requests" / name
                ctl = binaries["evidencectl"]
                response = state / f"{name}.jws.json"
                verified = state / f"{name}.verified.json"
                command = [
                    str(ctl), "request", "prepare", "--definition", "record-active",
                    "--evidence-url", origin, "--header", f"@{headers}", "--runtime-config", runtime,
                    "--purpose", "record-verification", "--name", name,
                    "--subject", "subject@breg-8-registry-6-record-7-by-code:code=SYNTHETIC-ACTIVE",
                ]
                subprocess.run(command, cwd=project, env=environment, check=True,
                               stdout=subprocess.DEVNULL, timeout=120)
                run(ctl, "api", "/v1/evidence", "--url", origin, "--header", f"@{headers}",
                    "--input", prepared / "request.json", "--accept", "application/jose+json",
                    "--output", response, environment=environment)
                proof = run(ctl, "verify", response, "--context", prepared / "verification.json",
                            "--output", verified, environment=environment)
                assert "VERIFIED" in proof
                assert json.loads(verified.read_text())["supportedValues"][0]["value"] is True
        finally:
            try:
                assert dev_command("stop", run_id, "--clean")["status"] == "stopped"
            except Exception as error:
                raise DevCleanupPending(f"run {run_id} could not be confirmed stopped") from error
        assert dev_command("status", workspace)["runs"] == []
        assert not key.exists()
        try:
            with socket.create_connection((token.hostname, token.port), timeout=1):
                raise AssertionError("the run token socket is still listening after stop")
        except ConnectionRefusedError:
            pass
        assert before == snapshot()
    return {"checkRefusals": 5, "nativeFactMaximum": maximum, "signedAnswerVerified": True,
            "renewalVerified": renewal, "preview": preview_client is not None}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["bregctl", "evidencectl", "evidence"]:
        parser.add_argument(f"--{name}", type=Path, default=shutil.which(name))
    parser.add_argument("--breg", type=Path, help="native BReg runtime for the served licence check")
    parser.add_argument("--rstack", type=Path, help="native launcher for the served licence check")
    parser.add_argument("--dev-source-binding", action="store_true", help="test one bound BReg and Evidence run")
    parser.add_argument("--preview-client", type=Path,
                        help="matching @registrystack/client tarball for a multi-actor preview")
    parser.add_argument("--renewal", action="store_true", help="wait for the bound source token to expire")
    parser.add_argument("--work-dir", type=Path, help="new private directory retaining synthetic outputs")
    args = parser.parse_args()
    binaries = {}
    if bool(args.breg) != bool(args.rstack):
        parser.error("provide both --breg and --rstack for the served licence check")
    names = ["bregctl", "evidencectl", "evidence"]
    if args.breg:
        names.extend(["breg", "rstack"])
    for name in names:
        path = getattr(args, name)
        if path is None or not path.is_file():
            parser.error(f"provide --{name} with a matching native executable")
        binaries[name] = path.resolve()
    if (args.dev_source_binding and not args.breg) or ((args.renewal or args.preview_client) and not args.dev_source_binding):
        parser.error("--dev-source-binding needs --breg and --rstack, and --renewal or --preview-client needs --dev-source-binding")

    def verify_selected(workspace: Path) -> dict:
        if args.dev_source_binding:
            return verify_dev_source(workspace, binaries, args.renewal, args.preview_client.resolve() if args.preview_client else None)
        return verify_live_public_check(workspace, binaries) if args.breg else verify(workspace, binaries)

    if args.work_dir:
        workspace = args.work_dir.resolve()
        workspace.mkdir(mode=0o700)
        report = verify_selected(workspace)
    else:
        with tempfile.TemporaryDirectory(prefix="breg-evidence-composition-") as directory:
            workspace = Path(directory).resolve()
            report = verify_selected(workspace)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
