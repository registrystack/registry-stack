#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Exercise the v0.55 BReg predecessor window with verified native release binaries."""

import argparse
import base64
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from reserve_port import ReservedPort  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
FORMATS = "id.registrystack.org/formats/breg"
ISSUER = "https://issuer.example.invalid"
AUDIENCE = "urn:registry:predecessor-test"
SCOPE = "fixture:write"
# The disposable server trusts loopback logins, but provisioning reads a password.
ROLE_PASSWORD = "synthetic-loopback-only"


def run(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=90, check=False)
    if result.returncode:
        raise AssertionError(f"{Path(args[0]).name} {args[1]} exited {result.returncode}")
    return result.stdout


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def ctl(binary, command, *args, refusal=None):
    result = subprocess.run(
        [binary, *command.split(), "--format", "json", "--posture", "development", *args],
        capture_output=True,
        timeout=90,
        check=False,
    )
    document = json.loads(result.stdout)
    codes = [item["code"] for item in document.get("diagnostics", [])]
    if refusal is None:
        issues = [(item["code"], item["path"]) for item in document.get("diagnostics", [])]
        assert result.returncode == 0 and document["ok"], (command, issues)
    else:
        assert result.returncode == 1 and not document["ok"], (command, codes)
        assert refusal in codes, (command, codes)
    # Tools name each explicit production setting of the runtime file on stderr.
    unexpected = [
        line
        for line in result.stderr.decode().splitlines()
        if not line.startswith("Explicit production setting ")
    ]
    assert not unexpected, (command, unexpected)
    return document


def fixture(root, *, add_optional_field=False):
    optional_field = ""
    if add_optional_field:
        optional_field = """      - id: notes
        type: string
        maximumLength: 100
        classification: internal
"""
    project = root / "project"
    (project / "tests").mkdir(parents=True)
    (project / "registry.yaml").write_text(
        f"""apiVersion: {FORMATS}/project/v1
kind: BRegProject
project:
  id: retained-fixture
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.invalid
  display: {{label: Retained fixture}}
package: {{sourceRevision: fixture-0.1.0}}
datasets:
  entries: {{display: {{label: Entries}}}}
recordTypes:
  entry:
    route: entries
    primaryDataset: entries
    mutationMode: mutable
    display: {{label: Entry}}
    fields:
      - id: name
        type: string
        required: true
        minimumLength: 1
        maximumLength: 100
        classification: internal
      - id: jurisdiction
        type: string
        required: true
        minimumLength: 1
        maximumLength: 40
        classification: internal
      - id: number
        type: string
        required: true
        minimumLength: 8
        maximumLength: 32
        classification: internal
        generate: {{type: sequence, prefix: "SEQ-", minimumDigits: 4, scope: [jurisdiction]}}
      - id: code
        type: string
        required: true
        minimumLength: 12
        maximumLength: 12
        classification: internal
        generate: {{type: random, prefix: "REF-", length: 8}}
{optional_field}accessProfiles:
  editor:
    default: true
    principalClaim: registry_principal
    requiredScopes: ["{SCOPE}"]
    permissions:
      records:
        - recordType: entry
          operations: [create, get]
          rowBoundaries: unrestricted
          readableFields: [name, jurisdiction, number, code]
          writableFields: [name, jurisdiction]
""",
        encoding="utf-8",
    )
    (project / "tests/journeys.yaml").write_text(
        f"""apiVersion: {FORMATS}/journeys/v1
kind: BRegJourneys
journeys:
  - id: retained
    steps:
      - id: create
        recordType: entry
        accessProfile: editor
        claims: {{principal: fixture-editor, scopes: ["{SCOPE}"]}}
        request: {{type: create, data: {{name: schema test, jurisdiction: north}}}}
        expect: {{outcome: success, status: 201, fields: {{name: schema test, jurisdiction: north, number: SEQ-0001}}}}
""",
        encoding="utf-8",
    )
    return project


def candidate_fixture(predecessor, project):
    shutil.copytree(predecessor, project)
    run(sys.executable, REPO / "products/breg/scripts/convert-display.py",
        "--write", project / "registry.yaml")
    return project


def credentials(root):
    secrets = root / "secrets"
    secrets.mkdir(mode=0o700)
    key = root / "fixture.pem"
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)

    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    public = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    jwk = {"alg": "EdDSA", "crv": "Ed25519", "kid": "fixture", "kty": "OKP"}
    write(secrets / "jwks", {"keys": [{**jwk, "x": b64(public).decode()}]})
    now = int(time.time())
    header = {"alg": "EdDSA", "kid": "fixture", "typ": "JWT"}
    claims = {
        "aud": AUDIENCE,
        "iss": ISSUER,
        "sub": "fixture-editor",
        "client_id": "fixture",
        "registry_actor_kind": "service",
        "registry_principal": "fixture-editor",
        "iat": now,
        "exp": now + 900,
        "scope": SCOPE,
    }
    signing_input = root / "signing-input"
    unsigned = b".".join(b64(json.dumps(part).encode()) for part in (header, claims))
    signing_input.write_bytes(unsigned)
    signature = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", signing_input)
    token = b".".join((unsigned, b64(signature))).decode()
    (secrets / "token").write_text(token, encoding="ascii")
    for key in ("audit-key", "cursor-key"):
        (secrets / key).write_text(os.urandom(32).hex(), encoding="ascii")
    binding = root / "credentials.yaml"
    binding.write_text(
        f"""apiVersion: {FORMATS}/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: retained
    stepId: create
    credential: {{type: bearer, tokenRef: secret:file/token}}
""",
        encoding="utf-8",
    )
    return binding, token


def runtime(root, database, postgres_port, package, listener=0, predecessor=False):
    placement = {"bind": f"127.0.0.1:{listener}"}
    # BReg before v0.63.0 refuses the member that later releases require.
    if not predecessor:
        placement["tlsTermination"] = "loopback-plaintext"
    for role in ("migration", "runtime"):
        (root / "secrets" / f"{database}-{role}").write_text(
            f"postgresql://fixture_{role}:{ROLE_PASSWORD}@127.0.0.1:{postgres_port}/{database}?sslmode=disable",
            encoding="ascii",
        )
    return write(
        root / f"{database}.yaml",
        {
            "apiVersion": f"{FORMATS}/runtime/v1",
            "kind": "BRegRuntimeConfig",
            "listener": placement,
            "identity": {
                "environment": "local",
                "instanceId": "fixture",
                "databaseId": "fixture-db",
            },
            "package": {"root": str(package)},
            "secretProviders": {"file": {"root": str(root / "secrets")}},
            "database": {
                "migrationUrlRef": f"secret:file/{database}-migration",
                "runtimeUrlRef": f"secret:file/{database}-runtime",
                "transport": "loopback-plaintext",
                "pool": {"maximumConnections": 4},
                "roles": {"migration": "fixture_migration", "runtime": "fixture_runtime"},
            },
            "authentication": {
                "oidc": {
                    "issuers": {
                        "fixture": {
                            "issuer": ISSUER,
                            "audience": AUDIENCE,
                            "allowedAlgorithm": "EdDSA",
                            "actorKind": "service",
                            "allowedClients": ["fixture"],
                            "scopeClaim": "scope",
                            "scopeSeparator": " ",
                            "accessTokenType": "JWT",
                            "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
                            "maximumTokenLifetimeSeconds": 3600,
                            "leewayMilliseconds": 1000,
                        }
                    }
                },
                "authorityClaims": {"principal": "registry_principal"},
            },
            "audit": {"hashKeyRef": "secret:file/audit-key", "path": str(root / "audit.jsonl"), "retentionDays": 90},
            "cursor": {"secretRef": "secret:file/cursor-key"},
        },
    )


def postgres(container, database, *commands, data=None):
    args = [
        "docker",
        "exec",
        "-i",
        container,
        "psql",
        "-Xq",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        database,
    ]
    for command in commands:
        args.extend(["-c", command])
    return run(*args, data=data)


def provision(container, database, restore=None):
    postgres(container, "postgres", f"CREATE DATABASE {database}")
    postgres(
        container,
        database,
        f"REVOKE ALL ON DATABASE {database} FROM PUBLIC",
        f"GRANT CONNECT ON DATABASE {database} TO fixture_migration, fixture_runtime",
    )
    if restore is not None:
        postgres(container, database, data=restore)
        return
    postgres(
        container,
        database,
        "CREATE EXTENSION btree_gist",
        *(
            f"CREATE SCHEMA registry_{schema} AUTHORIZATION fixture_migration"
            for schema in ("internal", "data", "source", "derived", "context")
        ),
    )


def provision_policy_roles(binary, admin, config, *source):
    """Create the policy roles of each access profile, as an operator does."""
    ctl(binary, "provision", "--runtime-config", config, "--admin-url-file", admin, *source)


def native_record(port, token, record_id=None, *, jurisdiction=None, idempotency_key=None):
    url = f"http://127.0.0.1:{port}/v1/records/entries"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = None
    if record_id is None:
        assert jurisdiction and idempotency_key
        headers["Idempotency-Key"] = idempotency_key
        body = json.dumps(
            {"data": {"name": "retained synthetic record", "jurisdiction": jurisdiction}}
        ).encode()
    request = urllib.request.Request(
        url if record_id is None else f"{url}/{record_id}",
        data=body,
        headers=headers,
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        assert response.status == (201 if record_id is None else 200)
        return json.load(response)["data"]


def assert_generated_identifiers(record, jurisdiction, number):
    domain = record["domainData"]
    assert domain["jurisdiction"] == jurisdiction, "the Record did not retain its scope"
    assert domain["number"] == number, f"{jurisdiction} did not allocate {number}"
    code = domain["code"]
    assert code.startswith("REF-") and len(code) == 12, "invalid random identifier"


@contextlib.contextmanager
def serving(binary, config, port):
    with (
        tempfile.TemporaryFile() as logs,
        subprocess.Popen(
            [binary, "--posture", "development", "--runtime-config", config],
            stdout=logs,
            stderr=subprocess.DEVNULL,
        ) as process,
    ):
        try:
            for _ in range(1200):
                if process.poll() is not None:
                    logs.seek(0)
                    errors = []
                    for line in logs:
                        fields = json.loads(line).get("fields", {})
                        if fields.get("message") == "Base Registry Engine stopped":
                            errors.append(fields.get("error"))
                    raise AssertionError(f"BReg exited before readiness: {errors}")
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/ready", timeout=1):
                        break
                except (urllib.error.URLError, TimeoutError):
                    time.sleep(0.1)
            else:
                raise AssertionError("BReg readiness deadline expired")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def package(ctl_bin, project, config, root, binding, baseline=None):
    receipt = root / "receipt.json"
    args = [] if baseline is None else ["--baseline-package", baseline]
    rehearsal = ctl(
        ctl_bin,
        "test",
        project,
        "--runtime-config",
        config,
        "--credentials",
        binding,
        "--output",
        receipt,
        *args,
    )
    ctl(ctl_bin, "package", project, "--test-receipt", receipt, "--output", root / "build", *args)
    drift = any(
        diagnostic["code"] == "migration.rehearsal.baseline-fingerprint-drift"
        for diagnostic in rehearsal.get("diagnostics", [])
    )
    return root / "build/package", drift


def digest(path):
    return "sha256:" + hashlib.sha256((path / "SHA256SUMS").read_bytes()).hexdigest()


def exercise(root, container, postgres_port, release, legacy, candidate):
    predecessor_version = f"0.{release}.0"
    for binary in legacy:
        version = run(binary, "--version").decode().split()[-1]
        assert version == predecessor_version, (binary.name, version)
    root.mkdir()
    project = fixture(root)
    binding, token = credentials(root)
    for name in ("test", "old", "rehearsal"):
        provision(container, f"r{release}_{name}")
    pending = root / "pending"
    pending.mkdir()
    baseline, _ = package(
        legacy[0],
        project,
        runtime(root, f"r{release}_test", postgres_port, pending, predecessor=True),
        root,
        binding,
    )
    baseline_manifest = json.loads((baseline / "package.json").read_bytes())["manifest"]
    compiler_release = baseline_manifest["compiler"].get("release")
    expected_release = predecessor_version if release == "55" else None
    assert compiler_release == expected_release, (expected_release, compiler_release)
    # Held until this function returns: both versions serve on this port.
    reserved = ReservedPort()
    port = reserved.number
    old_config = runtime(root, f"r{release}_old", postgres_port, baseline, port, predecessor=True)
    ctl(legacy[0], "apply", "--runtime-config", old_config, "--package", baseline, "--initial")
    with serving(legacy[1], old_config, port):
        written = native_record(port, token, jurisdiction="north", idempotency_key="retained-fixture")
    assert_generated_identifiers(written, "north", "SEQ-0001")
    dump = run("docker", "exec", container, "pg_dump", "-U", "postgres", f"r{release}_old")
    provision(container, f"r{release}_restored", restore=dump)
    # Verify the original authored layout with the tools that sealed it.
    restored = runtime(root, f"r{release}_restored", postgres_port, baseline, port, predecessor=True)
    ctl(legacy[0], "verify", "--runtime-config", restored)
    # The same package and database, in the file the candidate reads.
    restored = runtime(root, f"r{release}_restored", postgres_port, baseline, port)
    assert ctl(candidate[0], "status", "--runtime-config", restored)[
        "activePackageDigest"
    ] == digest(baseline)
    # The candidate does not serve the authored display layout, but every leg
    # is an eligible predecessor: keep the database and derive a successor.
    refused = ctl(candidate[0], "verify", "--runtime-config", restored,
                  refusal="verify.package.predecessor-successor-required")
    message = refused["diagnostics"][0]["message"]
    assert "--baseline-package" in message, message
    assert "fresh database" not in message.lower(), message
    converted = candidate_fixture(project, root / "converted-project")
    diff = ctl(candidate[0], "diff", converted, "--runtime-config", restored)
    assert diff["changes"] == [], diff["changes"]
    direct_diff = ctl(candidate[0], "diff", converted, "--package", baseline)
    assert direct_diff["changes"] == diff["changes"]
    assert direct_diff["baselinePackageRevision"] == diff["baselinePackageRevision"] == digest(baseline)
    assert direct_diff["baselineAssurance"] == "integrity-only"
    build = root / "candidate"
    build.mkdir()
    candidate_version = run(candidate[0], "--version").decode().split()[-1].removesuffix("-dev")
    release_only = compiler_release != candidate_version
    # A matching compiler needs an additive change to exercise activation.
    candidate_project = converted if release_only else candidate_fixture(
        fixture(build, add_optional_field=True), build / "converted-project"
    )
    rehearsal = runtime(root, f"r{release}_rehearsal", postgres_port, baseline)
    admin = root / "admin-url"
    admin.write_text(
        f"postgresql://postgres:{ROLE_PASSWORD}@127.0.0.1:{postgres_port}/postgres?sslmode=disable",
        encoding="ascii",
    )
    provision_policy_roles(
        candidate[0], admin, rehearsal, candidate_project, "--baseline-package", baseline
    )
    successor, baseline_fingerprint_drift = package(
        candidate[0], candidate_project, rehearsal, build, binding, baseline
    )
    successor_manifest = json.loads((successor / "package.json").read_bytes())["manifest"]
    assert successor_manifest["compiler"]["release"] == candidate_version
    plan = json.loads((successor / "database/migration-plan.json").read_bytes())
    assert plan["fromPackageDigest"] == digest(baseline)
    if release_only:
        assert plan.get("changes", []) == []
        if (predecessor_version, candidate_version) == ("0.54.0", "0.55.0"):
            assert plan["statements"] == []
    else:
        assert plan["changes"] == [{
            "class": "compatible-additive",
            "code": "field-added-optional",
            "target": {"kind": "field", "recordTypeId": "entry", "memberId": "notes"},
        }], plan["changes"]
        assert plan["statements"]
    activation = ["--runtime-config", restored, "--package", successor]
    planned = ctl(candidate[0], "plan", *activation)
    assert planned["activePackageDigest"] == digest(baseline)
    assert planned["packageDigest"] == digest(successor)
    assert planned["activation"] == "successor" and planned["pending"] is True
    if release in ("53", "55"):
        tampered = root / "tampered"
        shutil.copytree(baseline, tampered)
        openapi = tampered / "openapi/openapi.json"
        openapi.chmod(0o600)
        openapi.write_bytes(b"!" + openapi.read_bytes()[1:])
        invalid = runtime(root, f"r{release}_restored", postgres_port, tampered)
        ctl(
            candidate[0],
            "apply",
            "--runtime-config",
            invalid,
            "--package",
            successor,
            refusal="apply.package.refused",
        )
        if release == "53":
            intact = runtime(root, f"r{release}_restored", postgres_port, successor)
            for command in ("plan", "apply"):
                ctl(
                    candidate[0],
                    command,
                    "--runtime-config",
                    intact,
                    "--package",
                    successor,
                    refusal="apply.package.active-mismatch",
                )
            older = (
                REPO / "crates/registry-breg/tests/fixtures/v0.52.0-notification-predecessor/package"
            )
            invalid = runtime(root, f"r{release}_restored", postgres_port, older)
            report = ctl(
                candidate[0],
                "apply",
                "--runtime-config",
                invalid,
                "--package",
                successor,
                refusal="apply.package.predecessor-unreadable",
            )
            assert "v0.52" in report["diagnostics"][0]["message"]
        restored = runtime(root, f"r{release}_restored", postgres_port, baseline, port)
        assert ctl(candidate[0], "status", "--runtime-config", restored)[
            "activePackageDigest"
        ] == digest(baseline)
    provision_policy_roles(candidate[0], admin, restored, "--package", successor)
    ctl(candidate[0], "apply", *activation)
    active = runtime(root, f"r{release}_restored", postgres_port, successor, port)
    ctl(candidate[0], "verify", "--runtime-config", active)
    # The original fixture server is retired. Claim the logical restore before serving it.
    ctl(
        candidate[0],
        "instance-claim adopt",
        "--runtime-config",
        active,
        "--acknowledge-original-retired",
    )
    with serving(candidate[1], active, port):
        status = ctl(candidate[0], "status", "--runtime-config", active)
        assert status["activePackageDigest"] == digest(successor)
        assert status["maintenanceStatus"] == "ready"
        retained = native_record(port, token, written["recordId"])
        for field in ("recordId", "revisionId", "domainData"):
            assert retained[field] == written[field], field
        # A new scope starts independently, while the retained scope continues.
        for jurisdiction, number in (("south", "SEQ-0001"), ("north", "SEQ-0002"), ("south", "SEQ-0002")):
            created = native_record(
                port, token, jurisdiction=jurisdiction, idempotency_key=f"successor-{jurisdiction}-{number}"
            )
            assert_generated_identifiers(created, jurisdiction, number)
    model = "an unchanged model" if release_only else "one optional field added"
    print(
        f"v{predecessor_version} to v{candidate_version} passed with {model}, "
        "retained identifiers and independent scoped sequences"
    )
    print(f"  predecessor {digest(baseline)}")
    print(f"  successor   {digest(successor)}")
    print(f"  baseline fingerprint drift finding: {baseline_fingerprint_drift}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for prefix in ("v053", "v054", "v055", "candidate"):
        for tool in ("bregctl", "breg"):
            parser.add_argument(f"--{prefix}-{tool}", required=True, type=Path)
    parser.add_argument("--postgres-image", default="postgres:18.7")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="breg-retained-") as temporary:
        container = (
            run(
                "docker",
                "run",
                "--rm",
                "--detach",
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                args.postgres_image,
            )
            .decode()
            .strip()
        )
        try:
            for _ in range(480):
                try:
                    run(
                        "docker",
                        "exec",
                        container,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    )
                    break
                except AssertionError:
                    time.sleep(0.25)
            else:
                raise AssertionError("PostgreSQL readiness deadline expired")
            address = run("docker", "port", container, "5432/tcp").decode().strip()
            port = int(address.rsplit(":", 1)[1])
            postgres(
                container,
                "postgres",
                *(
                    f"CREATE ROLE fixture_{role} LOGIN NOINHERIT PASSWORD '{ROLE_PASSWORD}'"
                    for role in ("runtime", "migration")
                ),
            )
            for release, tools in (
                ("53", (args.v053_bregctl, args.v053_breg)),
                ("54", (args.v054_bregctl, args.v054_breg)),
                ("55", (args.v055_bregctl, args.v055_breg)),
            ):
                exercise(
                    Path(temporary) / release,
                    container,
                    port,
                    release,
                    tools,
                    (args.candidate_bregctl, args.candidate_breg),
                )
        finally:
            run("docker", "stop", container)


if __name__ == "__main__":
    main()
