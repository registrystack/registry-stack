#!/usr/bin/env python3
"""Exercise BReg-generated check codes against the served Evidence public check.

Pass matching --breg, --bregctl, --evidence, --evidencectl and --rstack binaries.
The launcher provisions disposable PostgreSQL state. PyYAML is required.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

composition = runpy.run_path(str(Path(__file__).with_name("verify-composition.py")))
author_public_check = composition["author_public_check"]
dev_workspace = composition["dev_workspace"]
managed_product = composition["managed_product"]
public_check_arguments = composition["public_check_arguments"]
public_check_registry = composition["public_check_registry"]
read, write, run = (composition[name] for name in ("read", "write", "run"))

BASE32 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
DEFAULT = set("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")


def author_registry(registry: Path) -> None:
    public_check_registry(registry)
    path = registry / "registry.yaml"
    model = read(path)
    fields = model["recordTypes"]["record"]["fields"]
    check_code = next(field for field in fields if field["id"] == "check-code")
    check_code["generate"] = {"type": "random", "length": 24, "alphabet": "base32"}
    fields.append({
        **check_code, "id": "default-code", "apiName": "defaultCode",
        "generate": {"type": "random", "length": 24},
    })
    for name in ("operator", "evidence-source"):
        [grant] = model["accessProfiles"][name]["permissions"]["records"]
        if "check-code" in grant.get("writableFields", []):
            grant["writableFields"].remove("check-code")
        if name == "operator":
            grant["readableFields"].append("default-code")
    write(path, model)


def author_evidence(project: Path, exported: Path, binaries: dict[str, Path]) -> None:
    author_public_check(project, exported, binaries, dict(os.environ))
    authored_path = project / "evidence.yaml"
    authored = read(authored_path)
    for section, entry in [
        ("assertionDefinitions", "extract-record-active"),
        ("derivations", "extract-record-active"),
        ("lookups", "record-by-code-v1"),
        ("sources", "record-status"),
    ]:
        authored[section].pop(entry)
    write(authored_path, authored)

    fixture_path = project / "fixtures/record-check.yaml"
    fixture = read(fixture_path)
    for case in fixture["cases"]:
        if acquisition := case.get("acquisition"):
            acquisition["intercepts"] = [
                entry for entry in acquisition["intercepts"] if entry["type"] != "token-endpoint"
            ]
            acquisition["exchanges"] = [
                entry for entry in acquisition["exchanges"] if not entry["request"].get("tokenRequest")
            ]
    write(fixture_path, fixture)


def authorization(token, alias: str) -> dict[str, str]:
    [credential] = token(alias)["credentials"]
    lines = Path(credential["header_file"]).read_text().splitlines()
    return dict(line.split(": ", 1) for line in lines if line)


def configure_evidence(project: Path, origin: str, token) -> None:
    target_path = project / "local-target.yaml"
    target = read(target_path)
    authority_path = project / target["authority"]
    authority = read(authority_path)
    authority["publicCheck"] = {"definition": "record-check"}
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
    headers = authorization(token, "source")
    bearer = next(value for name, value in headers.items() if name.lower() == "authorization")
    scheme, value = bearer.split(maxsplit=1)
    assert scheme == "Bearer"
    secret_path = project / ".generated/secrets/licence-source-token"
    secret_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(secret_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as secret:
        secret.write(value)

    write(project / "dev.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev", "issuer": "run",
        "products": {"evidence": {"projects": {"evidence": {"path": "."}}}},
        "audiences": {"evidence": "urn:example:licence-public-check"},
        "journeyFile": "dev-journeys.yaml",
        "people": {"caller": {
            "subject": "urn:example:caller:public-check-fixture", "client": "caller",
            "roles": ["local-service"],
            "claims": {"evidence": {"evidence_audience": "urn:example:audience:local-evidence"}},
        }},
    })
    write(project / "service.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind": "RStackService",
        "roles": {"local-service": {
            "actorKind": "service", "claims": ["evidence_audience"],
            "accessProfiles": {"evidence": ["local-service"]},
        }},
    })
    write(project / "dev-journeys.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
        "kind": "RStackJourneys",
        "journeys": [{"id": "public-check-ready", "steps": [{
            "id": "definitions", "product": "evidence", "as": "caller",
            "method": "GET", "path": "/v1/evidence-definitions", "expect": {"status": 200},
        }]}],
    })


def request(client, url: str, body, *, method="POST", headers=None, content_type="application/json"):
    message = Request(url, data=json.dumps(body).encode(), method=method,
                      headers={"Content-Type": content_type, **(headers or {})})
    try:
        with client.open(message, timeout=15) as result:
            return result.status, json.load(result), result.headers
    except HTTPError as error:
        with error:
            return error.code, json.load(error), error.headers


def verify(workspace: Path, binaries: dict[str, Path]) -> None:
    registry, project, exported = (workspace / name for name in ("registry", "evidence", "export"))
    author_registry(registry)
    run(binaries["bregctl"], *public_check_arguments(registry, "static-authorization"),
        "--public-check", "--output", exported, environment=dict(os.environ))
    author_evidence(project, exported, binaries)
    client = build_opener(ProxyHandler({}))

    with managed_product(binaries, workspace / "breg-state", registry, "breg") as (origin, token):
        operator = authorization(token, "operator")
        records_url = origin + "/v1/records/records"
        observed = set()
        issued = []
        malformed = None
        for index in range(64):
            number = f"SYNTHETIC-LICENCE-{index:03}"
            status, result, headers = request(
                client, records_url, {"data": {
                    "code": number, "registrationNumber": number, "status": "active",
                    "label": "SYNTHETIC-PRIVATE-LABEL",
                }}, headers={**operator, "Idempotency-Key": number},
            )
            assert status == 201, (status, result)
            record = result["data"]
            data = record["domainData"]
            code, default = data["checkCode"], data["defaultCode"]
            assert len(code) == 24 and set(code) <= BASE32
            assert len(default) == 24 and set(default) <= DEFAULT
            observed.update(code)
            issued.append((number, code, record["recordId"], headers["ETag"]))
            if set(default) & {"8", "9"}:
                malformed = number, default
        assert observed == BASE32, BASE32 - observed
        assert malformed is not None, "no default code contained 8 or 9"

        configure_evidence(project, origin, token)
        with managed_product(binaries, workspace / "evidence-state", project, "evidence") as (evidence, _):
            def check(number, code):
                status, result, headers = request(
                    client, evidence + "/v1/public-check",
                    {"documentNumber": number, "checkCode": code},
                )
                assert "Authorization" not in headers
                assert "Registry-Session-Answer" not in headers
                return status, result

            def assert_public_status(number, code, expected, record_status):
                status, result = check(number, code)
                observed_at = result.pop("observedAt", None)
                assert status == 200 and observed_at, (status, result)
                assert result == {"schema": "registry.evidence.public-check/v1alpha1",
                                  "status": expected, "fields": {"recordStatus": record_status}}

            number, code, record_id, etag = issued[0]
            assert_public_status(number, code, "valid", "active")
            unknown = "A" * 24
            assert all(other_code != unknown for _, other_code, _, _ in issued)
            for document_number, check_code in [(number, unknown), ("SYNTHETIC-LICENCE-ABSENT", code)]:
                status, result = check(document_number, check_code)
                assert (status, result["code"]) == (404, "resource.not-found")
            status, result = check(*malformed)
            assert (status, result["code"]) == (400, "evidence.invalid-request")
            status, result, _ = request(
                client, f"{records_url}/{record_id}",
                [{"op": "replace", "path": "/data/status", "value": "retired"}],
                method="PATCH", content_type="application/json-patch+json",
                headers={**operator, "If-Match": etag, "Idempotency-Key": "revoke-licence"},
            )
            assert status == 200, (status, result)
            assert_public_status(number, code, "revoked", "retired")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("breg", "bregctl", "evidence", "evidencectl", "rstack"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    binaries = {name: path.resolve(strict=True) for name, path in vars(parser.parse_args()).items()}
    versions = {run(path, "--version", environment=dict(os.environ)).strip().split()[-1]
                for path in binaries.values()}
    assert len(versions) == 1, versions
    with dev_workspace(Path(tempfile.gettempdir())) as workspace:
        verify(workspace, binaries)
    print("BReg issued all 32 symbols. Evidence returned valid, unknown, malformed and revoked.")


if __name__ == "__main__":
    main()
