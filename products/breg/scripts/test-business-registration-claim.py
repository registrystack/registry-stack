#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42", "pyyaml>=6"]
# ///
"""Check the maintained claim example with standalone BReg binaries and PostgreSQL."""

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from threading import Barrier
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import yaml
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from reserve_port import ReservedPort  # noqa: E402

PROJECT = (
    Path(__file__).resolve().parents[2]
    / "platform/examples/service-previews/business-registration/project"
)
ACTIONS = "/v1/actions/"
RECORDS = "/v1/records/businesses"
LINKS = "/v1/records/business-claim-memberships"
HTTP_CHECKS = count()
LOOKUP = RECORDS + ":lookup"
ISSUER = "https://issuer.example.test/business-claim"
AUDIENCE = "urn:breg:business-claim"
JOURNEY = "business-registration"
REGISTRAR = "business-registrar"
STEWARD = "business-claim-steward"
CLAIM_SERVICE = "business-claim-service"
CLAIM_REQUESTER = "register-business-functions-claim-service"
HUMAN = "business-claimant"
# Literal synthetic fixtures. Response bodies and fixture values stay private.
PROOFS = ("ABCDEFGHIJ", "KLMNOPQRST", "UVWXYZ2345", "234567ABCD")


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(label, *args, **kwargs):
    result = subprocess.run(args, capture_output=True, check=False, **kwargs)
    if result.returncode:
        # CLI diagnostic IDs are safe to show. Child stdout and stderr may
        # contain connection details or credential-bearing request context.
        diagnostics = re.findall(rb"error(?:\[| +)([a-z0-9._-]+)", result.stderr + result.stdout)
        raise RuntimeError(f"{label} failed (exit {result.returncode}, codes {diagnostics})")
    return result.stdout


def yaml_file(path, data):
    path.write_text(yaml.safe_dump(data))
    return path


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(key, client, subject, kind, scope=None):
    now = int(time.time())
    claims = dict(
        iss=ISSUER,
        aud=AUDIENCE,
        sub=subject,
        client_id=client,
        iat=now,
        exp=now + 600,
        registry_actor_kind=kind,
    )
    if scope:
        claims["scope"] = scope
    if client == REGISTRAR:
        claims["registry_office"] = "central"
    signed = ".".join(
        b64(json.dumps(part).encode())
        for part in (dict(alg="RS256", typ="JWT", kid="example"), claims)
    )
    return signed + "." + b64(key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))


def check_config(ctl, project, scratch):
    profile = yaml.safe_load((project / "registry.yaml").read_text())["accessProfiles"][
        CLAIM_SERVICE
    ]
    require(profile["requesterClients"] == [CLAIM_REQUESTER], "unexpected claim requester client")
    run("production project check", ctl, "check", project, "--production")
    output = scratch / "openapi"
    run("OpenAPI generation", ctl, "generate", "openapi", project, "--output", output)
    paths = json.loads((output / "generated/openapi.json").read_text())["paths"]
    require(LOOKUP in paths, "generated registration-number lookup absent")
    for action in ("claim-business", "issue-business-claim-proof", "deactivate-business-claim"):
        require(ACTIONS + action in paths, f"generated {action} invocation absent")

    grants = {profile: set() for profile in (REGISTRAR, STEWARD, CLAIM_SERVICE, HUMAN)}
    for path in paths.values():
        for operation in path.values():
            for profile in operation.get("x-registry-accessProfiles", []):
                require(profile in grants, "unexpected access profile")
                grants[profile].add(operation["operationId"])
    require(
        grants
        == {
            REGISTRAR: {
                "actions.register-business.invoke",
                "records.business.get",
                "records.business.get.many",
                "records.business.list",
            },
            STEWARD: {
                "actions.issue-business-claim-proof.invoke",
                "actions.issue-business-claim-proof.target-conditions",
                "actions.issue-business-claim-proof.availability",
                "actions.deactivate-business-claim.invoke",
                "actions.deactivate-business-claim.availability",
                "records.business-claim-membership.get",
                "records.business-claim-membership.get.many",
                "records.business-claim-membership.list",
            },
            CLAIM_SERVICE: {
                "records.business.lookup",
                "actions.claim-business.invoke",
                "actions.claim-business.availability",
            },
            HUMAN: {"records.business.get", "records.business.get.many"},
        },
        "generated operations exceed or omit the intended grants",
    )


def request(base, bearer, path, status, label, body=None, idem=None, accepted_errors=()):
    headers = {"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"}
    if idem:
        headers["Idempotency-Key"] = idem
    req = Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
        method="GET" if body is None else "POST",
    )
    try:
        response = urlopen(req, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        payload = response.read()
        require(
            all(proof.encode() not in payload for proof in PROOFS),
            f"{label}: synthetic proof disclosed",
        )
        require(
            response.status in (status, *accepted_errors),
            f"{label}: expected HTTP {status}, got {response.status}",
        )
        next(HTTP_CHECKS)
        return response.status, json.loads(payload), response.headers


def exercise(base, identities, reject_membership_insert, check_live_claim):
    registrar, steward, service, alice, bob = identities

    def invoke(actor, action, inputs, label, status=200, **kwargs):
        return request(
            base,
            actor,
            ACTIONS + action,
            status,
            label,
            {"input": inputs, **kwargs.pop("envelope", {})},
            label,
            **kwargs,
        )

    def register(number):
        _, result, _ = invoke(
            registrar,
            "register-business",
            dict(legalName="Synthetic Cooperative", registrationNumber=number),
            "register-" + number,
        )
        return result["results"]["business"]["recordId"]

    def lookup(actor, number, status=200):
        return request(
            base,
            actor,
            LOOKUP,
            status,
            "claim lookup",
            {
                "selector": "registration-number",
                "values": {"registrationNumber": number},
            },
        )[1]

    def read(actor, business, status=200):
        response = request(base, actor, RECORDS + "/" + business, status, "business read")
        if status == 200:
            require(
                set(response[1]["data"]["domainData"])
                == {"legalName", "registrationNumber", "registeringOffice", "status"},
                "business read projection changed",
            )
        return response

    def issue(business, proof, label, status=200):
        _, conditions, _ = request(
            base,
            steward,
            ACTIONS + "issue-business-claim-proof/target-conditions",
            200,
            label + "-conditions",
            {"input": {"businessId": business}},
        )
        return invoke(
            steward,
            "issue-business-claim-proof",
            dict(businessId=business, proof=proof),
            label,
            status,
            envelope=conditions,
        )

    def claim(actor, business, proof, principal, label, status=200, **kwargs):
        return invoke(
            actor,
            "claim-business",
            dict(businessId=business, proof=proof, principal=principal),
            label,
            status,
            **kwargs,
        )

    def availability(business, proof):
        status, body, headers = request(
            base,
            service,
            ACTIONS + "claim-business/availability",
            200,
            "claim availability",
            {
                "targetInput": "businessId",
                "input": {"businessId": business, "proof": proof, "principal": "alice"},
            },
        )
        fresh = {"date", "traceparent"}
        return status, body, {k.lower(): v for k, v in headers.items() if k.lower() not in fresh}

    first = register("BR-CLAIM-1")
    second = register("BR-CLAIM-2")
    found = lookup(service, "BR-CLAIM-1")
    require(
        found["data"]["recordId"] == first and not found["data"]["domainData"],
        "lookup disclosed domain fields",
    )
    missing = lookup(service, "BR-UNKNOWN", 404)
    require(missing["code"] == "lookup.unresolved", "unknown registration number response changed")
    claim(alice, first, PROOFS[0], "alice", "human-claim", 403)
    for actor in (registrar, alice):
        lookup(actor, "BR-CLAIM-1", 403)
        invoke(
            actor,
            "issue-business-claim-proof",
            dict(businessId=first, proof=PROOFS[0]),
            "non-steward-issue",
            403,
        )
    read(service, first, 403)
    issue(first, "invalid", "invalid-proof", 400)
    issue(first, PROOFS[0], "first-proof")
    issue(second, PROOFS[1], "second-proof")
    check_live_claim(first, claimed=False, has_proof=True)
    wrong = claim(service, first, PROOFS[2], "bob", "wrong-proof", 412)[1]
    cross = claim(service, first, PROOFS[1], "bob", "cross-record-proof", 412)[1]
    for problem in (wrong, cross):
        require(
            problem["code"] == "precondition.failed" and "guardReason" not in problem,
            "claim guard disclosed its cause",
        )
    issue(first, PROOFS[3], "open-claim-reissue", 412)
    # The service may not read the facts the guards compare, so one constant
    # answer covers every proof and every claim state.
    undisclosed = availability(first, PROOFS[0])
    for business, proof in (
        (first, PROOFS[2]),
        (first, PROOFS[1]),
        (second, PROOFS[0]),
        ("00000000-0000-4000-8000-000000000999", PROOFS[0]),
    ):
        require(
            availability(business, proof) == undisclosed,
            "advisory availability tells proofs or businesses apart",
        )
    require(
        undisclosed[1]
        == {
            "availability": {
                "available": None,
                "observedRevision": None,
                "reason": "not-disclosed",
                "checked": ["authority"],
                "notChecked": {
                    "guards": "not-disclosed",
                    "plan": "not-disclosed",
                    "uniqueness": "dry-run",
                },
            }
        },
        "advisory availability disclosed claim state",
    )
    read(alice, first, 404)
    before = read(registrar, first)[1]["data"]
    with reject_membership_insert():
        claim(service, first, PROOFS[0], "alice", "forced-link-write-failure", 409)
    require(
        read(registrar, first)[1]["data"] == before, "failed link changed the business revision"
    )
    check_live_claim(first, claimed=False, has_proof=True)
    read(alice, first, 404)
    barrier = Barrier(2)

    def compete(principal):
        barrier.wait()
        return claim(
            service, first, PROOFS[0], principal, "race-" + principal, accepted_errors=(412,)
        )

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(compete, ("alice", "bob")))
    require(sorted(result[0] for result in results) == [200, 412], "one claim must commit")
    check_live_claim(first, claimed=True, has_proof=False)
    for proof in (PROOFS[0], PROOFS[2]):
        require(
            availability(first, proof) == undisclosed,
            "advisory availability tells a claimed business apart",
        )
    winner, other = (alice, bob) if results[0][0] == 200 else (bob, alice)
    read(winner, first)
    read(other, first, 404)
    read(registrar, first)
    spent = claim(service, first, PROOFS[0], "alice", "spent-proof", 412)[1]
    require(
        {k: v for k, v in spent.items() if k != "traceId"}
        == {k: v for k, v in wrong.items() if k != "traceId"},
        "wrong and consumed proof differ beyond trace ID",
    )
    winning_party = "alice" if results[0][0] == 200 else "bob"
    replay = claim(service, first, PROOFS[0], winning_party, "race-" + winning_party)
    require(
        replay[1] == next(result[1] for result in results if result[0] == 200)
        and replay[1]["results"] == {},
        "claim replay or its empty result changed",
    )
    issue(first, PROOFS[3], "linked-reissue", 412)

    _, links, _ = request(base, steward, LINKS, 200, "steward list memberships")
    require(len(links["items"]) == 1, "race or rollback left an extra membership")
    link = links["items"][0]
    winner_subject = "alice" if results[0][0] == 200 else "bob"
    require(
        link["domainData"] == dict(active=True, businessId=first, principal=winner_subject),
        "claim did not create the intended active link",
    )
    membership = link["recordId"]
    for actor in (registrar, service, winner):
        invoke(
            actor,
            "deactivate-business-claim",
            dict(businessId=first, membershipId=membership),
            "non-steward-unlink",
            403,
        )
    invoke(
        steward,
        "deactivate-business-claim",
        dict(businessId=first, membershipId=membership),
        "unlink",
    )
    read(winner, first, 404)
    check_live_claim(first, claimed=None, has_proof=False)
    claim(service, first, PROOFS[0], "alice", "unlinked-spent-proof", 412)
    issue(first, PROOFS[3], "reissue")
    check_live_claim(first, claimed=False, has_proof=True)
    other_subject = "bob" if results[0][0] == 200 else "alice"
    claim(service, first, PROOFS[3], other_subject, "reclaim")
    check_live_claim(first, claimed=True, has_proof=False)
    read(other, first)
    read(winner, first, 404)
    require(
        read(registrar, first)[1]["data"]["domainData"] == before["domainData"],
        "claim changed registrar-visible business fields",
    )
    _, links, _ = request(base, steward, LINKS, 200, "steward list after reclaim")
    require(len(links["items"]) == 2, "reclaim must create a distinct membership")
    active = [item["domainData"] for item in links["items"] if item["domainData"]["active"]]
    require(
        active == [dict(active=True, businessId=first, principal=other_subject)],
        "reclaim did not leave exactly one active membership",
    )
    for actor in identities:
        request(base, actor, RECORDS + "/" + first + "/revisions", 404, "history denied")


def check_runtime(ctl, breg, project, scratch):
    # This isolated package uses the same canonical lifecycle as the adopter
    # workflow. Schema rehearsal and runtime activation use separate databases.
    # Held until this function returns, after the server and its database have stopped.
    reserved = ReservedPort()
    port = reserved.number
    name = "breg-claim-" + secrets.token_hex(5)
    admin_password = secrets.token_hex(16)
    container = (
        run(
            "start disposable PostgreSQL",
            "docker",
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            "-p",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_PASSWORD",
            "postgres:17.11",
            env=dict(os.environ, POSTGRES_PASSWORD=admin_password),
        )
        .decode()
        .strip()
    )
    try:
        pg_port = (
            run("resolve PostgreSQL port", "docker", "port", container, "5432/tcp")
            .decode()
            .strip()
            .rsplit(":", 1)[1]
        )
        for _ in range(600):
            result = subprocess.run(
                ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1"],
                capture_output=True,
                check=False,
            )
            if result.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("disposable PostgreSQL did not become ready")
        version = run(
            "query PostgreSQL version",
            "docker",
            "exec",
            container,
            "psql",
            "-U",
            "postgres",
            "-Atqc",
            "SHOW server_version_num",
        )
        require(version.strip() == b"170011", "expected PostgreSQL 17.11")

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = key.public_key().public_numbers()
        secret_dir = scratch / "secrets"
        secret_dir.mkdir(mode=0o700)

        def secret(name, content):
            (secret_dir / name).write_text(content)
            return "secret:file/" + name

        jwks = secret(
            "jwks",
            json.dumps(
                {
                    "keys": [
                        dict(
                            kty="RSA",
                            kid="example",
                            alg="RS256",
                            use="sig",
                            n=b64(public.n.to_bytes(256)),
                            e=b64(public.e.to_bytes(3)),
                        )
                    ]
                }
            ),
        )
        registrar = token(
            key,
            REGISTRAR,
            "00000000-0000-4000-8000-000000000201",
            "human",
            "registry:business:register",
        )
        steward = token(key, STEWARD, "steward", "human", "registry:business:claim:manage")
        service = token(key, CLAIM_REQUESTER, "claim-service", "service", "registry:business:claim")
        alice = token(key, HUMAN, "alice", "human")
        bob = token(key, HUMAN, "bob", "human")
        registrar_ref = secret("registrar", registrar)
        audit_key = secret("audit-key", secrets.token_hex(32))
        cursor_key = secret("cursor-key", secrets.token_hex(32))

        def runtime(name, package_root, provision_source):
            suffix = f"127.0.0.1:{pg_port}/{name}?sslmode=disable"
            roles = {"runtime": name + "_runtime", "migration": name + "_migration"}
            auth = dict(
                issuer=ISSUER,
                audience=AUDIENCE,
                allowedAlgorithm="RS256",
                accessTokenType="JWT",
                scopeClaim="scope",
                scopeSeparator=" ",
                clientActorKinds={
                    REGISTRAR: "human",
                    STEWARD: "human",
                    CLAIM_REQUESTER: "service",
                    HUMAN: "human",
                },
                allowedClients=[REGISTRAR, STEWARD, CLAIM_REQUESTER, HUMAN],
                maximumTokenLifetimeSeconds=3600,
                leewayMilliseconds=60000,
                jwksCache=dict(
                    cacheTtlSeconds=600,
                    negativeCacheTtlSeconds=60,
                    refreshCooldownSeconds=30,
                    maximumDocumentBytes=65536,
                    attemptTimeoutMilliseconds=5000,
                    outageToleranceSeconds=0,
                ),
                jwksSource=dict(type="static", documentRef=jwks),
            )
            file = yaml_file(
                scratch / f"{name}.yaml",
                dict(
                    apiVersion="id.registrystack.org/formats/breg/runtime/v1",
                    kind="BRegRuntimeConfig",
                    listener=dict(bind=f"127.0.0.1:{port}", tlsTermination="loopback-plaintext"),
                    identity=dict(environment="acceptance", instanceId=name, databaseId=name),
                    secretProviders=dict(file=dict(root=str(secret_dir))),
                    database=dict(
                        roles=roles,
                        transport="loopback-plaintext",
                        pool=dict(maximumConnections=4),
                        **{
                            kind + "UrlRef": secret(
                                role, f"postgresql://{role}:{secrets.token_hex(16)}@{suffix}"
                            )
                            for kind, role in roles.items()
                        },
                    ),
                    package=dict(root=str(package_root)),
                    authentication=dict(
                        authorityClaims=dict(principal="sub"), oidc=dict(issuers=dict(primary=auth))
                    ),
                    audit=dict(
                        hashKeyRef=audit_key,
                        path=str(scratch / f"{name}-audit.jsonl"),
                        retentionDays=90,
                    ),
                    cursor=dict(secretRef=cursor_key, maximumAgeSeconds=300),
                    destinations=dict(hooks={}),
                    operationalTimeouts=dict(
                        httpRequestMilliseconds=10000,
                        shutdownGraceMilliseconds=1000,
                        recordLockMilliseconds=5000,
                        migrationLockMilliseconds=10000,
                        migrationStatementMilliseconds=60000,
                    ),
                ),
            )
            admin = scratch / "admin-url"
            admin.write_text(
                f"postgresql://postgres:{admin_password}@127.0.0.1:{pg_port}/postgres?sslmode=disable"
            )
            provision_args = [
                "provision",
                "--posture",
                "development",
                "--runtime-config",
                file,
                "--admin-url-file",
                admin,
            ]
            if provision_source[0] == "project":
                provision_args.insert(1, provision_source[1])
            else:
                provision_args.extend(["--package", provision_source[1]])
            run("provision " + name, ctl, *provision_args)
            return file

        empty = scratch / "empty"
        empty.mkdir()
        rehearsal = runtime("rehearsal", empty, ("project", project))
        credentials = yaml_file(
            scratch / "credentials.yaml",
            dict(
                apiVersion="id.registrystack.org/formats/breg/schema-test-credentials/v1",
                kind="BRegSchemaTestCredentials",
                bindings=[
                    dict(
                        journeyId=JOURNEY,
                        stepId=step,
                        credential=dict(type="bearer", tokenRef=registrar_ref),
                    )
                    for step in ("registrar-registers-business", "registrar-reads-business")
                ],
            ),
        )
        receipt = scratch / "receipt.json"
        build = scratch / "build"
        run(
            "schema rehearsal",
            ctl,
            "test",
            "--posture",
            "development",
            project,
            "--runtime-config",
            rehearsal,
            "--credentials",
            credentials,
            "--output",
            receipt,
        )
        run(
            "package candidate",
            ctl,
            "package",
            "--posture",
            "development",
            project,
            "--test-receipt",
            receipt,
            "--output",
            build,
        )
        serving = runtime("serving", build / "package", ("package", build / "package"))
        run(
            "activate candidate",
            ctl,
            "apply",
            "--posture",
            "development",
            "--runtime-config",
            serving,
            "--package",
            build / "package",
            "--initial",
        )

        def sql(statement):
            return (
                run(
                    "disposable PostgreSQL assertion",
                    "docker",
                    "exec",
                    "-i",
                    container,
                    "psql",
                    "-U",
                    "postgres",
                    "-d",
                    "serving",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-Atq",
                    input=statement.encode(),
                )
                .decode()
                .strip()
            )

        def catalog_name(kind, pattern, table=None):
            if kind == "table":
                source, field = "information_schema.tables", "table_name"
            else:
                source, field = "information_schema.columns", "column_name"
            table_filter = f"AND table_name = '{table}'" if table else ""
            name = sql(f"""
                SELECT {field} FROM {source}
                WHERE table_schema = 'registry_data' AND {field} ~ '{pattern}' {table_filter};
            """)
            require(bool(re.fullmatch(pattern, name)), f"expected one generated {kind}")
            return name

        business_table = catalog_name("table", r"^breg_e_business_[0-9a-f]+$")
        claimed_column = catalog_name(
            "column", r"^breg_f_business_claimed_[0-9a-f]+$", business_table
        )
        proof_column = catalog_name(
            "column", r"^breg_f_business_claim_proof_[0-9a-f]+$", business_table
        )
        membership_table = catalog_name("table", r"^breg_e_business_claim_membership_[0-9a-f]+$")

        def check_live_claim(business, *, claimed, has_proof):
            require(bool(re.fullmatch(r"[a-f0-9-]{36}", business)), "invalid business Record ID")
            expected = {None: "closed", False: "false", True: "true"}[claimed]
            expected += "|t" if has_proof else "|f"
            state = sql(f"""
                SELECT coalesce({claimed_column}::text, 'closed'), {proof_column} IS NOT NULL
                FROM registry_data.{business_table} WHERE record_id = '{business}';
            """)
            require(state == expected, "live claimed flag or proof presence differs")

        @contextmanager
        def reject_membership_insert():
            table = f"registry_data.{membership_table}"
            sql(f"""
                CREATE FUNCTION public.reject_test_membership() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN RAISE unique_violation USING MESSAGE = 'synthetic write refusal'; END $$;
                CREATE TRIGGER reject_test_membership BEFORE INSERT ON {table}
                FOR EACH ROW EXECUTE FUNCTION public.reject_test_membership();
            """)
            try:
                yield
            finally:
                sql(f"ALTER TABLE {table} DISABLE TRIGGER reject_test_membership")

        base = f"http://127.0.0.1:{port}"
        server_log = scratch / "server.log"
        with (
            server_log.open("wb") as log,
            subprocess.Popen(
                [breg, "--posture", "development", "--runtime-config", serving],
                stdout=log,
                stderr=subprocess.STDOUT,
            ) as process,
        ):
            try:
                for _ in range(600):
                    require(process.poll() is None, "BReg stopped before ready")
                    try:
                        with urlopen(base + "/ready", timeout=1) as response:
                            if response.status == 200:
                                break
                    except URLError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("standalone BReg did not become ready")
                exercise(
                    base,
                    (registrar, steward, service, alice, bob),
                    reject_membership_insert,
                    check_live_claim,
                )
                for table, field in (
                    ("registry_idempotency", "response_body"),
                    ("registry_outbox", "payload"),
                ):
                    for proof in PROOFS:
                        leaked = sql(f"""
                            SELECT EXISTS (SELECT FROM registry_internal.{table}
                              WHERE position(convert_to('{proof}', 'UTF8') IN {field}) > 0);
                        """)
                        require(leaked == "f", f"proof found in {table} output")
                retained = sql(f"""
                    SELECT EXISTS (SELECT FROM registry_internal.registry_revisions
                      WHERE position(convert_to('{PROOFS[0]}', 'UTF8') IN snapshot) > 0);
                """)
                require(retained == "t", "expected a retained plaintext revision")
                audit = (scratch / "serving-audit.jsonl").read_bytes()
                require(
                    audit and all(proof.encode() not in audit for proof in PROOFS),
                    "audit output missing or disclosed a proof",
                )
            finally:
                process.terminate()
                process.wait(timeout=10)
        output = server_log.read_bytes()
        require(
            all(proof.encode() not in output for proof in PROOFS),
            "BReg server logs disclosed a synthetic proof",
        )
    finally:
        run("stop disposable PostgreSQL", "docker", "stop", container)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["config", "postgres"])
    parser.add_argument("--bregctl", type=Path, required=True)
    parser.add_argument("--breg", type=Path)
    args = parser.parse_args()
    if args.mode == "postgres" and args.breg is None:
        parser.error("--breg is required for postgres")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="breg-business-claim-") as directory:
        scratch = Path(directory)
        project = scratch / "project"
        shutil.copytree(PROJECT, project)
        if args.mode == "config":
            check_config(args.bregctl.resolve(), project, scratch)
        else:
            check_runtime(args.bregctl.resolve(), args.breg.resolve(), project, scratch)
    if args.mode == "postgres":
        print(f"PASS: two registrar rehearsal steps and {next(HTTP_CHECKS)} HTTP checks")
    else:
        print("PASS: production compilation and exact generated access inventory")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"Claim example failed ({type(error).__name__})") from None
