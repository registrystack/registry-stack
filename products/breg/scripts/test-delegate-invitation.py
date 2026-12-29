#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42", "pyyaml>=6"]
# ///
"""Exercise the delegate invitation journeys and one-use redemption on PostgreSQL."""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date
from importlib import import_module
from pathlib import Path
from threading import Barrier
from uuid import UUID

import yaml
from cryptography.hazmat.primitives.asymmetric import rsa

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from reserve_port import ReservedPort  # noqa: E402

claim = import_module("test-business-registration-claim")
native = import_module("test-released-predecessors")
PROJECT = (
    Path(__file__).resolve().parents[2]
    / "platform/examples/service-previews/delegate-invitation/project"
)


@contextmanager
def postgres(root):
    password = secrets.token_hex(16)
    container = subprocess.run(
        [
            "docker", "run", "--pull=never", "--rm", "-d", "-p", "127.0.0.1::5432",
            "-e", "POSTGRES_PASSWORD", "postgres:17.11",
        ],
        env=dict(os.environ, POSTGRES_PASSWORD=password),
        capture_output=True,
        check=True,
    ).stdout.decode().strip()
    try:
        address = native.run("docker", "port", container, "5432/tcp").decode().strip()
        for _ in range(600):
            probe = subprocess.run(
                ["docker", "exec", container, "pg_isready", "-U", "postgres", "-h", "127.0.0.1"],
                capture_output=True,
                check=False,
            )
            if probe.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise SystemExit("PostgreSQL readiness failed")
        admin = root / "admin-url"
        admin.write_text(f"postgresql://postgres:{password}@{address}/postgres?sslmode=disable")
        yield container, address, admin
    finally:
        native.run("docker", "stop", container)


def credentials(root, journeys, secret):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_numbers()
    jwk = dict(
        kty="RSA", kid="example", alg="RS256", use="sig",
        n=claim.b64(public.n.to_bytes(256)), e=claim.b64(public.e.to_bytes(3)),
    )
    jwks = secret("jwks", json.dumps({"keys": [jwk]}))
    bindings = []
    clients = {}

    def actor(principal, client="delegate-invitation-exchange", kind="human", scope=None):
        clients[client] = kind
        return principal, claim.token(key, client, principal, kind, scope)

    # Direct HTTP proofs run independently of the people in the preview journeys.
    # Delegates share a profile and client but have different subjects.
    actors = {
        ("registrar", "registrar"): actor(
            "synthetic-registrar", "registrar", scope="registry:delegation:register"
        ),
        ("redeem-service", "delegation-redeemer"): actor(
            "synthetic-redeemer", "delegate-invitation-functions-redeem-service",
            "service", "registry:delegation:redeem",
        ),
        ("resident", "resident"): actor("synthetic-resident"),
        ("holder", "resident"): actor("synthetic-holder"),
        ("first-delegate", "delegate"): actor("synthetic-first"),
        ("delegate", "delegate"): actor("synthetic-reader"),
        ("other-delegate", "delegate"): actor("synthetic-mismatch"),
        ("target-delegate", "delegate"): actor("synthetic-target"),
        ("second-delegate", "delegate"): actor("synthetic-second"),
        ("party", "resident"): actor("synthetic-party"),
        ("carer", "delegate"): actor("synthetic-carer"),
        ("representative", "delegate"): actor("synthetic-representative"),
        ("helper", "delegate"): actor("synthetic-helper"),
    }
    for journey in journeys:
        for step in journey["steps"]:
            claims = step["claims"]
            _, bearer = actor(
                claims["principal"], claims["requesterClient"], claims["actorKind"],
                " ".join(claims.get("scopes", [])),
            )
            token_ref = secret(f"step-{len(bindings)}", bearer)
            bindings.append(
                dict(
                    journeyId=journey["id"],
                    stepId=step["id"],
                    credential=dict(type="bearer", tokenRef=token_ref),
                )
            )
    path = claim.yaml_file(
        root / "credentials.yaml",
        dict(
            apiVersion="id.registrystack.org/formats/breg/schema-test-credentials/v1",
            kind="BRegSchemaTestCredentials",
            bindings=bindings,
        ),
    )
    issuer = dict(
        issuer=claim.ISSUER, audience=claim.AUDIENCE, allowedAlgorithm="RS256",
        accessTokenType="JWT", scopeClaim="scope", scopeSeparator=" ",
        clientActorKinds=clients, allowedClients=list(clients),
        maximumTokenLifetimeSeconds=3600, leewayMilliseconds=60000,
        jwksSource=dict(type="static", documentRef=jwks),
    )
    return path, issuer, actors


def activate(ctl, root, address, admin, port):
    secret_dir = root / "secrets"
    secret_dir.mkdir(mode=0o700)

    def secret(name, content):
        (secret_dir / name).write_text(content)
        return "secret:file/" + name

    journeys = yaml.safe_load((PROJECT / "tests/journeys.yaml").read_text())["journeys"]
    binding, issuer, actors = credentials(root, journeys, secret)

    def command(name, *args):
        result = subprocess.run(
            [ctl, name, "--format", "json", "--posture", "development", *args],
            capture_output=True,
            timeout=90,
            check=False,
        )
        if result.returncode == 0:
            return
        if name == "test" and result.stdout:
            for diagnostic in json.loads(result.stdout)["diagnostics"]:
                match = re.fullmatch(r"journeys\[(\d+)\]\.steps\[(\d+)\]", diagnostic["path"])
                if match:
                    journey, step = map(int, match.groups())
                    step_id = journeys[journey]["steps"][step]["id"]
                    if re.fullmatch("[a-z][a-z0-9-]*", step_id):
                        raise SystemExit(f"test.step.failed {step_id}")
        raise SystemExit(f"bregctl {name} failed")

    def provision(name, package, provision_source):
        roles = {"runtime": name + "_runtime", "migration": name + "_migration"}
        database = dict(roles=roles, transport="loopback-plaintext", pool=dict(maximumConnections=4))
        for kind, role in roles.items():
            url = f"postgresql://{role}:{secrets.token_hex(16)}@{address}/{name}?sslmode=disable"
            database[kind + "UrlRef"] = secret(role, url)
        config = claim.yaml_file(
            root / f"{name}.yaml",
            dict(
                apiVersion="id.registrystack.org/formats/breg/runtime/v1",
                kind="BRegRuntimeConfig",
                listener=dict(bind=f"127.0.0.1:{port}", tlsTermination="loopback-plaintext"),
                identity=dict(environment="acceptance", instanceId=name, databaseId=name),
                secretProviders=dict(file=dict(root=str(secret_dir))),
                database=database,
                package=dict(root=str(package)),
                authentication=dict(
                    authorityClaims=dict(principal="sub"), oidc=dict(issuers=dict(primary=issuer))
                ),
                audit=dict(
                    hashKeyRef=secret(name + "-audit", secrets.token_hex(32)),
                    path=str(root / f"{name}-audit.jsonl"),
                    retentionDays=90,
                ),
                cursor=dict(secretRef=secret(name + "-cursor", secrets.token_hex(32))),
            ),
        )
        provision_args = ["provision", "--runtime-config", config, "--admin-url-file", admin]
        if provision_source[0] == "project":
            provision_args.insert(1, provision_source[1])
        else:
            provision_args.extend(["--package", provision_source[1]])
        command(*provision_args)
        return config

    empty = root / "empty"
    empty.mkdir()
    rehearsal = provision("rehearsal", empty, ("project", PROJECT))
    receipt = root / "receipt.json"
    command(
        "test", PROJECT, "--runtime-config", rehearsal,
        "--credentials", binding, "--output", receipt,
    )
    print(f"PASS {sum(len(journey['steps']) for journey in journeys)} journey steps")
    build = root / "build"
    command("package", PROJECT, "--test-receipt", receipt, "--output", build)
    package = build / "package"
    serving = provision("serving", package, ("package", package))
    command("apply", "--runtime-config", serving, "--package", package, "--initial")
    entities = json.loads((package / "inventories/physical-names.json").read_text())["entities"]
    return serving, actors, entities


def exercise(base, actors, entities, container, root):
    def request(step, bearer, path, status, body=None, idem=None, accepted_errors=()):
        try:
            code, response, _ = claim.request(
                base, bearer, path, status, step, body, idem, accepted_errors
            )
        except Exception:
            raise SystemExit(f"{step} failed") from None
        return code, response

    subject, registrar = actors["registrar", "registrar"]
    _, service = actors["redeem-service", "delegation-redeemer"]

    def register(name, idem):
        _, created = request(
            "register-party", registrar, "/v1/records/people?accessProfile=registrar", 201,
            {"data": {"name": name}}, idem,
        )
        return created["data"]["recordId"]

    party = register("Example resident", "register-party")
    until = "2099-01-01T00:00:00Z"

    def sql(statement):
        return native.postgres(container, "serving", f"COPY ({statement}) TO STDOUT").strip()

    invitation = entities["delegation-invitation"]
    delegation = entities["delegation"]

    def redemption_state():
        return tuple(
            sql(f"SELECT * FROM registry_data.{entity['table']} ORDER BY record_id")
            for entity in (invitation, delegation)
        )

    delegate_subject, delegate = actors["first-delegate", "delegate"]
    delegate_inputs = {
        "party": party,
        "mandateUntil": until,
        "codeDigest": secrets.token_hex(32),
        "issuedBy": delegate_subject,
        "validDays": 7,
    }
    _, problem = request(
        "delegate-cannot-issue", delegate,
        "/v1/actions/issue-delegation-invitation?accessProfile=delegate",
        403, {"input": delegate_inputs}, "issue-as-delegate",
    )
    if problem["code"] != "profile.not-authorized":
        raise SystemExit("expected profile.not-authorized")
    if sql(f"SELECT count(*) FROM registry_data.{invitation['table']}") != b"0":
        raise SystemExit("expected zero invitations after delegate refusal")

    def issue(party, digest, idem, mandate_until=until):
        inputs = {"party": party, "mandateUntil": mandate_until, "codeDigest": digest}
        _, response = request(
            "issue-invitation", registrar,
            "/v1/actions/issue-delegation-invitation?accessProfile=registrar",
            200, {"input": dict(inputs, issuedBy=subject, validDays=7)}, idem,
        )
        return dict(inputs, invitation=response["results"]["invitation"]["recordId"])

    def redeem(invitation, principal, idem, status=200, accepted_errors=()):
        return request(
            "redeem-invitation", service,
            "/v1/actions/redeem-delegation-invitation?accessProfile=delegation-redeemer",
            status, {"input": dict(invitation, principal=principal)},
            idem, accepted_errors,
        )

    codes = [base64.b32encode(secrets.token_bytes(10)) for _ in range(3)]
    digests = [hashlib.sha256(code).hexdigest() for code in codes]
    first = issue(party, digests[0], "issue-first")
    resident_subject, resident = actors["resident", "resident"]
    before = redemption_state()
    _, problem = request(
        "redeem-under-resident-profile-is-refused", resident,
        "/v1/actions/redeem-delegation-invitation?accessProfile=resident",
        403, {"input": dict(first, principal="alice")}, "redeem-as-resident",
    )
    if problem["code"] != "profile.not-authorized":
        raise SystemExit("expected profile.not-authorized for resident redemption")
    if redemption_state() != before:
        raise SystemExit("resident refusal changed invitations or delegations")

    barrier = Barrier(2)

    def compete(principal):
        barrier.wait()
        status, response = redeem(first, principal, "race-" + principal, accepted_errors=(412,))
        return status, principal, response

    with ThreadPoolExecutor(2) as pool:
        success, refusal = sorted(pool.map(compete, ("alice", "bob")))
    if [success[0], refusal[0]] != [200, 412]:
        raise SystemExit("redemption race failed")
    if refusal[2]["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed")
    _, winner, original = success

    fields = invitation["fields"]
    state = sql(
        f"SELECT {fields['status']}, {fields['code-digest']} IS NULL "
        f"FROM registry_data.{invitation['table']}"
    )
    if state != b"redeemed\tt":
        raise SystemExit("digest clearing failed")
    replay = redeem(first, winner, "race-" + winner)
    if replay[1] != original:
        raise SystemExit("redemption replay failed")
    second = issue(party, digests[1], "issue-second")
    _, problem = redeem(second, winner, "redeem-second", 409)
    if problem["code"] != "membership.validity-overlap":
        raise SystemExit("expected membership.validity-overlap")
    fields = delegation["fields"]
    rows = sql(
        f"SELECT record_id, {fields['party']}, {fields['principal']}, {fields['active']} "
        f"FROM registry_data.{delegation['table']}"
    )
    record_id = original["results"]["delegation"]["recordId"]
    if rows != f"{record_id}\t{party}\t{winner}\tt".encode():
        raise SystemExit("expected one winning delegation")

    # In this disposable database only, control the stored expiry. BReg still
    # evaluates the guard on its own clock. Restore the issued date for the control.
    third = issue(party, digests[2], "issue-third")
    invitation_id = UUID(third["invitation"])
    fields = invitation["fields"]
    expiry = fields["redeemable-until"]
    table = f"registry_data.{invitation['table']}"
    target = f"record_id = '{invitation_id}'"
    issued_expiry = date.fromisoformat(sql(f"SELECT {expiry} FROM {table} WHERE {target}").decode())

    def set_expiry(day):
        updated = sql(
            f"UPDATE {table} SET {expiry} = DATE '{day}' WHERE {target} "
            f"RETURNING record_id, {fields['status']}, {fields['code-digest']}, {expiry}"
        )
        if updated != f"{invitation_id}\topen\t{third['codeDigest']}\t{day}".encode():
            raise SystemExit("expected one open invitation with unchanged digest and assigned expiry")

    set_expiry(date(2000, 1, 1))
    before = redemption_state()
    _, problem = redeem(third, delegate_subject, "expired-code-is-refused", 412)
    if problem["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed for expired invitation")
    if redemption_state() != before:
        raise SystemExit("expiry refusal changed invitations or delegations")
    set_expiry(issued_expiry)
    redeem(third, delegate_subject, "redeem-valid")

    def lookup(issued, step, status):
        _, response = request(
            step, service,
            "/v1/records/delegation-invitations:lookup?accessProfile=delegation-redeemer",
            status, {"selector": "code-digest", "values": {"codeDigest": issued["codeDigest"]}},
        )
        if status == 404 and response["code"] != "lookup.unresolved":
            raise SystemExit(f"{step} expected lookup.unresolved")
        return response

    def read_invitation(issued, step, bearer=registrar, profile="registrar"):
        _, response = request(
            step, bearer,
            f"/v1/records/delegation-invitations/{issued['invitation']}?accessProfile={profile}",
            200,
        )
        return response["data"]["domainData"]

    def withdraw_and_check(issued, withdrawer, profile):
        step = "withdraw-as-" + profile
        request(
            step, withdrawer,
            f"/v1/actions/withdraw-delegation-invitation?accessProfile={profile}",
            200, {"input": {"invitation": issued["invitation"]}}, step,
        )
        if (
            read_invitation(issued, "invitation-is-withdrawn", withdrawer, profile)["status"]
            != "withdrawn"
        ):
            raise SystemExit("invitation-is-withdrawn failed")
        lookup(issued, "withdrawn-digest-no-longer-resolves", 404)
        _, problem = redeem(
            issued, "synthetic-withdrawn-" + profile, "redeem-after-withdraw-" + profile, 412,
        )
        if problem["code"] != "precondition.failed":
            raise SystemExit("expected precondition.failed after withdrawal")

    def delegate_to(person, actor):
        principal, _ = actors[actor, "delegate"]
        issued = issue(person, secrets.token_hex(32), "issue-for-" + actor)
        _, redeemed = redeem(issued, principal, "redeem-for-" + actor)
        return redeemed["results"]["delegation"]["recordId"]

    def check_delegation(step, bearer, profile, row, principal, active):
        _, response = request(
            step, bearer, f"/v1/records/delegations/{row}?accessProfile={profile}", 200,
        )
        data = response["data"]["domainData"]
        if (
            data["principal"] != principal
            or data["active"] is not active
            or data["validUntil"] != "2099-01-01T00:00:00+00:00"
        ):
            raise SystemExit(f"{step} failed")

    def read_person(step, bearer, profile, person, name):
        _, response = request(
            step, bearer, f"/v1/records/people/{person}?accessProfile={profile}",
            404 if name is None else 200,
        )
        if name is None:
            if response["code"] != "resource.not-found":
                raise SystemExit(f"{step} expected resource.not-found")
        elif response["data"]["domainData"]["name"] != name:
            raise SystemExit(f"{step} failed")

    # service-redeems-and-delegate-reads-party
    reader_subject, reader = actors["delegate", "delegate"]
    represented = register("Represented resident", "register-represented")
    delegation_id = delegate_to(represented, "delegate")
    check_delegation(
        "delegate-reads-own-delegation", reader, "delegate", delegation_id, reader_subject, active=True,
    )
    read_person("delegate-reads-party", reader, "delegate", represented, "Represented resident")
    print("PASS service-redeems-and-delegate-reads-party")

    # second-redemption-is-refused
    once = register("Resident with a one-use invitation", "register-once")
    issued = issue(once, "b2b2" * 16, "issue-once")
    redeem(issued, "synthetic-once", "redeem-once")
    lookup(issued, "redeemed-digest-no-longer-resolves", 404)
    print("PASS second-redemption-is-refused")

    # redeem-with-wrong-party-is-refused
    mismatch_subject, mismatch = actors["other-delegate", "delegate"]
    intended = register("Intended resident", "register-intended")
    other = register("Different resident", "register-other-party")
    issued = issue(intended, "b2b3" * 16, "issue-for-intended-party", "2099-02-01T00:00:00Z")
    _, problem = redeem(dict(issued, party=other), mismatch_subject, "redeem-with-wrong-party", 412)
    if problem["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed for wrong party")
    found = lookup(issued, "same-digest-still-resolves", 200)["data"]
    expected_until = "2099-02-01T00:00:00+00:00"
    if (
        found["recordId"] != issued["invitation"]
        or found["domainData"]["issuedBy"] != subject
        or found["domainData"]["mandateUntil"] != expected_until
    ):
        raise SystemExit("same-digest-still-resolves failed")
    opened = read_invitation(issued, "invitation-is-open")
    if opened["status"] != "open" or opened["mandateUntil"] != expected_until:
        raise SystemExit("invitation-is-open failed")
    _, response = request(
        "no-delegation-for-delegate", mismatch, "/v1/records/delegations?accessProfile=delegate", 200,
    )
    if response["items"] != []:
        raise SystemExit("expected zero delegations for the refused delegate")
    print("PASS redeem-with-wrong-party-is-refused")

    # withdrawn-code-is-refused
    withdrawn = register("Resident with a withdrawn invitation", "register-withdrawn")
    issued = issue(withdrawn, "b2b4" * 16, "issue-for-withdrawal")
    withdraw_and_check(issued, registrar, "registrar")
    print("PASS withdrawn-code-is-refused")

    # delegate-cannot-end-another-delegates-row
    shared = register("Example resident", "register-shared")
    target_subject, target_delegate = actors["target-delegate", "delegate"]
    _, second_delegate = actors["second-delegate", "delegate"]
    first_row = delegate_to(shared, "target-delegate")
    delegate_to(shared, "second-delegate")
    before = redemption_state()
    _, problem = request(
        "second-delegate-cannot-end-first-delegation", second_delegate,
        "/v1/actions/end-delegation?accessProfile=delegate",
        412, {"input": {"delegation": first_row}}, "end-first-as-second",
    )
    if problem["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed for another delegate's row")
    if redemption_state() != before:
        raise SystemExit("cross-delegate refusal changed invitations or delegations")
    check_delegation(
        "first-delegation-remains-active", target_delegate, "delegate",
        first_row, target_subject, active=True,
    )
    print("PASS delegate-cannot-end-another-delegates-row")

    def link_account(person, principal, idem):
        request(
            "link-resident-account", registrar,
            "/v1/records/person-accounts?accessProfile=registrar",
            201, {"data": {"person": person, "principal": principal, "active": True}}, idem,
        )

    def issue_for_lookup(step, person, actor, profile, days, status):
        principal, bearer = actors[actor, profile]
        inputs = {
            "party": person,
            "mandateUntil": until,
            "codeDigest": secrets.token_hex(32),
            "issuedBy": principal,
            "validDays": days,
        }
        _, response = request(
            step, bearer, f"/v1/actions/issue-delegation-invitation?accessProfile={profile}",
            status, {"input": inputs}, step,
        )
        return inputs, response

    # resident-issues-invitation
    issuer = register("Resident issuer", "register-issuer")
    link_account(issuer, resident_subject, "link-issuer")
    issued, _ = issue_for_lookup(
        "issue-as-resident", issuer, "resident", "resident", days=7, status=200,
    )
    found = lookup(issued, "find-issued-invitation", 200)["data"]
    if (
        found["domainData"]["issuedBy"] != resident_subject
        or found["domainData"]["mandateUntil"] != "2099-01-01T00:00:00+00:00"
    ):
        raise SystemExit("find-issued-invitation failed")
    resident_invitation = {
        "party": issuer,
        "mandateUntil": until,
        "codeDigest": issued["codeDigest"],
        "invitation": found["recordId"],
    }
    _, response = request(
        "resident-sees-one-invitation", resident,
        "/v1/records/delegation-invitations?accessProfile=resident", 200,
    )
    if (
        len(response["items"]) != 1
        or response["items"][0]["recordId"] != resident_invitation["invitation"]
    ):
        raise SystemExit("expected one invitation for the resident")
    print("PASS resident-issues-invitation")

    # one-account-for-each-person-and-principal
    relinked = register("Resident with an ended link", "register-relinked")
    accounts = "/v1/records/person-accounts"
    link = {"person": relinked, "principal": resident_subject}
    request(
        "add-ended-link", registrar, f"{accounts}?accessProfile=registrar", 201,
        {"data": {**link, "active": False}}, "add-ended-link",
    )
    _, problem = request(
        "add-active-link-beside-it", registrar, f"{accounts}?accessProfile=registrar", 409,
        {"data": {**link, "active": True}}, "add-active-link-beside-it",
    )
    if problem["code"] != "mutation.conflict":
        raise SystemExit("expected mutation.conflict for a second link of one account")
    request(
        "find-account", service,
        f"{accounts}:lookup?accessProfile=delegation-redeemer", 200,
        {"selector": "by-person-and-principal", "values": link},
    )
    print("PASS one-account-for-each-person-and-principal")

    # issue-for-another-party-is-refused
    holder_subject, holder = actors["holder", "resident"]
    own = register("Account holder", "register-holder")
    link_account(own, holder_subject, "link-holder")
    other = register("Other resident", "register-other-resident")
    issued, problem = issue_for_lookup(
        "issue-for-other-party", other, "holder", "resident", days=7, status=412,
    )
    if problem["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed for another party")
    lookup(issued, "no-invitation-for-digest", 404)
    print("PASS issue-for-another-party-is-refused")

    # resident-cannot-withdraw-another-partys-invitation
    before = redemption_state()
    _, problem = request(
        "withdraw-other-party-as-resident", holder,
        "/v1/actions/withdraw-delegation-invitation?accessProfile=resident",
        412, {"input": {"invitation": resident_invitation["invitation"]}},
        "withdraw-other-party-as-resident",
    )
    if problem["code"] != "precondition.failed":
        raise SystemExit("expected precondition.failed for another party's invitation")
    if redemption_state() != before:
        raise SystemExit("cross-resident withdrawal refusal changed invitations or delegations")
    if (
        read_invitation(
            resident_invitation, "other-partys-invitation-remains-open", resident, "resident",
        )["status"]
        != "open"
    ):
        raise SystemExit("other-partys-invitation-remains-open failed")
    if (
        lookup(resident_invitation, "other-partys-digest-still-resolves", 200)["data"]["recordId"]
        != resident_invitation["invitation"]
    ):
        raise SystemExit("other-partys-digest-still-resolves failed")
    print("PASS resident-cannot-withdraw-another-partys-invitation")

    # resident-withdraws-own-invitation
    withdraw_and_check(resident_invitation, resident, "resident")
    print("PASS resident-withdraws-own-invitation")

    # valid-days-31-is-refused
    requester = register("Resident requesting 31 days", "register-for-31-days")
    issued, problem = issue_for_lookup(
        "issue-for-31-days", requester, "registrar", "registrar", days=31, status=422,
    )
    if problem["code"] != "action.refused" or problem["refusalCode"] != "validity-out-of-range":
        raise SystemExit("expected action.refused for validity-out-of-range")
    lookup(issued, "no-invitation-for-digest", 404)
    print("PASS valid-days-31-is-refused")

    def end_and_check(person, row, actor, ender, profile):
        principal, bearer = actors[actor, "delegate"]
        read_person("delegate-reads-party", bearer, "delegate", person, "Represented resident")
        step = "end-as-" + profile
        request(
            step, ender, f"/v1/actions/end-delegation?accessProfile={profile}",
            200, {"input": {"delegation": row}}, step,
        )
        read_person("delegate-read-is-refused", bearer, "delegate", person, name=None)
        check_delegation("delegation-is-inactive", ender, profile, row, principal, active=False)

    # party-ends-delegation
    party_subject, holder = actors["party", "resident"]
    represented = register("Represented resident", "register-for-carer")
    link_account(represented, party_subject, "link-party")
    row = delegate_to(represented, "carer")
    end_and_check(represented, row, "carer", holder, "resident")
    print("PASS party-ends-delegation")

    # delegate-ends-own-delegation
    # Use one bearer for both profiles so only the selected profile changes.
    principal, representative = actors["representative", "delegate"]
    represented = register("Represented resident", "register-for-representative")
    own = register("Account holder", "register-own-person")
    link_account(own, principal, "link-representative")
    row = delegate_to(represented, "representative")
    read_person("resident-reads-own-record", representative, "resident", own, "Account holder")
    read_person(
        "resident-cannot-read-represented-party", representative, "resident", represented, name=None,
    )
    read_person("delegate-cannot-read-own-record", representative, "delegate", own, name=None)
    end_and_check(represented, row, "representative", representative, "delegate")
    read_person(
        "resident-still-reads-own-record", representative, "resident", own, "Account holder",
    )
    print("PASS delegate-ends-own-delegation")

    # registrar-ends-delegation
    represented = register("Represented resident", "register-for-helper")
    row = delegate_to(represented, "helper")
    end_and_check(represented, row, "helper", registrar, "registrar")
    print("PASS registrar-ends-delegation")

    audit = (root / "serving-audit.jsonl").read_bytes()
    if not audit:
        raise SystemExit("expected serving audit entries")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bregctl", type=Path, required=True)
    parser.add_argument("--breg", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="breg-delegate-") as directory:
        root = Path(directory)
        with postgres(root) as (container, address, admin):
            with ReservedPort() as reserved:
                port = reserved.number
                serving, actors, entities = activate(
                    args.bregctl.resolve(), root, address, admin, port
                )
                with native.serving(args.breg.resolve(), serving, port):
                    exercise(f"http://127.0.0.1:{port}", actors, entities, container, root)
    print("PASS 403 delegate cannot issue, zero invitations")
    print("PASS 403 resident cannot redeem, no record changes")
    print("PASS 200 412 200 409, one race winner, digest cleared")
    print("PASS 412 expired invitation unchanged, 200 with issued expiry")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Child reports and exceptions may carry credentials or request data.
        raise SystemExit("Delegate invitation proof failed") from None
