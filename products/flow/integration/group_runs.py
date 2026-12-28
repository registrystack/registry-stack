# SPDX-License-Identifier: Apache-2.0
"""Exercise the two owners directly before exercising the combined Flow."""

import argparse
import json
import os
import secrets
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import group_office
import group_register
import hosted
import human_runs as office
import licensing
import register_runs as register
import rich_reviews as reviews
import signed_runs
from delivery import digest as bytes_digest, reject_leaks
from projects import read, write
from services import launch


def project(root, origin, binaries):
    service, dev, probe = group_office.findings_office(root, binaries, issuer=signed_runs.ISSUER)
    pin = licensing.policies(root, binaries)["licence_renewal"]
    group_register.licensing(root, origin, service, dev, pin["digest"])
    return service, dev, probe


@contextmanager
def authority(root, source):
    """The register needs its pinned review address before either service starts."""
    base = signed_runs.custody_fixture()
    owner = base.Journey(root)
    owner.key = base.Key(root / "issuer.pem", "group-issuer")
    reservation, port = base.reserved_port()
    owner.casework_origin = f"http://127.0.0.1:{port}"
    with reservation, signed_runs.enrollment(source, owner, base) as (origin, credentials):
        yield base, owner, origin, credentials


@contextmanager
def office_service(service, held):
    """Provision the office independently using its own package, roles and membership grant."""
    base, owner, origin, credentials = held
    service.origins["casework"] = origin
    service.roles.update(credentials)
    db = urlsplit(service.env["RSTACK_DEV_DATABASE_URL"])
    assert db.hostname == "127.0.0.1" and db.port
    root = owner.work
    owner.secret("casework", "jwks", json.dumps({"keys": [owner.key.public]}))
    owner.secret("casework", "casework-audit-key", secrets.token_hex(32))
    owner.secret("casework", "ca", Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text())
    suffix = secrets.token_hex(6)
    for role in ("runtime", "migration"):
        owner.secret("casework", role+"-database-url",
                     f"postgresql://cw_{role}_{suffix}:{secrets.token_hex(32)}@127.0.0.1:{db.port}/cw_{suffix}")
    meta = service.request("breg", "/v1/registry?accessProfile=licensing_membership", "membership-worker")[1]
    member = service.token("membership-worker")["Authorization"].removeprefix("Bearer ")
    owner.secret("casework", "membership", member)
    config = read(base.EXAMPLE / "runtime.example.yaml")
    del config["documentStore"]
    config["package"]["root"] = str(root / "casework/package")
    config["identity"]["databaseId"] = "group-" + suffix
    config["listener"]["bind"] = urlsplit(origin).netloc
    config["secretProviders"]["file"]["root"] = str(root / "casework/secrets")
    config["audit"]["path"] = str(root / "casework/audit.jsonl")
    config["database"].update(transport="verified-tls", caBundleRef="secret:file/ca")
    config["authentication"]["oidc"]["issuers"]["main"].update(
        issuer=signed_runs.ISSUER, audience=signed_runs.AUDIENCE, allowedClients=list(signed_runs.STAFF),
        jwksSource=dict(type="static", documentRef="secret:file/jwks"))
    config["groupSources"] = group_office.group_sources(
        service.origins["breg"], "secret:file/membership", meta["revision"])
    runtime = root / "casework/runtime.yaml"
    write(runtime, config)
    options = ["--runtime-config", runtime, "--posture", "development"]
    ctl = [service.bin_dir / "caseworkctl", "--format", "json"]
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    hosted.run(ctl + ["package", service.source / "casework", "--output", root / "casework/package"], env)
    hosted.run(ctl + ["provision", *options, "--admin-url-env", "TEST_ADMIN"],
               {**env, "TEST_ADMIN": service.env["RSTACK_DEV_DATABASE_URL"]})
    hosted.run(ctl + ["apply", *options], env)
    with ExitStack() as office:
        def serve(selected):
            office.enter_context(hosted.serving(
                [service.bin_dir / "casework", *selected], env, origin, probe="/ready"))

        def activate(project=None):
            """Change only the active package on the same independently provisioned office."""
            selected = options
            if project is not None:
                package = root / "casework/package-v2"
                hosted.run(ctl + ["package", project, "--output", package], env)
                alternate = runtime.with_name("runtime-v2.yaml")
                write(alternate, dict(config, package=dict(config["package"], root=str(package))))
                selected = ["--runtime-config", alternate, "--posture", "development"]
            office.close()
            plan = hosted.run(ctl + ["plan", *selected], env)["plan"]
            reviews = plan["effects"]["openWork"]["reviews"]
            assert reviews["blocked"] == 0 and reviews["continues"] == int(project is not None)
            applied = hosted.run(ctl + ["apply", *selected], env)
            assert applied["change"] == "activate" and applied["applied"]
            assert applied["effects"]["openWork"]["reviews"] == reviews
            serve(selected)

        service.activate_office = activate
        serve(options)
        yield


def canonical(obj):
    # The test fixture uses only strings, integers, arrays and ASCII object keys.
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def digest_of(value):
    return bytes_digest(canonical(value).encode())


def work_time(value):
    """Casework hashes a UTC instant with whole, milli or microsecond precision."""
    stamp = datetime.fromisoformat(value)
    assert stamp.tzinfo is not None
    digits = "milliseconds" if stamp.microsecond and stamp.microsecond % 1000 == 0 else "auto"
    return stamp.astimezone(timezone.utc).isoformat(timespec=digits).replace("+00:00", "Z")


def filing_identity(service, filing):
    route = f"/v1/records/licences/{filing.record}?accessProfile=licensing_read"
    row = service.request("breg", route, "read-worker")[1]["data"]
    assert (row["recordId"], row["revisionId"]) == (filing.record, "2")
    facts = row["domainData"]
    values = {k: facts[k] for k in register.FILED}
    values.update(recordId=filing.record, revision=2)
    digest = digest_of(values)
    subject = dict(source="licensing", type="licence", id=filing.record, version="2", digest=digest)
    initiator = dict(issuer=facts["submitterIssuer"], principalClaim=facts["submitterClaim"],
                     subject=facts["submitterSubject"])
    return dict(subject=subject, initiator=initiator, firstSubmittedAt=work_time(facts["firstSubmittedAt"]))


def identity(site):
    return dict(key=site.key, version=site.version)


def approvals(service, pins, filing, number, proposed):
    selected = pins["licence_renewal"]
    filed = filing_identity(service, filing)
    first, second = filing.sites

    def send(policy, display, work, result=None):
        decision = work["type"] == "decision"
        snapshot = dict(display=display, decisionPolicy=selected, work=work)
        request = dict(**filed, policy=policy, requesterReference=str(uuid4()),
                       context=dict(mode="submitted", snapshot=snapshot),
                       work=dict(procedure="renewal" if decision else policy["id"],
                                 step="decide" if decision else "ask", round=1))
        body = dict(request=request, workId=str(uuid4()))
        digest = digest_of(dict(producer="flow", sourceNamespace=request["subject"]["source"], request=body))
        headers = {"Registry-Review-Submission-Digest": digest}
        key = str(uuid4())

        def post(expected):
            return service.request("casework", "/v1/review-submissions/work", office.WORKER,
                                   method="POST", key=key, headers=headers,
                                   body=body, expected=expected)[1]

        if not result:
            assert post((400,))["code"] == "request.invalid"
            assert not reviews.pending(service, "staff")
            return None
        receipt = post((201,))
        accepted = receipt["accepted"]
        assert accepted["submissionDigest"] == digest and accepted["subject"] == filed["subject"]
        assert post((200,)) == receipt
        recovered = service.request("casework", "/v1/review-submissions/acceptance", office.WORKER,
                                    key=key, headers=headers)[1]
        assert recovered == receipt

        person = "relief" if decision else "staff"
        [task] = reviews.pending(service, person)
        assert task["requestId"] == accepted["requestId"]
        held = reviews.Held(service, person, task, policy)
        assert held.snapshot == display and held.accepted == accepted
        reject_leaks(held.context, "workId", "resultId", "submissionDigest")
        if decision:
            assert held.context["findings"] == dict(
                file=[dict(outcome="clear")],
                sites=[dict(item=identity(site), outcome="clear") for site in filing.sites])
        else:
            assert "findings" not in held.context
        answer = held.settle(result)
        assert answer["status"] == ("approved" if decision else "answered")
        assert datetime.fromisoformat(answer["completedAt"]) >= datetime.fromisoformat(receipt["createdAt"])
        print("Casework", policy["id"], answer["outcome"], "recovered", digest, flush=True)
        proof = {key: answer[key] for key in ["requestId", "resultId", "submissionDigest"]}
        return dict(workId=body["workId"], round=1, **proof), body

    def answer(site=None, *, outcome="clear", previous=None):
        display = dict(registrationNumber=number)
        work = dict(type="answer", role="sites" if site else "file")
        if site:
            display["name"] = site.name
            work["item"] = identity(site)
        if previous:
            work["previous"] = previous
        result = dict(type="answer", outcome=outcome) if outcome else None
        reply = send(pins["visit" if site else "check_file"], display, work, result)
        return reply[0] if reply else None

    file = answer()
    final_b = answer(second)
    previous = answer(first, outcome="revisit")
    answer(first, outcome=None)
    answer(second, previous=final_b, outcome=None)
    final_a = answer(first, previous=previous)
    answer(first, previous=previous, outcome=None)
    for field in ("workId", "requestId", "resultId", "submissionDigest"):
        assert len({proof[field] for proof in (file, final_b, previous, final_a)}) == 4
    entries = [dict(item=identity(first), proof=final_a), dict(item=identity(second), proof=final_b)]
    display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=proposed)

    def decide(items, *, approve=False):
        answers = dict(file=dict(entries=[dict(proof=file)]),
                       sites=dict(relationship="sites", entries=items))
        work = dict(type="decision", answers=answers)
        result = dict(type="approve", outcome="renew") if approve else None
        return send(selected, display, work, result)

    decide(entries[1:])
    decide([entries[0], entries[0]])
    swapped = deepcopy(entries)
    swapped[0]["proof"], swapped[1]["proof"] = final_b, final_a
    decide(swapped)
    decide([dict(item=identity(first), proof=previous), entries[1]])
    print("Refused three unauthorized revisits and four invalid decision sets", flush=True)
    approval = decide(entries, approve=True)
    assert not reviews.pending(service, "staff")
    return approval


def exercise_write(service, index, proof, filing, proposed, *, stale=False):
    target = dict(licenceId=filing.record)
    result, body = proof

    def post(path, value, *, key=None, expected=(200,)):
        return service.request("breg", "/v1/actions/renew_licence"+path+"?accessProfile=licensing_write",
                               "write-worker", method="POST", body=value, key=key, expected=expected)[1]

    conditions = post("/target-conditions", dict(input=target))
    args = dict(**target, newExpiry=proposed, approvalRequestId=result["requestId"],
                approvalResultId=result["resultId"], approvalSubmission=canonical(body))
    command = dict(input=args, preconditions=conditions["preconditions"])
    key = "guarded-"+str(index)
    if stale:
        before = register.inspect_licence(service, filing.record)
        group_register.add_site(service, filing)
        # Membership alone changed. The original licence condition remains current.
        assert post("/target-conditions", dict(input=target)) == conditions
        assert post("", command, key=key, expected=(412,))["code"] == "precondition.failed"
        row = register.inspect_licence(service, filing.record)
        assert row == before
        assert row["revisionId"] == "2" and row["domainData"]["currentExpiry"] == register.CURRENT
        absent = post("", dict(observeReceipt=command), key=key, expected=(409,))
        assert absent["code"] == "action.receipt-absent"
        for _ in range(2):
            assert post("", dict(settleReceipt=command), key=key) == dict(settlement="prevented")
        assert post("", command, key=key, expected=(409,))["code"] == "idempotency.key-reused"
        assert register.inspect_licence(service, filing.record) == row
        print("Stale set rejected. Original key settled twice as prevented, no licence write.", flush=True)
    else:
        committed = post("", command, key=key)
        assert committed["results"]["licence"]["recordId"] == filing.record
        assert committed["results"]["licence"]["revision"] == 3
        for action in (dict(settleReceipt=command), dict(lookupReceipt=command), command):
            assert post("", action, key=key) == committed
        row = register.inspect_licence(service, filing.record)
        assert row["revisionId"] == "3" and row["domainData"]["currentExpiry"] == proposed
        assert row["domainData"]["approvalRequestId"] == result["requestId"]
        assert row["domainData"]["approvalResultId"] == result["resultId"]
        print("One receipt after commit, settlement, lookup and duplicate submission.",
              digest_of(committed), flush=True)


def exercise(args):
    with launch("grouped", args.bin_dir, args.postgres_bin_dir) as service:
        pins = licensing.policies(service.source, args.bin_dir)
        for name, pin in pins.items():
            _, policy, headers = service.request("casework", "/v1/review-policies/" + name, office.WORKER)
            assert policy["identity"] == pin
            assert headers.get_all("registry-review-work") == ["registry.review.work.v1"]
            assert headers.get_all("registry-review-group") == ["registry.review.group.v1"]
        office.staff_office(service)
        for index, (number, category, proposed) in enumerate(register.CASES):
            filing = group_register.file_renewal(service, number, category, proposed)
            approval = approvals(service, pins, filing, number, proposed)
            exercise_write(service, index, approval, filing, proposed, stale=bool(index))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    exercise(parser.parse_args())
