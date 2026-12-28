#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42", "pyyaml>=6", "PyJWT>=2.8", "psycopg[binary]>=3.1"]
# ///
# SPDX-License-Identifier: Apache-2.0
"""Test competing Casework approvals over one BReg revision, with and without a deadline.

Use the hosted suite's disposable native fixtures and credentials. Only the
Casework staff API and BReg actions change data. No Flow process runs here.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def utc(value):
    moment = datetime.fromisoformat(value).astimezone(timezone.utc)
    match = re.search(r"\.(\d+)", value)
    significant = (match[1] if match else "").rstrip("0")
    assert len(significant) <= 9
    fraction = significant.ljust(((len(significant) + 2) // 3) * 3, "0")
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + ("." + fraction if fraction else "") + "Z"


def check(service, *, seconds=None):
    import human_runs as office
    import licensing
    import register_runs as register

    policy = licensing.policies(service.source, service.bin_dir)["licence_renewal"]
    # Enabling typed display files elsewhere preserves the existing pin for
    # a scalar policy. Compute its public descriptor from independent terms.
    base = dict(version=1, authority="licensing", policy=policy, target="licenceId",
                request="approvalRequestId", result="approvalResultId", submission="approvalSubmission",
                subjectFields=sorted(register.FILED), contextFields=["currentExpiry", "registrationNumber"],
                contextInputs=["newExpiry"], answers=[])
    metadata = service.request("breg", "/v1/registry?accessProfile=licensing_write", "write-worker")[1]
    action, = [a for a in metadata["actions"] if a["id"] == "renew_licence"]
    expected = "sha256:" + sha256(canonical(base).encode()).hexdigest()
    assert action["immediateBinding"]["approvalDigest"] == expected
    timed = seconds is not None
    if not timed:
        office.staff_office(service)
    number, category, new = register.CASES[1 if timed else 0]
    target = register.file_renewal(service, number, category, new)
    reading = "/v1/records/licences/" + target + "?accessProfile=licensing_read"
    row = service.request("breg", reading, "read-worker")[1]["data"]
    assert row["recordId"] == target and row["revisionId"] == "2"
    source = row["domainData"]
    terms = {name: source[name] for name in register.FILED}
    digest = sha256(canonical(dict(recordId=target, revision=2, **terms)).encode()).hexdigest()
    subject = dict(source="licensing", type="licence", id=target, version="2", digest="sha256:" + digest)
    initiator = dict(issuer=source["submitterIssuer"], principalClaim=source["submitterClaim"],
                     subject=source["submitterSubject"])
    display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=new)

    def write(path, **options):
        if timed and "key" in options:
            options["key"] = "timed-" + options["key"]
        return service.request("breg", "/v1/actions/renew_licence" + path + "?accessProfile=licensing_write",
                               "write-worker", method="POST", **options)[1]

    def envelope(request):
        return dict(request=request, expiresAfterSeconds=seconds) if timed else request

    def review(reference, filed):
        if timed:
            reference = "timed-" + reference
        request = dict(policy=policy, subject=subject, requesterReference=reference, initiator=initiator,
                       work=dict(procedure="renewal", step=reference, round=1),
                       firstSubmittedAt=filed, context=dict(mode="submitted", snapshot=display))
        path = "/v1/review-requests/timed" if timed else "/v1/review-requests"
        acceptance = service.request("casework", path, office.WORKER, method="POST",
                                     key=reference, body=envelope(request), expected=(201,))[1]
        accepted = acceptance["accepted"] if timed else acceptance
        # Casework binds the typed UTC instant in the complete signed envelope.
        # BReg's public filing and the submission may spell UTC with +00:00.
        signed = dict(producer="flow", sourceNamespace="licensing",
                      request=envelope(dict(request, firstSubmittedAt=utc(filed))))
        assert accepted["submissionDigest"] == "sha256:" + sha256(canonical(signed).encode()).hexdigest()
        decision = office.decide(service, policy, display, dict(type="approve", outcome="renew"), seconds=seconds)
        assert decision["requestId"] == accepted["requestId"]
        assert decision["subject"] == subject and decision["status"] == "approved"
        return dict(licenceId=target, newExpiry=new, approvalRequestId=decision["requestId"],
                    approvalResultId=decision["resultId"], approvalSubmission=canonical(envelope(request)))

    filed = source["firstSubmittedAt"]
    first = review("renew-first", utc(filed))
    offset = filed.removesuffix("Z") + "+00:00" if filed.endswith("Z") else filed
    assert offset.endswith("+00:00")
    second = review("renew-competing", offset)
    assert first["approvalRequestId"] != second["approvalRequestId"]
    assert first["approvalResultId"] != second["approvalResultId"]
    timing = f"{seconds}s deadline" if timed else "untimed"
    print(f"Two independent Casework approvals over BReg licence revision 2 ({timing})", flush=True)
    conditions = write("/target-conditions", body=dict(input=dict(licenceId=target)))["preconditions"]

    def command(inputs):
        return dict(input=inputs, preconditions=conditions)

    def refused(inputs, key, *, status=412):
        response = write("", body=command(inputs), key=key, expected=(status,))
        codes = {400: "request.invalid", 412: "precondition.failed", 503: "service.unavailable"}
        assert response["code"] == codes[status]
        absent = write("", body=dict(observeReceipt=command(inputs)), key=key, expected=(409,))
        assert absent["code"] == "action.receipt-absent"
        print(key, "refused", response["code"], "no BReg receipt", flush=True)

    approved = json.loads(first["approvalSubmission"])
    if timed:
        # Changing the envelope changes the digest. The Review client cannot
        # authenticate the acceptance under either supplied digest.
        bare = canonical(approved["request"])
        delayed = canonical(dict(approved, expiresAfterSeconds=seconds + 1))
        refused(dict(first, approvalSubmission=bare), "dropped-timed-envelope", status=503)
        refused(dict(first, approvalSubmission=delayed), "altered-delay", status=503)
    original = approved["request"] if timed else approved
    # Preserve canonical round-trips for all other members. Excess precision
    # (Chrono would truncate it) must never equal the actual filing instant.
    base, _, fraction = original["firstSubmittedAt"].removesuffix("Z").partition(".")
    excessive = base + "." + fraction.ljust(9, "0") + "1Z"
    for altered, key in [(dict(original, firstSubmittedAt=excessive), "sub-nanosecond-change"),
                         (dict(original, firstSubmittedAt=None), "null-instant"),
                         (dict(original, initiator=None), "null-identity")]:
        refused(dict(first, approvalSubmission=canonical(envelope(altered))), key, status=400)
    shifted = dict(original)
    shifted["firstSubmittedAt"] = "2001-01-01T10:00:00Z"
    refused(dict(first, approvalSubmission=canonical(envelope(shifted))), "different-filing-instant")
    refused(dict(first, newExpiry="2032-01-31"), "changed-term")
    files = [
        dict(documentId=first["approvalRequestId"], versionId=first["approvalResultId"],
             digest=subject["digest"], mediaType="application/pdf", byteSize=3)
    ]
    altered = dict(original, context=dict(mode="submitted", snapshot=dict(display, newExpiry=files)))
    refused(dict(first, approvalSubmission=canonical(envelope(altered))), "non-scalar-display")
    refused(dict(first, approvalResultId=second["approvalResultId"]), "different-approval-result")
    assert register.inspect_licence(service, target)["revisionId"] == "2"
    applied = write("", body=command(second), key="intervening-renewal")
    result = applied["results"]["licence"]
    assert result["recordId"] == target and result["revision"] == 3
    observed = write("", body=dict(observeReceipt=command(second)), key="intervening-renewal")
    assert applied == observed
    refused(first, "old-condition")
    final = register.inspect_licence(service, target)
    data = final["domainData"]
    assert final["revisionId"] == "3" and data["status"] == "renewed" and data["currentExpiry"] == new
    assert data["approvalResultId"] == second["approvalResultId"]
    assert data["approvalRequestId"] == second["approvalRequestId"]
    print("Inspector confirmed only the +00:00 filing approval at revision 3", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--suite", type=Path, default=Path(__file__).resolve().parents[2] / "flow/integration")
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    binaries = args.bin_dir.resolve()
    sys.path.insert(0, str(args.suite.resolve()))
    import services
    with services.launch("renewal", binaries, args.postgres_bin_dir) as service:
        check(service)
        check(service, seconds=900)


if __name__ == "__main__":
    main()
