"""Ask the local Evidence starter for adult status, or replay the saved decision."""

import json
import os
import re
import sys
import time
from pathlib import Path

from registry_client.evidence import EvidenceClient, VerificationError, verify_retained_as_of


def require_adult(verified):
    (answer,) = verified.evidence["supportedValues"]
    if answer["providesValueFor"] != "urn:example:concept:adult-status:v1" or answer["value"] is not True:
        raise ValueError("Expected a verified adult result")


def request(url, headers_file):
    if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", url):
        raise ValueError("Use the local Evidence origin http://127.0.0.1:<port>")
    if Path("decision").exists():
        raise FileExistsError("Move the previous decision directory before requesting another answer")
    header = Path(headers_file).read_text()
    match = re.fullmatch(r"Authorization: Bearer ([A-Za-z0-9._~+/-]+=*)\n?", header)
    if not match:
        raise ValueError("Expected one bearer header from rstack dev")

    path = Path("../age-check/.evidence/requests/age-checker/verification.json")
    context = json.loads(path.read_bytes())
    if context["subjectExpectation"]["mode"] != "pinned" or context["responseFormat"] != "signed-jws":
        raise ValueError("Prepare a pinned signed JWS request for the age checker")
    policy = context["verificationPolicy"]
    client = EvidenceClient(
        base_url=url,
        trusted_jwks=context["trustedJwks"],
        revoked_key_ids=policy["revokedKeyIds"],
        token=match[1],
    )
    spec = {
        "response_format": "signed-jws",
        "requirement": policy["requirement"],
        "purpose": policy["purpose"],
        "audience": policy["audience"],
        "evidence_type": policy["evidenceType"],
        "issued_by": policy["issuedBy"],
        "provided_by": policy["providedBy"],
        "configuration_revision": policy["configurationRevision"],
        "expected_assurance_profile": policy["expectedAssuranceProfile"],
        "expected_outputs": policy["expectedOutputs"],
        "maximum_assertion_lifetime_seconds": policy["maximumAssertionLifetimeSeconds"],
        "clock_skew_seconds": policy["clockSkewSeconds"],
        "subjects": [{
            "role": "subject",
            "lookup": "record-by-id",
            "selector_values": {"record-id": "adult"},
        }],
        "subject_expectations": policy["expectedSubjects"],
    }
    prepared = client.prepare(spec)
    response = client.send(prepared)
    verified = client.verify(prepared, response)
    decided_at = int(time.time())
    require_adult(verified)

    # The client chose a fresh nonce. Retain the policy for this exact request.
    context["verificationPolicy"] = prepared.policy_document
    os.umask(0o077)
    decision = Path("decision")
    decision.mkdir(mode=0o700)
    (decision / "context.json").write_text(json.dumps(context))
    (decision / "response.jws").write_bytes(response.body)
    (decision / "time.txt").write_text(f"{decided_at}\n")
    print("VERIFIED adult=true")


def replay():
    context = Path("decision/context.json").read_bytes()
    response = Path("decision/response.jws").read_bytes()
    decided_at = int(Path("decision/time.txt").read_text())
    require_adult(verify_retained_as_of(context, response, decided_at))
    print("REPLAYED adult=true")

    document = json.loads(response)
    payload = document["payload"]
    document["payload"] = ("A" if payload[0] != "A" else "B") + payload[1:]
    try:
        verify_retained_as_of(context, json.dumps(document).encode(), decided_at)
    except VerificationError as error:
        if error.code != "signature":
            raise
        print("REFUSED signature")
    else:
        raise RuntimeError("Accepted a changed payload")


if __name__ == "__main__":
    if sys.argv[1:] == ["replay"]:
        replay()
    elif len(sys.argv) == 3:
        request(*sys.argv[1:])
    else:
        sys.exit("Usage: python3 age_check.py <evidence-url> <age-headers> | replay")
