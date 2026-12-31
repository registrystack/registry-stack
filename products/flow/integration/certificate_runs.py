# SPDX-License-Identifier: Apache-2.0
"""Check the policy and receipt of a certificate in the local fixtures."""
import json
from datetime import datetime, timedelta

from delivery import digest

DOCUMENT_PIN = dict(id="issued_certificates", version="1",
                    digest="sha256:5cd581b9c9285e5f26cf3264cd19c17af95125211735ffb2cfaf6d87f9709ae3")


def document_binding(policy):
    # This fixture uses only ASCII keys, strings, booleans and small integers.
    envelope = dict(schema="registry-documents-document-policy/v1", id=DOCUMENT_PIN["id"], policy=policy)
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    if digest(raw) != DOCUMENT_PIN["digest"]:
        raise ValueError("unexpected certificate document policy")
    return DOCUMENT_PIN


def verify_grant(grant, document, version, issuer):
    assert grant["grantee"] == {"kind": "human", "subject": "starter-staff", "issuer": issuer}
    assert grant["documentId"] == document and grant["versionId"] == version
    assert grant["state"] == "active"
    expires, issued = (datetime.fromisoformat(grant[name]) for name in ("expiresAt", "issuedAt"))
    assert expires - issued == timedelta(hours=48)


def custodian(dev):
    subject = dev["people"]["documents-reader"]["subject"]
    if subject != "office":
        raise ValueError("unexpected reserving service identity")
    return subject


def compare_store(rows, verdicts):
    assert len(rows) == len(verdicts)
    for item, (content_digest, verdict) in zip(rows, verdicts, strict=True):
        assert item["policy"] == DOCUMENT_PIN
        assert item["version"]["expectedDigest"] == content_digest
        assert item["version"]["status"] == {"approved": "ready", "rejected": "rejected"}[verdict]
