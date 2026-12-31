# SPDX-License-Identifier: Apache-2.0
"""Validate the installed document closure, caller, recipient and delivery constraints."""

import json
import tempfile
import unittest
from pathlib import Path
from certificate_runs import DOCUMENT_PIN, document_binding, verify_grant
from hosted import ISSUER
from projects import project, read


class CertificateRuns(unittest.TestCase):
    def test_shared_phone_never_selects_the_reader(self):
        from issuance_runs import directories
        from delivery import PHONE
        env = {}
        directories(env, dict(source="urn:test", objectType="licence"), ISSUER)
        addresses = json.loads(env["ENTRY_SMS"])
        self.assertEqual(addresses, dict(applicant=PHONE, representative=PHONE))
        people = [json.loads(env["ENTRY_" + key.upper()])[0]["recipient"] for key in addresses]
        self.assertEqual(len(set(people)), 2)

    def test_document_pin_and_notice_bound(self):
        with tempfile.TemporaryDirectory() as private:
            source = project(Path(private), "documents")
            policies = read(source / "documents/documents.yaml")["documentPolicies"]
            policy = policies["issued_certificates"]
            self.assertEqual(document_binding(policy), DOCUMENT_PIN)
            with self.assertRaises(ValueError):
                document_binding(dict(policy, version="2"))
            template = read(source / "notifications/templates/refused/1/schema.json")
            self.assertEqual(template["properties"]["publicReason"]["maxLength"], 128)

    def test_grant_binds_human_and_expiry(self):
        issuer = "https://people.example.test"
        receipt = dict(grantee=dict(issuer=issuer, subject="starter-staff", kind="human"),
                       issuedAt="2026-02-06T12:00:00Z", expiresAt="2026-02-08T12:00:00Z",
                       documentId="doc", versionId="one", state="active")
        verify_grant(receipt, "doc", "one", issuer)
        for change in (dict(expiresAt="2026-02-09T12:00:00Z"), dict(state="revoked"),
                       dict(grantee=dict(receipt["grantee"], issuer="https://other.example.test")),
                       dict(grantee=dict(receipt["grantee"], subject="other-reader"))):
            with self.assertRaises(AssertionError):
                verify_grant(dict(receipt, **change), "doc", "one", issuer)

    def test_refusal_and_negative_verification_cannot_add_a_ready_document(self):
        from certificate_runs import compare_store, DOCUMENT_PIN
        ready = dict(policy=DOCUMENT_PIN, version=dict(status="ready", expectedDigest="first"))
        refused = dict(policy=DOCUMENT_PIN, version=dict(status="rejected", expectedDigest="second"))
        verdicts = [("first", "approved")]
        compare_store([ready], verdicts)
        compare_store([ready, refused], verdicts + [("second", "rejected")])
        for rows in ([ready, ready], [refused], []):
            with self.assertRaises(AssertionError):
                compare_store(rows, verdicts)
