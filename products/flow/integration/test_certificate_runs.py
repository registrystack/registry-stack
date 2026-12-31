# SPDX-License-Identifier: Apache-2.0
"""Validate the installed document closure, caller, recipient and delivery constraints."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import jwt

from certificate_runs import (DOCUMENT_PIN, contact_bindings, document_binding, start_body,
                              verify_grant)
from hosted import ISSUER, operator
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

    def test_machine_grant_and_contact_binding(self):
        tokens = operator(documents=True)
        keys = jwt.PyJWKSet.from_dict(json.loads(tokens["JWKS"]))
        claims = jwt.decode(tokens["INTAKE"], keys.keys[0].key, algorithms=["ES256"],
                            issuer=ISSUER, audience="registry-flow")
        self.assertEqual(claims["client_id"], "counter-intake")
        self.assertNotIn("flow:inspect", claims["scope"].split())
        rows = contact_bindings(ISSUER)
        self.assertTrue(all(row["subject"] == claims["sub"] for row in rows))
        self.assertEqual(len({row["application"] for row in rows}), len(rows))
        self.assertEqual(len({row["recipient"] for row in rows}), 2)
        self.assertEqual(len({row["phone"] for row in rows}), 1)

    def test_the_intake_answers_for_the_recipient_and_the_sign_in_issuer(self):
        service = Mock()
        service.sign_in_issuer.return_value = "https://people.example.test"
        row = contact_bindings(ISSUER)[0]
        body = start_body(service, row)
        self.assertEqual(body["recipient"], row["recipient"])
        self.assertEqual(body["recipientSignInIssuer"], "https://people.example.test")
        self.assertNotIn("phone", body)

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

    def test_each_lost_review_needs_one_original_creation_and_saved_receipt(self):
        from certificate_runs import check_receipts

        keys = ["a", "b", "c"]
        receipts = [dict(requestId=key, submissionDigest="digest-" + key, subject={"id": key},
                         policy={"id": "certificate"}) for key in keys]
        lookups = [("GET", 200, key, row["submissionDigest"], False, row)
                   for key, row in zip(keys, receipts, strict=True)]
        results = [(key, dict(row, resultId="result-" + key)) for key, row in zip(keys, receipts, strict=True)]
        saved = dict(zip(keys, receipts, strict=True))
        check_receipts(keys, receipts, lookups, results, saved)
        with self.assertRaises(AssertionError):
            check_receipts(keys + ["a"], receipts + receipts[:1], lookups, results, saved)
        with self.assertRaises(AssertionError):
            check_receipts(keys, receipts, lookups[1:], results, saved)
        with self.assertRaises(AssertionError):
            check_receipts(keys, receipts, lookups, [("other", results[0][1]), *results[1:]], saved)
        with self.assertRaises(AssertionError):
            check_receipts(keys, receipts, lookups, [("a", results[1][1]), *results[1:]], saved)
        with self.assertRaises(AssertionError):
            check_receipts(keys, receipts, lookups, results, dict(saved, a=receipts[1]))
