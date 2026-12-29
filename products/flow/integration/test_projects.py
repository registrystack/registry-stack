# SPDX-License-Identifier: Apache-2.0
"""Offline checks for what the harness installs in the disposable service."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from projects import bind_hook, offices, project, read


class Projects(unittest.TestCase):
    def make(self, variant):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        return project(Path(root.name), variant, hook_origin="http://127.0.0.1:34772")

    def read(self, root, filename):
        return yaml.safe_load((root / filename).read_text())

    def test_document_journey_keeps_product_ids_separate_from_service_keys(self):
        root = self.make("documents")
        products = self.read(root, "service.yaml")["products"]
        self.assertEqual(products["documentGeneration"], {"path": "document-generation"})
        self.assertEqual(products["notifications"], {"path": "notifications"})
        self.assertEqual(products["documents"], {"path": "documents"})
        self.assertNotIn("document-generation", products)
        self.assertIn("document-generation", self.read(root, "dev.yaml")["audiences"])

    def test_service_files_do_not_use_yaml_anchors(self):
        root = self.make("offices")
        for path in root.rglob("*.yaml"):
            self.assertFalse(any(isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
                                 for token in yaml.scan(path.read_text())), path.name)

    def test_native_breg_inputs_have_package_and_matching_actor(self):
        for variant in ("submission", "move", "permits"):
            with self.subTest(variant=variant):
                root = self.make(variant)
                model = self.read(root, "breg/registry.yaml")
                self.assertTrue(model["package"]["sourceRevision"])
                step = self.read(root, "breg/tests/journeys.yaml")["journeys"][0]["steps"][0]
                access = model["accessProfiles"][step["accessProfile"]]
                if "actorKind" in access:
                    self.assertEqual(step["claims"]["actorKind"], access["actorKind"])

    def test_move_has_no_address_in_hook(self):
        root = self.make("move")
        registry = self.read(root, "breg/registry.yaml")
        record = registry["recordTypes"]["resident"]
        self.assertEqual(record["hooks"][0]["projection"], [])
        self.assertIn("street", {f["id"] for f in record["fields"] if f["classification"] == "restricted"})
        self.assertEqual(self.read(root, "dev.yaml")["externalBreg"]["hooks"]["change-notices"]["path"],
                         "/v1/triggers/notify/hooks")

    def test_hook_key_is_private_and_never_replaced(self):
        root = self.make("move")
        dev = self.read(root, "dev.yaml")
        hook = dev["externalBreg"]["hooks"]["change-notices"]
        key = root / "fixture/change-notices-key"
        self.assertTrue(hook["keyRef"] == "secret:file/change-notices-key")
        self.assertEqual(key.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        material = key.read_bytes()
        self.assertEqual(len(material), 64)
        for pattern in ("*.yaml", "*.json"):
            self.assertFalse(any(material in path.read_bytes() for path in root.rglob(pattern)))
        with self.assertRaises(FileExistsError):
            bind_hook(root, dev, "change-notices", hook["origin"], "notify")
        self.assertTrue(key.read_bytes() == material)

    def test_counter_alone_uses_the_installed_filing_purpose(self):
        root = self.make("permits")
        access = self.read(root, "breg/registry.yaml")["accessProfiles"]
        self.assertEqual(access["counter"]["requiredPurposes"], ["event-permits"])
        people = self.read(root, "dev.yaml")["people"]
        self.assertEqual(people["counter"]["purposes"], {"breg": "event-permits"})
        for machine in ("read-worker", "issue-worker", "permit-worker"):
            self.assertNotIn("purposes", people[machine])

    def test_approval_and_fact_requests_are_distinct(self):
        root = self.make("offices")
        policies = self.read(root, "casework/casework.yaml")["reviewPolicies"]
        self.assertTrue(policies["street_event"]["stages"][0]["excludeInitiator"])
        fire = policies["fire_safety"]
        dev = self.read(root, "dev.yaml")
        self.assertEqual(dev["bindings"]["bregReviewAuthority"], {
            "id": "municipal", "identity": "permit-worker", "producer": "registry"})
        self.assertEqual(dev["people"]["issue-worker"]["client"], "permit-worker")
        self.assertEqual(dev["people"]["counter"]["roles"], ["counter"])
        self.assertIn("issue_permit", self.read(root, "breg/registry.yaml")["actions"])
        self.assertEqual(fire["purpose"], "answer")
        self.assertFalse(fire["displaySchema"]["additionalProperties"])
        self.assertEqual(set(fire["displaySchema"]["properties"]), {"day", "venue"})
        self.assertEqual(set(fire["resultSchema"]["required"]), {"access", "conditions", "capacity"})
        self.assertTrue(all(outcome["settlement"] == "answered" for outcome in fire["outcomes"].values()))
        self.assertEqual(len({p["stages"][0]["queue"] for p in policies.values()}), len(policies))

    def test_separate_cross_office_roles_and_original_hook(self):
        root = self.make("offices")
        dev = self.read(root, "dev.yaml")
        self.assertEqual(dev["externalBreg"]["hooks"]["submissions"]["path"], "/v1/triggers/request/hooks")
        roles = self.read(root, "service.yaml")["roles"]
        for name, profile in [("read-worker", "permit_review_attendance"),
                              ("readback-worker", "permit_readback"), ("issue-worker", "permit_issuer")]:
            self.assertEqual(roles[name]["accessProfiles"], {"breg": [profile]})
            self.assertEqual(dev["people"][name]["client"], "permit-worker")
        office = self.read(root, "casework/casework.yaml")["reviewPolicies"]
        self.assertEqual(set(office), {"public_places", "fire_safety", "street_event"})
        self.assertEqual(set(office["street_event"]["requiredAnswers"]), {"public_places", "fire_safety"})
        self.assertEqual(office["street_event"]["version"], "2")
        for person in ("places", "fire", "staff", "relief"):
            self.assertEqual(dev["people"][person]["subject"], person)
            self.assertEqual(dev["people"][person]["roles"], ["staff"])
        ordinary = self.make("permits")
        basic = self.read(ordinary, "dev.yaml")
        self.assertNotIn("readback-worker", basic["people"])
        self.assertEqual(basic["externalBreg"]["hooks"]["submissions"]["path"], "/v1/triggers/permit_issue/hooks")
        self.assertEqual(self.read(ordinary, "casework/casework.yaml")["reviewPolicies"]["street_event"]["version"], "1")

    def test_documents_reader_matches_institutional_custodian(self):
        root = self.make("documents")
        dev = self.read(root, "dev.yaml")
        identity = dev["people"]["documents-reader"]
        profile = self.read(root, "documents/documents.yaml")["accessProfiles"]["custodian-app"]
        self.assertEqual(identity["subject"], profile["institution"])
        self.assertEqual(identity["roles"], ["documents-custodian-app"])
        self.assertEqual(identity["client"], "civil-registry-app")
        self.assertNotEqual(identity["subject"], dev["people"]["documents-staff"]["subject"])
        from certificate_runs import custodian
        self.assertEqual(custodian(dev), "office")
        identity["subject"] = "starter-reader"
        with self.assertRaises(ValueError):
            custodian(dev)

    def test_certificate_worker_only_calls_its_authorized_audience(self):
        root = self.make("documents")
        dev = self.read(root, "dev.yaml")
        self.assertEqual(dev["audiences"]["casework"], "urn:example:municipal")
        self.assertEqual(dev["people"]["certificate-worker"]["roles"], ["certificate-worker"])
        model = self.read(root, "casework/casework.yaml")
        producer = model["trustedProducers"]["registry"]
        self.assertEqual(producer["issuer"], dev["issuer"])
        self.assertEqual(producer["subject"], "certificate-worker")
        self.assertEqual(producer["sourceNamespaces"], ["counter"])
        self.assertEqual(producer["reviewPolicies"], ["certificate"])
        self.assertEqual(model["reviewPolicies"]["certificate"]["displaySchema"]["required"], ["name"])
        self.assertEqual(model["project"]["id"], "certificate-review")
        self.assertEqual(model["reviewPolicies"]["certificate"]["outcomes"]["rejected"]
                         ["maximumPublicReasonLength"], 128)

    def test_unexpected_producer_identity_is_not_copied_to_the_development_issuer(self):
        for field in ("issuer", "subject", "profile"):
            def other_producer(path):
                model = read(path)
                if path.name == "casework.yaml":
                    model["trustedProducers"]["registry"][field] = "different"
                return model

            with self.subTest(field=field), tempfile.TemporaryDirectory() as work:
                with patch("projects.read", side_effect=other_producer):
                    with self.assertRaisesRegex(ValueError, "registry producer"):
                        offices(Path(work), "certificate")

    def test_grant_and_notice_do_not_enable_other_channels(self):
        root = self.make("documents")
        self.assertNotIn("breg", self.read(root, "service.yaml")["products"])
        docs = self.read(root, "documents/documents.yaml")
        self.assertIn("issued_certificates", docs["documentPolicies"])
        self.assertEqual(docs["accessProfiles"]["custodian-app"]["institution"], "office")
        msg = self.read(root, "notifications/notifications.yaml")
        self.assertEqual(set(msg["providers"]), {"sms-gateway"})
        self.assertEqual(set(msg["senderProfiles"]), {"counter"})
        for template, version, name in [("ready", "2", "document"), ("refused", "1", "publicReason")]:
            schema = self.read(root, f"notifications/templates/{template}/{version}/schema.json")
            self.assertEqual(schema["required"], [name])
            self.assertEqual(list(schema["properties"]), [name])
            self.assertFalse(schema["additionalProperties"])
