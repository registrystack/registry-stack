# SPDX-License-Identifier: Apache-2.0
"""Check that the native office and the installation agree on their projections."""

import tempfile
import unittest
from pathlib import Path

from human_runs import human_variant, licensing_office
from projects import read


class Office(unittest.TestCase):
    def test_owner_policy_and_service_roles(self):
        for signers, with_class in ((1, False), (2, True)):
            with self.subTest(signers=signers), tempfile.TemporaryDirectory() as root:
                service, dev, probe = licensing_office(Path(root), signers=signers, with_class=with_class)
                casework = read(Path(root) / "casework/casework.yaml")
                self.assertEqual(probe, ("casework", "staff", "/v1/review-policies"))
                producer = casework["trustedProducers"]["flow"]
                self.assertEqual(dev["people"]["licensing-worker"]["subject"], producer["subject"])
                self.assertNotEqual(dev["people"]["staff"]["subject"], dev["people"]["relief"]["subject"])
                profiles = service["roles"]["staff"]["accessProfiles"]["casework"]
                self.assertNotIn(producer["profile"], profiles)
                for name, policy in casework["reviewPolicies"].items():
                    stage = policy["stages"][0]
                    self.assertEqual(stage["decidingProfiles"], profiles)
                    if policy["purpose"] == "approval":
                        self.assertEqual(stage["requiredApprovals"], signers)
                    self.assertTrue(stage["excludeInitiator"])
                    variant = human_variant(dict(id=name, version="1", digest="sha256:" + "a" * 64),
                                            with_class=with_class)
                    binding = variant["human"]
                    self.assertEqual(binding["producerId"], "flow")
                    self.assertEqual(binding["initiatorIssuer"], dev["issuer"])
                    self.assertEqual(variant["settings"]["policy"], name)
                    self.assertEqual(set(binding["outcomes"]), set(policy["outcomes"]))
                    self.assertEqual(set(binding["display"]), set(policy["displaySchema"]["properties"]))
                    self.assertEqual(set(binding.get("results", {})),
                                     set(policy.get("resultSchema", {}).get("properties", {})))
                    self.assertNotIn("subject", binding["display"].values())
                    self.assertNotIn("initiator", binding["display"].values())

    def test_signed_repeatable_report_and_distinct_answer_roles(self):
        pin = dict(id="site_visit", version="1", digest="sha256:" + "e" * 64)
        with tempfile.TemporaryDirectory() as root:
            licensing_office(Path(root), signers=2, with_class=True, signed=True, visits=pin)
            licensing = read(Path(root) / "casework/casework.yaml")["reviewPolicies"]
            policy = licensing["licence_renewal"]
            self.assertTrue(policy["outcomes"]["renew"]["resultRequired"])
            self.assertFalse(policy["outcomes"]["decline"].get("resultRequired", False))
            self.assertEqual(policy["resultSchema"]["required"], ["newExpiry", "class", "report"])
            pages = policy["resultSchema"]["properties"]["report"]
            self.assertEqual((pages["minItems"], pages["maxItems"]), (1, 3))
            self.assertIn("x-registry-file", pages["items"])
            roles = policy["requiredAnswers"]
            self.assertEqual({source["from"]["step"] for source in roles.values()}, {"inspect", "recheck"})
            self.assertTrue(all(source["from"]["policy"] == "site_visit"
                                and source["digest"] == pin["digest"] for source in roles.values()))
            owner = human_variant(dict(pin, id="licence_renewal"), with_class=True,
                                  signed=True, visits=pin)["human"]
            self.assertTrue(owner["approvalForm"])
            self.assertEqual(owner["answers"], {"inspection": "inspection", "confirmation": "confirmation"})
            self.assertNotIn("report", owner["results"])
            self.assertEqual(owner["fileVersions"], {"reportVersion": {"field": "report", "index": 0}})

    def test_findings_share_grants_and_keep_independent_step_bindings(self):
        from human_runs import renewal_findings
        pin = lambda name: dict(id=name, version="1", digest="sha256:" + "5" * 64)
        findings = renewal_findings(pin("filing_check"), pin("site_visit"),
                                    procedure="renew", verify="collect", inspect="examine", seconds=3600)
        with tempfile.TemporaryDirectory() as root:
            licensing_office(Path(root), with_class=True, findings=findings)
            office = read(Path(root) / "casework/casework.yaml")
            decision = office["reviewPolicies"]["licence_renewal"]
            owner = human_variant(pin("licence_renewal"), with_class=True, findings=findings)["human"]
            self.assertEqual(owner["answers"], {"filing":"filing","visit":"visit"})
            self.assertTrue({"check","inspectedOn","finding","class"} <= set(owner["display"]))
            self.assertEqual(set(owner["display"]), set(decision["displaySchema"]["required"]))
            self.assertEqual(findings["filing"]["from"]["step"], "collect")
            self.assertEqual(findings["visit"]["from"]["step"], "examine")
            self.assertEqual(findings["visit"]["expiresAfterSeconds"], [3600])
            self.assertEqual(set(office["trustedProducers"]["flow"]["reviewPolicies"]),set(office["reviewPolicies"]))

    def test_decider_waits_for_the_exact_verified_version(self):
        from human_runs import attach_report
        content = b"synthetic"
        headers = {"Registry-Review-File-Field": "report", "Registry-Review-File-Index": "2"}
        seen = []
        def call(path, who, **options):
            self.assertEqual((path, who), ("review-tasks/id/file", "staff"))
            seen.append(options.get("method", "GET"))
            if seen[-1] == "PUT":
                self.assertEqual(options["body"], content)
                ref.update(digest=options["headers"]["Registry-Content-Digest"])
            else:
                self.assertEqual(options["headers"], headers)
            return {"status": "ready" if len(seen) == 4 else "pending", "file": ref}
        ref = dict(versionId="page", byteSize=len(content))
        self.assertEqual(attach_report(call, "review-tasks/id", "staff", 2, content), ref)
        self.assertEqual(seen, ["PUT", "PUT", "GET", "GET"])

        def switched(path, who, **options):
            if options.get("method") == "PUT":
                return {"file":ref}
            return {"status": "ready", "file":dict(ref, versionId="different")}
        with self.assertRaises(AssertionError):
            attach_report(switched, "review-tasks/id", "staff", 2, content)
