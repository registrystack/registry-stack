# SPDX-License-Identifier: Apache-2.0
"""Verify the office's owner pins, reviewer disclosures and independent register source."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import group_office as group
import group_register
import human_runs as office
import licensing
import signed_runs
from projects import read, write

ORIGIN = "http://127.0.0.1:4122"
BIN = os.environ.get("FLOW_BIN_DIR")


def pins(decision):
    return {name: dict(id=name, version="1", digest="sha256:" + digit * 64)
            for name, digit in (("check_file", "1"), ("visit", "2"), ("licence_renewal", decision))}


class GroupOffice(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.location = self.root / "casework/casework.yaml"

    def test_only_final_clear_answers_with_exact_procedure_and_policy_can_be_selected(self):
        observed = []

        def check(root, bin_dir):
            observed.append(read(root / "casework/casework.yaml"))
            return pins(str(2 + len(observed)))

        with patch.object(licensing, "policies", side_effect=check):
            service, dev, probe = group.findings_office(self.root, self.root, issuer=signed_runs.ISSUER)
        initial, signed = observed
        self.assertEqual(signed, read(self.location))
        for model in observed:
            producer = model["trustedProducers"]["flow"]
            self.assertEqual({producer["issuer"], producer["trustedInitiatorIssuer"]}, {signed_runs.ISSUER})
            self.assertEqual(set(producer["reviewPolicies"]), set(pins("4")))
        self.assertEqual(dev["issuer"], signed_runs.ISSUER)
        policies = signed["reviewPolicies"]
        self.assertEqual(set(policies), set(pins("4")))
        self.assertNotIn("answerRoles", initial["reviewPolicies"]["licence_renewal"])
        decision = policies["licence_renewal"]
        roles = decision.pop("answerRoles")
        self.assertEqual(decision, office.policies(1, False)["licence_renewal"])
        self.assertEqual(set(roles), {"file", "sites"})
        for role, name in (("file", "check_file"), ("sites", "visit")):
            alternatives = {"clear", "blocked", "unavailable"}
            display = {"registrationNumber"}
            expected = dict(policy=pins("3")[name], procedure=name, step="ask", cardinality="one",
                            question=dict(registrationNumber="registrationNumber"), outcomes=["clear"])
            if role == "sites":
                expected.update(cardinality="each", relationship="sites", maximumItems=2,
                                revisit=dict(outcome="revisit", maximumPasses=3))
                alternatives.add("revisit")
                display.add("name")
            self.assertEqual(roles[role], expected)
            answer = policies[name]
            self.assertEqual(answer, initial["reviewPolicies"][name])
            self.assertEqual(answer["purpose"], "answer")
            self.assertEqual(set(answer["outcomes"]), alternatives)
            self.assertTrue(all(o["settlement"] == "answered" and o["publicReason"] == "none"
                                and not o.get("resultRequired") for o in answer["outcomes"].values()))
            self.assertNotIn("resultSchema", answer)
            self.assertEqual(set(answer["displaySchema"]["required"]), display)
            self.assertEqual(set(answer["displaySchema"]["properties"]), display)
            self.assertFalse(answer["displaySchema"]["additionalProperties"])
        for policy in policies.values():
            [stage] = policy["stages"]
            self.assertTrue(stage["excludeInitiator"])
            self.assertEqual(stage["decidingProfiles"], ["licensing_reviewer"])
        self.assertEqual(service["roles"]["staff"]["accessProfiles"]["casework"], ["licensing_reviewer"])
        self.assertEqual(dev["people"][office.WORKER]["roles"], [office.WORKER])
        self.assertEqual(probe, ("casework", "staff", "/v1/review-policies"))

    def test_mismatched_policy_binding_or_unchanged_decision_digest_stops_setup(self):
        wrong = pins("4")
        wrong["visit"] = wrong["check_file"]
        for final in (wrong, pins("3")):
            with patch.object(licensing, "policies", side_effect=[pins("3"), final]), self.assertRaises(ValueError):
                group.findings_office(self.root, self.root)

    def test_decision_reader_has_its_own_credential_filing_and_work_binding(self):
        revision = "sha256:" + "5" * 64
        token = "secret:env/MEMBERSHIP_TOKEN"
        self.assertEqual(group.group_sources(ORIGIN, token, revision), dict(licence_renewal=dict(
            baseUrl=ORIGIN, tokenRef=token, profile="licensing_membership", source="licensing",
            registryRevision=revision, recordType="licence", procedure="renewal", step="decide",
            subjectFields=["registrationNumber", "category", "currentExpiry", "proposedExpiry"],
            issuerField="submitterIssuer", claimField="submitterClaim", subjectField="submitterSubject",
            firstSubmittedAt="firstSubmittedAt")))
        with self.assertRaises(ValueError):
            group.group_sources("https://external.example.test", token, revision)
        with self.assertRaises(ValueError):
            group.group_sources(ORIGIN, "inline-value", revision)

    @unittest.skipUnless(BIN, "Set FLOW_BIN_DIR to run the installed Casework and BReg compilers")
    def test_native_owners_accept_exact_pins_and_refuse_changed_policy_or_hidden_path(self):
        directory = Path(BIN)
        service, dev, _ = group.findings_office(self.root, directory, issuer=signed_runs.ISSUER)
        bindings = licensing.policies(self.root, directory)
        group_register.licensing(self.root, ORIGIN, service, dev, bindings["licence_renewal"]["digest"])
        register = self.root / "breg"
        checked = licensing.report(directory / "bregctl", "check", register)
        model = licensing.report(directory / "bregctl", "explain", "model", register)["explanation"]
        self.assertEqual(model["revision"], checked["registryRevision"])
        [licence] = [r for r in model["recordTypes"] if r["id"] == "licence"]
        self.assertEqual(licence["readPaths"]["sites"], dict(
            id="sites", through="licence-site", to="site", sourceRef="licence", targetRef="site", route="sites"))

        def refuses(tool, folder, code):
            result = subprocess.run([directory / tool, "check", folder, "--format", "json"],
                                    capture_output=True, timeout=60, check=False)
            self.assertGreater(result.returncode, 0)
            self.assertTrue(code.encode() in result.stdout + result.stderr, code)

        office_model = read(self.location)
        visit = office_model["reviewPolicies"]["visit"]
        visit["label"] = "Changed visit question"
        write(self.location, office_model)
        self.assertEqual(licensing.policies(self.root, directory), bindings)
        # The decision pins the visit's display schema, independent of its label.
        visit["displaySchema"]["properties"]["name"]["maxLength"] -= 1
        write(self.location, office_model)
        refuses("caseworkctl", self.root / "casework", "casework.review-policy.unavailable-answer-role")
        model = read(register / "registry.yaml")
        del model["accessProfiles"]["licensing_write"]["permissions"]["records"][0]["readPaths"]
        write(register / "registry.yaml", model)
        refuses("bregctl", register, "breg.action.approval-invalid")
