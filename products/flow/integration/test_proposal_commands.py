# SPDX-License-Identifier: Apache-2.0
"""Offline contract tests. Only proposal_commands.py exercises real owners."""

from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from projects import read


class ProposalCommands(unittest.TestCase):
    def test_only_the_submitted_handle_and_its_successors_can_drive_commands(self):
        import proposal_commands as driver

        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            driver.project(project)
            contracts = read(project / "contracts/providers/breg.registry.json")["operations"]
            self.assertEqual(set(contracts), {"current", "retry", "add", "resolution", "revise"})
            tree = ET.parse(project / "processes/change.bpmn")
            guards = {edge.get("targetRef"): edge[0].text
                      for edge in tree.findall(".//{*}sequenceFlow") if len(edge)}
            for name, previous in (("retry", "current"), ("add", "retry"),
                                   ("resolution", "add"), ("revise", "resolution")):
                op, = contracts[name]
                for field in ("proposalId", "revision", "submissionVersion"):
                    self.assertEqual(op["origins"][field]["operation"], previous)
                    self.assertEqual(op["origins"][field]["field"], field)
                if name != "resolution":
                    self.assertEqual(op["proposal"]["command"], name)
                    self.assertEqual(op["recovery"]["settlement"], "by-key")
                    self.assertEqual(op["recovery"]["maximumAttempts"], 1)
                else:
                    self.assertEqual(op["wait"]["until"], "resolution")
                    self.assertEqual(op["wait"]["applicationMode"], "manual")
                    reason = op["outputs"]["publicReason"]
                    self.assertTrue(reason["optional"])
                    self.assertEqual(reason["on"], ["rejected", "changes-requested"])
            self.assertEqual(guards["revise"], 'resolution.status = "changes-requested"')
            self.assertEqual(guards["resolution"], 'add.status = "committed"')
            self.assertEqual(guards["add"], 'retry.status = "committed"')
            add, = contracts["add"]
            self.assertEqual(add["proposal"], dict(command="add", slot="supporting", contentType="text/plain"))
            self.assertEqual(add["origins"]["content"]["operation"], "current")
            self.assertEqual(add["inputs"]["content"]["basis"], "proposed")
            self.assertEqual(add["requires"][0]["group"], add["origins"]["content"]["group"])
            self.assertEqual(add["requires"][0]["field"], "proposalId")

    def test_services_have_no_applicant_or_application_authority(self):
        import proposal_commands as driver

        registry = read(Path(__file__).with_name("proposal_address") / "registry.yaml")
        driver.grants(registry)
        profiles = registry["accessProfiles"]
        for role, commands in (("observer", ["get"]), ("recovery", ["get", "retry"]),
                               ("uploader", ["get", "add"]), ("reviser", ["get", "revise"])):
            profile = profiles[role]
            self.assertEqual(profile["actorKind"], "service")
            self.assertEqual(profile["requesterClients"], [role])
            grant, = profile["permissions"]["proposals"]
            self.assertNotIn("party", grant)
            self.assertEqual(grant["operations"], commands)
        human, = profiles["operator"]["permissions"]["proposals"]
        self.assertEqual(human["party"], "owner")
        self.assertIn("answer", human["operations"])
        self.assertNotIn("retry", human["operations"])
        uploader, = profiles["uploader"]["permissions"]["proposals"]
        self.assertEqual(uploader["writableAttachments"], ["supporting"])
        proposal = registry["actions"]["change-address"]["execution"]["proposal"]
        self.assertEqual(proposal["additions"]["maximumCount"], 1)
        self.assertEqual(proposal["application"]["mode"], "manual")

    def test_terminal_receipt_cannot_substitute_another_effect_or_key(self):
        import proposal_commands as driver

        submitted = dict(id="p", revision=2, submissionVersion=1, effectDigest="effect",
                         actionId="change-address", actionRevision="action")
        handle = dict(proposalId="p", revision=2, submissionVersion=1)
        output = dict(handle, revision=3, status="committed")
        proof = dict(handle, revision=3, state="submitted", source="registry", action="change-address",
                     actionRevision="action", effectDigest="effect", bindingRevision="pin", operationKey="k")
        row = dict(values=handle, output=output, phase="confirmed", proof=proof, key="k")
        driver.check_command(row, submitted, handle, "pin")
        for name, value in dict(proposalId="q", revision=4, submissionVersion=2, operationKey="other",
                                bindingRevision="other", effectDigest="other", state="draft").items():
            with self.subTest(field=name), self.assertRaises(AssertionError):
                driver.check_command(dict(row, proof=dict(proof, **{name: value})), submitted, handle, "pin")
