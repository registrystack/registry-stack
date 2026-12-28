# SPDX-License-Identifier: Apache-2.0
"""Exercise the synthetic permit review without real identifiers."""

from contextlib import closing
from copy import deepcopy
from http.client import HTTPSConnection
import ssl
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import uuid4

import yaml

import production_permit as permit
import production_probe as probe

class PermitTest(TestCase):
    def test_project_uses_only_a_dedicated_grant_and_review_outcomes(self):
        with TemporaryDirectory() as temp:
            authority = yaml.safe_load(
                (probe.PROJECT / "dev-authority.yaml").read_text()
            )
            project = permit.stage_project(probe.PROJECT, Path(temp), authority)
            pack = project / "adapter-packs/synthetic-register"
            schema = json.loads((pack / "schemas/permit.json").read_text())
            self.assertEqual(schema["properties"]["outcome"]["enum"], ["review-approved", "review-rejected"])
            profiles = authority["accessProfiles"]
            self.assertEqual(
                [grant["definition"] for grant in profiles["permit-service"]["grants"]],
                ["permit-review"],
            )
            self.assertNotIn(
                "permit-review",
                [
                    grant["definition"]
                    for grant in profiles["standalone-service"]["grants"]
                ],
            )

    def test_lookup_requires_the_source_token_and_exact_application(self):
        review = {"applicationId": str(uuid4()), "outcome": permit.ACCEPTED}
        with (
            TemporaryDirectory() as temp,
            probe.synthetic_source(
                Path(temp), "127.0.0.1", "synthetic-token", review
            ) as server,
        ):
            tls = ssl.create_default_context(cafile=str(Path(temp) / "ca.pem"))
            requested = review["applicationId"]
            negative = next(key for key in server.applications if key != requested)
            for application, token, code, outcome in (
                (requested, "other", 401, None),
                (str(uuid4()), "synthetic-token", 404, None),
                (requested, "synthetic-token", 200, permit.ACCEPTED),
                (negative, "synthetic-token", 200, permit.REJECTED),
            ):
                with closing(
                    HTTPSConnection(*server.server_address, context=tls, timeout=2)
                ) as client:
                    client.request(
                        "GET",
                        "/permits/" + application,
                        headers={"Authorization": "Bearer " + token},
                    )
                    response = client.getresponse()
                    self.assertEqual(response.status, code)
                    if code == 200:
                        record = json.loads(response.read())["record"]
                        self.assertEqual(
                            record,
                            {
                                "record_id": application,
                                "outcome": outcome,
                                "notes": permit.PRIVATE,
                            },
                        )

    def test_requested_image_journey_requires_three_verified_answers(self):
        import production_image as trial

        answers = [probe.REQUIREMENT, permit.REQUIREMENT, permit.REQUIREMENT]
        trial.check_verified(answers, True)
        trial.check_verified(answers[:1], False)
        for incomplete in (answers[:1], answers[:2], answers[::-1], None):
            with self.assertRaises(RuntimeError):
                trial.check_verified(incomplete, True)

    def test_minimized_release_audit_binds_each_answer_and_operation(self):
        denial = {
            "schema": "registry.evidence.audit.authorization-refusal/v2",
            "record": {
                "phase": "denial",
                "decision": "not-authorized",
                "assuranceProfile": "production",
            },
        }
        events = [denial, denial]
        answers = []
        for i, (requirement, concept) in enumerate(
            (
                (probe.REQUIREMENT, probe.CONCEPT),
                (permit.REQUIREMENT, permit.CONCEPT),
                (permit.REQUIREMENT, permit.CONCEPT),
            )
        ):
            op = f"op-{i}"
            evidence = f"assertion-{i}"
            answers.append((requirement, concept, evidence, "test-key"))
            access = {
                "schema": "registry.evidence.audit/v3",
                "correlation": op,
                "record": {
                    "phase": "access-attempt",
                    "decision": "authorized",
                    "assuranceProfile": "production",
                    "requirement": requirement,
                    "operation": op,
                },
            }
            release = access | {
                "record": access["record"]
                | {
                    "phase": "disclosure-release",
                    "decision": "released",
                    "signingKeyId": "test-key",
                    "evidenceId": evidence,
                    "disclosedConcepts": [concept],
                }
            }
            events.extend((access, release))

        def verify(rows):
            raw = "\n".join(map(json.dumps, rows))
            probe.check_audit(raw, ["private-canary"], answers)

        verify(events)
        for change in (
            {"disclosedConcepts": [permit.CONCEPT, "other"]},
            {"evidenceId": "assertion-1"},
            {"requirement": probe.REQUIREMENT},
            {"operation": "op-1"},
            {"extra": "private-canary"},
        ):
            bad = deepcopy(events)
            bad[-1]["record"].update(change)
            with self.assertRaises(RuntimeError):
                verify(bad)
        repeated = json.loads(json.dumps(events).replace("op-2", "op-1"))
        with self.assertRaises(RuntimeError):
            verify(repeated)
