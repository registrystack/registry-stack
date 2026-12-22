# SPDX-License-Identifier: Apache-2.0
"""Exercise the offline reviewed-notice handoff without real identifiers."""

from contextlib import closing
from copy import deepcopy
from http.client import HTTPSConnection
import ssl
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import uuid4
from xml.etree import ElementTree

import yaml

import production_permit as permit
import production_probe as probe

IMAGE = "sha256:" + "a" * 64


def example():
    return {
        "profile": "workflow",
        "posture": "production",
        "service_runtime": {
            "image_id": IMAGE,
            "products": ["breg", "casework", "coordinator", "messaging"],
        },
        "journey": {
            **{
                k: str(uuid4())
                for k in ("applicationId", "runId", "taskId", "resultId", "messageId")
            },
            "checks": [
                {"name": k}
                for k in (
                    "run-waits-for-review",
                    "retained-review-on-native",
                    "reviewer-approved-through-gateway",
                    "run-finished-notice-accepted",
                    "one-notice-delivered-to-the-address-on-record",
                    "confirmed-same-result-on-common",
                )
            ],
            "unrelated": "private-canary",
        },
    }


class PermitTest(TestCase):
    def test_project_uses_only_a_dedicated_grant_and_review_outcomes(self):
        example = probe.PROJECT.parents[2] / "coordinator/examples/reviewed-notice"
        workflow = yaml.safe_load((example / "workflow.yaml").read_text())["workflow"]
        # The diagram holds the routes. The bindings hold each ending's outcome.
        routes = {
            (flow.get("sourceRef"), flow.get("name")): flow.get("targetRef")
            for flow in ElementTree.parse(example / workflow["procedure"]).iterfind(
                ".//{http://www.omg.org/spec/BPMN/20100524/MODEL}sequenceFlow"
            )
        }
        self.assertEqual(routes["decide", "approved"], "read-for-notice")
        self.assertEqual(routes["read-for-notice", None], "verify-notice")
        self.assertEqual(routes["verify-notice", "send"], "notify")
        self.assertEqual(routes["notify", None], "notice-accepted")
        choices = [
            workflow["bindings"][name]["outcome"]
            for name in ("notice-accepted", routes["decide", "rejected"])
        ]
        with TemporaryDirectory() as temp:
            authority = yaml.safe_load(
                (probe.PROJECT / "dev-authority.yaml").read_text()
            )
            project = permit.stage_project(probe.PROJECT, Path(temp), authority)
            pack = project / "adapter-packs/synthetic-register"
            schema = json.loads((pack / "schemas/permit.json").read_text())
            self.assertEqual(schema["properties"]["outcome"]["enum"], choices)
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

    def test_only_the_application_and_terminal_outcome_cross_the_pipe(self):
        data = example()
        expected = {
            "applicationId": data["journey"]["applicationId"],
            "outcome": "notice-accepted",
        }
        self.assertEqual(permit.from_receipt(data, IMAGE), expected)
        checks = data["journey"]["checks"]
        checks[:] = [checks[i] for i in (0, 2, 3, 4)]
        self.assertEqual(permit.from_receipt(data, IMAGE), expected)

    def test_mismatched_partial_or_ambiguous_receipts_fail_without_values(self):
        base = example()
        checks = base["journey"]["checks"]
        for change in (
            {"posture": "development"},
            {"profile": "other"},
            {"service_runtime": base["service_runtime"] | {"image_id": "other"}},
            {"service_runtime": base["service_runtime"] | {"products": []}},
            *(
                {"journey": base["journey"] | patch}
                for patch in (
                    {"applicationId": "private-canary"},
                    {"resultId": None},
                    {"checks": checks[:-1]},
                    {"checks": checks[:2] + checks[3:]},
                    {"checks": checks[::-1]},
                    {"checks": checks + [{"name": "run-finished-review-rejected"}]},
                )
            ),
        ):
            with self.assertRaises(ValueError) as failure:
                permit.from_receipt(base | change, IMAGE)
            self.assertNotIn("private-canary", str(failure.exception))

    def test_lookup_requires_the_source_token_and_exact_application(self):
        review = permit.from_receipt(example(), IMAGE)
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
