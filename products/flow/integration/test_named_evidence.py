# SPDX-License-Identifier: Apache-2.0
"""Verify two independently answered tasks against the installed Casework owner."""

import os
import subprocess
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path

import human_runs as office
import licensing
import services
from delivery import digest
from permit_expiry import check_expiry
from projects import PRODUCTS, read, write
from receiver import wait_for

BIN = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))
PROOF = ("requestId", "resultId", "submissionDigest")
FIELDS = {"filing": "firstFinding", "visit": "finding"}


def short_deadline_candidate(root):
    """Keep the original deadlines and permit one extra visit interval for a real expiry."""
    owners = root / "owners"
    licensing.project(owners, "renewal-visits", None, BIN)
    path = owners / "casework/casework.yaml"
    model = read(path)
    policy = model["reviewPolicies"]["licence_renewal"]
    policy["requiredAnswers"]["visit"]["expiresAfterSeconds"].append(1)
    write(path, model)
    path = owners / "breg/registry.yaml"
    registry = read(path)
    approval = registry["actions"]["renew_licence"]["commitGuards"]["approval"]
    approval["policy"] = licensing.policies(owners, BIN)["licence_renewal"]
    write(path, registry)


class NamedEvidence(unittest.TestCase):
    def test_native_omissions(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            licensing.findings_office(root, BIN, repeated=True)
            licensing.policies(root, BIN)
            path = root / "casework/casework.yaml"
            source = read(path)
            for role, field in FIELDS.items():
                for missing in ("timer", "display"):
                    with self.subTest(role=role, missing=missing):
                        model = deepcopy(source)
                        policy = model["reviewPolicies"]["licence_renewal"]
                        if missing == "timer":
                            del policy["requiredAnswers"][role]["expiresAfterSeconds"]
                            reason = "invalid-required-answer"
                        else:
                            display = policy["displaySchema"]
                            display["required"].remove(field)
                            del display["properties"][field]
                            reason = "unavailable-required-answer"
                        write(path, model)
                        result = subprocess.run([BIN / "caseworkctl", "check", root / "casework",
                                                 "--format", "json"], capture_output=True,
                                                timeout=60, check=False)
                        self.assertNotEqual(result.returncode, 0)
                        code = "casework.review-policy." + reason
                        self.assertTrue(code.encode() in result.stdout + result.stderr, code)
                        print("caseworkctl refused", role, missing, code, flush=True)

    @unittest.skipUnless(os.environ.get("FLOW_PG_BIN"), "requires disposable PostgreSQL")
    def test_timed_shared_policy(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            short_deadline_candidate(root)
            pg = Path(os.environ["FLOW_PG_BIN"])
            with services.launch("renewal-visits", BIN, pg, candidate=root) as service:
                office.staff_office(service)
                self.exercise(service)

    def exercise(self, service):
        policies = licensing.policies(service.source, BIN)
        subject = dict(source="licensing", type="licence", id="R-100", version="2",
                       digest=digest(b"synthetic licence revision 2"))
        initiator = dict(issuer=office.ISSUER, principalClaim="sub", subject="licensing-clerk")
        question = dict(registrationNumber="R-100")
        display = dict(question, currentExpiry="2027-01-31", newExpiry="2028-01-31",
                       firstFinding="blocked", finding="clear", inspectedOn="2027-01-10", route="hold")

        def submission(policy, step, number, snapshot):
            return dict(policy=policies[policy], subject=subject, initiator=initiator,
                        work=dict(procedure="renewal_visits", step=step, round=number),
                        firstSubmittedAt="2026-04-04T00:00:00Z", requesterReference=f"{step}-{number}",
                        context=dict(mode="submitted", snapshot=snapshot))

        def create(body, *, seconds=None, expected=(201,)):
            path = "/v1/review-requests"
            key = body["requesterReference"]
            if seconds is not None:
                path += "/timed"
                body = dict(request=body, expiresAfterSeconds=seconds)
            return service.request("casework", path, office.WORKER, method="POST",
                                   key=key, body=body, expected=expected)[1]

        def answer(step, number, seconds):
            request = submission("site_visit", step, number, question)
            receipt = create(request, seconds=seconds)
            if seconds == 1:
                start = datetime.fromisoformat(receipt["createdAt"])
                interval = datetime.fromisoformat(receipt["dueAt"]) - start
                self.assertEqual(interval, timedelta(seconds=1))
                path = "/v1/review-requests/" + receipt["accepted"]["requestId"] + "/expire"

                def expired():
                    status, result, _ = service.request("casework", path, office.WORKER, method="POST",
                                                        body=receipt, expected=(200, 202))
                    return result if status == 200 else None

                result = wait_for(expired)
                check_expiry(receipt, result)
            else:
                facts = dict(inspectedOn=display["inspectedOn"],
                             finding=display["firstFinding" if step == "verify" else "finding"])
                decision = dict(type="answer", outcome="inspected", result=facts)
                result = office.decide(service, policies["site_visit"], question, decision, seconds=seconds)
                accepted = receipt["accepted"] if seconds else receipt
                self.assertEqual(accepted["requestId"], result["requestId"])
                self.assertEqual(result["status"], "answered")
            return {field: result[field] for field in PROOF}

        def approval(first, second):
            for field in PROOF:
                self.assertNotEqual(first[field], second[field])
            snapshot = dict(answers=dict(filing=first, visit=second), display=display)
            return submission("licence_renewal", "decide", 1, snapshot)

        def refused(label, request):
            result = create(dict(request, requesterReference="reject-" + label), expected=(400,))
            self.assertEqual(result["code"], "request.invalid")
            queue = service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]
            self.assertFalse(queue["items"])
            print("Casework refused", label, result["code"], "queued=0", flush=True)

        filing_seconds = licensing.DEADLINES["filing"]
        visit_seconds = licensing.DEADLINES["visit"]
        first = answer("verify", 1, filing_seconds)
        refused("unrelated-task", approval(first, answer("survey", 1, visit_seconds)))
        refused("untimed-visit", approval(first, answer("inspect", 1, None)))
        refused("visit-duration", approval(first, answer("inspect", 2, filing_seconds)))
        refused("expired", approval(first, answer("inspect", 3, 1)))
        previous = answer("inspect", 4, visit_seconds)
        second = answer("inspect", 5, visit_seconds)
        refused("earlier-visit-round", approval(first, previous))
        refused("untimed-filing", approval(answer("verify", 2, None), second))
        refused("filing-duration", approval(answer("verify", 3, visit_seconds), second))
        current = answer("verify", 4, filing_seconds)
        refused("earlier-filing-round", approval(first, second))
        valid = approval(current, second)
        refused("initiator", dict(valid, initiator=dict(initiator, subject="licensing-inspector")))
        refused("subject", dict(valid, subject=dict(subject, version="3")))
        refused("original-instant", dict(valid, firstSubmittedAt="2026-04-04T00:00:01Z"))
        for role, field in FIELDS.items():
            no_proof = deepcopy(valid)
            del no_proof["context"]["snapshot"]["answers"][role]
            refused("missing-" + role, no_proof)
            no_display = deepcopy(valid)
            del no_display["context"]["snapshot"]["display"][field]
            refused("missing-" + field, no_display)
            changed = deepcopy(valid)
            changed["context"]["snapshot"]["display"][field] = (
                "blocked" if display[field] == "clear" else "clear")
            refused("changed-" + field, changed)

        accepted = create(valid)
        result = office.decide(service, policies["licence_renewal"], display,
                               dict(type="approve", outcome="renew"), people=("staff", "relief"))
        self.assertEqual(result["status"], "approved")
        self.assertEqual(result["requestId"], accepted["requestId"])
        print("Casework approved two distinct timed site_visit answers with two reviewers", flush=True)
