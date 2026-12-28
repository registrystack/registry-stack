#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise supplementary questions and a material correction under real owners.

Run with Python and PyYAML. Uses the same four binaries, synthetic identities
and disposable PostgreSQL and S3 setup as report-file-journey.py.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

SPEC = importlib.util.spec_from_file_location("file_journey", Path(__file__).with_name("report-file-journey.py"))
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
base.PEOPLE.update(applicant=("casework:reply", "human"), stranger=("casework:reply", "human"))


class OfficeJourney(base.Journey):
    def configure(self, ctl):
        super().configure()
        path = self.work / "casework/project/casework.yaml"
        project = yaml.safe_load(path.read_text())
        project["accessProfiles"]["initiator"] = dict(
            actsAs="requester", principalClaim="sub", requiredScopes=["casework:reply"])
        project["trustedProducers"]["requester"].update(
            trustedInitiatorIssuer=self.issuer, trustedInitiatorPrincipalClaim="sub", initiatorProfile="initiator")
        policy = project["reviewPolicies"]["certify-seed-lots"]
        policy["stages"][0]["excludeInitiator"] = True
        policy["displaySchema"]["x-registry-office"] = dict(
            procedure="certification", step="decide", corrections=True,
            questions=dict(
                comment=dict(stage="decide", prompt="Any additional detail?", optional=True,
                             input=dict(type="text", maximumLength=120)),
                signatory=dict(stage="decide", prompt="Which office should we contact?",
                               input=dict(type="text", maximumLength=80)),
                extra=dict(stage="decide", prompt="Do you want to add the optional cover page?", optional=True,
                           input=dict(type="file", mediaTypes=["application/pdf"], maximumBytes=1048576)),
                note=dict(stage="decide", prompt="Attach the laboratory note.",
                          input=dict(type="file", mediaTypes=["application/pdf"], maximumBytes=1048576))))
        # Exercise an existing whole-policy evidence consumer as well. In
        # this installation an earlier answer can acquire a successor even
        # if the office making the decision never receives a notification.
        laboratory = project["reviewPolicies"]["seed-tests"]
        laboratory["stages"][0]["excludeInitiator"] = True
        field = dict(type="string", maxLength=64)
        laboratory["displaySchema"] = dict(type="object", additionalProperties=False,
            required=["lot"], properties=dict(lot=field))
        laboratory["displaySchema"]["x-registry-office"] = dict(
            procedure="certification", step="inspect", corrections=True, questions=dict(
                clarification=dict(stage="test", prompt="Any further details for the laboratory?", optional=True,
                                   input=dict(type="text", maximumLength=120))))
        laboratory["resultSchema"] = dict(type="object", additionalProperties=False,
            required=["finding"], properties=dict(finding=field))
        guard = json.loads(json.dumps(policy))
        guard["displaySchema"] = dict(type="object", additionalProperties=False,
            required=["lot", "finding"], properties=dict(lot=field, finding=field))
        project["reviewPolicies"]["guarded-certification"] = guard
        project["trustedProducers"]["requester"]["reviewPolicies"].append("guarded-certification")

        def write_project():
            path.write_text(yaml.safe_dump(json.loads(json.dumps(project)), sort_keys=False))

        write_project()
        report = json.loads(base.run(ctl, "check", path.parent, "--format", "json"))
        pin = next(item for item in report["policyBindings"] if item["id"] == "seed-tests")
        guard["requiredAnswers"] = {"seed-tests": dict(digest=pin["digest"], version=pin["version"],
                                                     outcome="tested", expiresAfterSeconds=[3600])}
        write_project()

    def walk(self):
        policy = self.as_("requester", "GET", "/v1/review-policies/certify-seed-lots").expect(200).json()["identity"]
        initial = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

        def submission(version, round_number):
            return {
                "policy": policy, "requesterReference": f"filing-{round_number}",
                "initiator": {"issuer": self.issuer, "principalClaim": "sub", "subject": "applicant"},
                "firstSubmittedAt": initial,
                "work": {"procedure": "certification", "step": "decide", "round": round_number},
                "subject": {"source": "seed-certification", "type": "seed-lot", "id": "LOT",
                            "version": str(version), "digest": base.sha256(f"version-{version}".encode())},
                "context": {"mode": "submitted", "snapshot": {"lot": f"LOT-{version}"}},
            }

        def assignments():
            return self.as_("officer", "GET", "/v1/review-tasks?queue=certification&limit=100").expect(200).json()["items"]

        def claim(request):
            items = assignments()
            assert len(items) == 1 and items[0]["requestId"] == request
            task = "/v1/review-tasks/" + items[0]["taskId"]
            self.as_("officer", "POST", task + "/claim", revision=items[0]["revision"]).expect(200)
            return task

        def approve(task):
            revision = self.as_("officer", "GET", task).expect(200).json()["revision"]
            return self.as_("officer", "POST", task + "/decisions",
                            {"decision": dict(type="approve", outcome="certified")}, revision=revision)

        base.step("create timed review and claim its only assignment")
        timed = {"request": submission(1, 1), "expiresAfterSeconds": 3600}
        accepted = self.as_("requester", "POST", "/v1/review-requests/timed", timed).expect(201).json()
        request = accepted["accepted"]["requestId"]
        task = claim(request)
        source = f"/v1/review-requests/{request}"
        receipt = self.as_("requester", "GET", source + "/acceptance").expect(200).json()
        assert receipt["dueAt"] == accepted["dueAt"]
        staff = task + "/follow-ups"
        applicant = source + "/follow-ups"

        def ask(question):
            revision = self.as_("officer", "GET", task).expect(200).json()["revision"]
            key = {"idempotency-key": str(uuid.uuid4())}

            def send():
                return self.as_("officer", "POST", staff, {"question": question}, revision, key).expect(200).json()
            prompt = send()
            assert send() == prompt
            page = self.as_("applicant", "GET", applicant).expect(200).json()
            assert prompt in page["items"] and "LOT-1" not in json.dumps(page)
            assert prompt["requestId"] == request and prompt["question"] == question
            return "/" + prompt["followupId"]

        base.step("decline an optional prompt and answer a required question under the original identity")
        comment = ask("comment")
        for who in ("stranger", "requester", "officer"):
            assert self.as_(who, "GET", applicant).status in (403, 404)
            assert self.as_(who, "POST", applicant + comment + "/reply", dict(type="decline")).status in (403, 404)
        self.as_("applicant", "POST", applicant + comment + "/reply", dict(type="decline", lot="LOT-2")).expect(422)
        self.as_("applicant", "POST", applicant + comment + "/reply", dict(type="decline")).expect(200)
        contact = applicant + ask("signatory") + "/reply"
        self.as_("applicant", "POST", contact, dict(type="decline")).expect(400)
        assert approve(task).status in (400, 409)
        self.as_("applicant", "POST", contact, dict(type="text", text="Private laboratory desk")).expect(200)

        base.step("withdraw an unoffered file by declining that optional question")
        extra = ask("extra")
        headers = {"content-type": "application/pdf", "registry-content-digest": base.sha256(base.REPORT)}
        draft = self.as_("applicant", "PUT", applicant + extra + "/file", base.REPORT,
                         headers=headers).expect(200).json()["file"]
        self.as_("applicant", "POST", applicant + extra + "/reply", dict(type="decline")).expect(200)
        base.eventually("declined draft removal", lambda: self.waiting_removals() == 0)
        service = base.mint(self.key, self.issuer, base.SERVICE, base.DOCUMENTS_AUDIENCE, "documents:custody", "service")
        state = base.call(f"{self.documents_origin}/v1/documents/{draft['documentId']}", service).expect(200).json()
        assert state["version"]["id"] == draft["versionId"]
        assert state["version"]["status"] == "erasure-pending", state["version"]["status"]

        base.step("replace a private draft, refuse stale bytes and check the exact accepted version")
        note = ask("note")
        upload, read = applicant + note + "/file", staff + note + "/file"
        reply = applicant + note + "/reply"

        def put(content):
            headers = {"content-type": "application/pdf", "registry-content-digest": base.sha256(content)}
            return self.as_("applicant", "PUT", upload, content, headers=headers).expect(200).json()["file"]
        old = put(base.REPORT)
        file = put(base.CORRECTED)
        assert file != old and put(base.CORRECTED) == file
        select = {"registry-review-file-version": file["versionId"]}
        self.as_("officer", "GET", read, headers=select).expect(404)
        assert self.as_("applicant", "POST", reply, dict(type="file", file=old)).status in (400, 404, 409)
        key = {"idempotency-key": str(uuid.uuid4())}

        def submit():
            response = self.as_("applicant", "POST", reply, dict(type="file", file=file), headers=key)
            if response.status == 409 and "not-ready" in response.json()["code"]:
                return None
            return response.expect(200).json()
        offered = base.eventually("verification at the document owner", submit)
        self.casework.kill()
        self.documents.kill()
        self.documents.start()
        self.casework.start()
        assert submit() == offered
        assert offered in self.as_("officer", "GET", staff).expect(200).json()["items"]
        assert self.as_("officer", "GET", read, headers=select).expect(200).body == base.CORRECTED
        assert self.as_("lead", "GET", read, headers=select).status in (403, 404)
        assert self.as_("requester", "GET", source + "/acceptance").expect(200).json() == receipt
        assert [item["taskId"] for item in assignments()] == [task.split("/")[-1]]
        snapshot = self.as_("officer", "GET", task + "/context").expect(200).json()["context"]["snapshot"]
        assert snapshot == {"lot": "LOT-1"}
        approve(task).expect(204)
        self.as_("officer", "GET", read, headers=select).expect(404)
        self.as_("applicant", "GET", applicant).expect(404)
        result = self.as_("requester", "GET", source + "/result").expect(200).json()
        assert result["status"] == "approved" and "Private laboratory desk" not in json.dumps(result)
        self.as_("requester", "GET", source + "/result/file", headers=select).expect(404)
        base.eventually("supplement removal", lambda: self.waiting_removals() == 0)
        service = base.mint(self.key, self.issuer, base.SERVICE, base.DOCUMENTS_AUDIENCE, "documents:custody", "service")
        for version in (old, file):
            status = base.call(f"{self.documents_origin}/v1/documents/{version['documentId']}", service).expect(200).json()
            assert status["version"]["id"] == version["versionId"]
            assert status["version"]["status"] == "erasure-pending"
        base.step("verified release and pending erasure of both versions at the document owner")

        base.step("race two authorized material corrections and recover exactly one after restart")
        previous = {key: result[key] for key in ("resultId", "submissionDigest")}
        target = source + "/successors"

        def correct(version):
            body = {"previous": previous, "request": submission(version, 2), "expiresAfterSeconds": 3600}
            return self.as_("requester", "POST", target, body)
        with ThreadPoolExecutor(max_workers=2) as pool:
            versions = (2, 3)
            candidates = dict(zip(versions, pool.map(correct, versions), strict=True))
        assert sorted(value.status for value in candidates.values()) == [201, 409]
        winner = next(key for key, value in candidates.items() if value.status == 201)
        accepted = candidates[winner].json()
        assert accepted["previous"] == dict(previous, requestId=request)
        self.casework.kill()
        self.casework.start()
        assert correct(winner).expect(200).json() == accepted
        correct(4).expect(409)
        self.as_("requester", "POST", "/v1/review-requests/timed",
                 {"request": submission(winner, 2), "expiresAfterSeconds": 3600}).expect(409)
        successor = accepted["accepted"]["requestId"]
        assert successor != request
        held = claim(successor)
        approve(held).expect(204)
        revised = self.as_("requester", "GET", f"/v1/review-requests/{successor}/result").expect(200).json()
        assert revised["status"] == "approved" and revised["subject"] == submission(winner, 2)["subject"]
        assert self.as_("requester", "GET", source + "/result").expect(200).json() == result
        base.step("check a waiting signature after a correction with no notification")
        pins = {}
        for name in ("seed-tests", "guarded-certification"):
            pins[name] = self.as_("requester", "GET", "/v1/review-policies/" + name).expect(200).json()["identity"]

        def inspect(version):
            body = submission(version, version)
            body["policy"] = pins["seed-tests"]
            body["subject"]["id"] = "ADVICE"
            body["work"]["step"] = "inspect"
            return body

        def prior_result(request_id):
            outcome = self.as_("requester", "GET", f"/v1/review-requests/{request_id}/result").expect(200).json()
            assert outcome["status"] == "answered"
            return outcome

        def answer(request_id, finding):
            tasks = self.as_("analyst", "GET", "/v1/review-tasks?queue=laboratory&limit=100").expect(200).json()["items"]
            task = next(item for item in tasks if item["requestId"] == request_id)
            path = "/v1/review-tasks/" + task["taskId"]
            held = self.as_("analyst", "POST", path + "/claim", revision=task["revision"]).expect(200).json()
            asked = self.as_("analyst", "POST", path + "/follow-ups",
                             dict(question="clarification"), revision=held["revision"]).expect(200).json()
            self.as_("applicant", "POST", f"/v1/review-requests/{request_id}/follow-ups/{asked['followupId']}/reply",
                     dict(type="decline")).expect(200)
            after = self.as_("analyst", "GET", path).expect(200).json()
            assert after["taskId"] == held["taskId"] and after["deadlineAt"] == held["deadlineAt"]
            self.as_("analyst", "POST", path + "/decisions",
                     {"decision": dict(type="answer", outcome="tested", result=dict(finding=finding))},
                     revision=after["revision"]).expect(204)
            result = prior_result(request_id)
            assert result["result"] == {"finding": finding}
            base.step("kept the finding and its assignment after the applicant declined a question")
            return result

        def depend(outcome, version):
            body = inspect(version)
            body["policy"] = pins["guarded-certification"]
            body["work"]["step"] = "authorize"
            evidence = {key: outcome[key] for key in ("requestId", "resultId", "submissionDigest")}
            snapshot = body["context"]["snapshot"]
            body["context"]["snapshot"] = {
                "display": dict(snapshot, finding=outcome["result"]["finding"]), "answers": {"seed-tests": evidence}}
            return self.as_("requester", "POST", "/v1/review-requests", body)

        earlier = self.as_("requester", "POST", "/v1/review-requests/timed",
                           dict(request=inspect(1), expiresAfterSeconds=3600)).expect(201).json()["accepted"]["requestId"]
        proof = answer(earlier, "earlier")
        waiting = depend(proof, 1).expect(201).json()["requestId"]
        task = claim(waiting)
        revision = self.as_("officer", "GET", task).expect(200).json()["revision"]
        corrected = self.as_("requester", "POST", f"/v1/review-requests/{earlier}/successors", {
            "previous": {key: proof[key] for key in ("resultId", "submissionDigest")},
            "request": inspect(2), "expiresAfterSeconds": 3600,
        }).expect(201).json()["accepted"]["requestId"]
        self.casework.kill()
        self.casework.start()
        blocked = self.as_("officer", "POST", task + "/decisions",
                           {"decision": dict(type="approve", outcome="certified")}, revision=revision)
        assert blocked.expect(409).json()["code"] == "review.blocked"
        self.as_("requester", "GET", f"/v1/review-requests/{waiting}/result").expect(202)
        assert prior_result(earlier) == proof
        replacement = answer(corrected, "updated")
        current = depend(replacement, 2).expect(201).json()["requestId"]
        approve(claim(current)).expect(204)
        self.as_("requester", "GET", f"/v1/review-requests/{current}/result").expect(200)
        base.step("verified current evidence approves and stale answer remains historical")
        logs = self.casework_audit.read_text() + self.casework.log.read_text() + self.documents.log.read_text()
        for private in ("Private laboratory desk", file["documentId"], file["digest"], "eyJ"):
            assert private not in logs


def main():
    os.umask(0o077)
    binaries = base.programs()

    def digests():
        result = {}
        for name, path in binaries.items():
            with path.open("rb") as stream:
                result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        return result

    initial = digests()
    with tempfile.TemporaryDirectory(prefix="casework-office-exchange-") as directory:
        journey = OfficeJourney(Path(directory).resolve())
        try:
            base.step("starting isolated PostgreSQL, S3 and separately installed services")
            journey.infrastructure()
            journey.configure(binaries["caseworkctl"])
            journey.install(binaries)
            journey.staff()
            journey.walk()
        finally:
            journey.close()
    assert initial == digests()
    print(json.dumps({"officeExchange": "passed", "sha256": initial}, sort_keys=True))
    base.step("passed")


if __name__ == "__main__":
    main()
