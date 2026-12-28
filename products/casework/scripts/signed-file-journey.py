#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise signed report bundles against the real HTTP owners.

Run with Python and PyYAML. Uses the same program and disposable service
settings as report-file-journey.py. The installed policy alone changes.
"""
from __future__ import annotations

import hashlib
import http.client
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
base.PEOPLE["signer"] = base.PEOPLE["officer"]


class SignedJourney(base.Journey):
    def configure(self):
        super().configure()
        path = self.work / "casework/project/casework.yaml"
        project = yaml.safe_load(path.read_text())
        policy = project["reviewPolicies"]["certify-seed-lots"]
        policy["stages"][0].update(requiredApprovals=2, excludeInitiator=True)
        policy["outcomes"]["certified"]["resultRequired"] = True
        policy["outcomes"]["correct"] = dict(label="Correct", settlement="changes-requested",
                                               reasonRequired=True, publicReason="required")
        marker = {"x-registry-file": dict(mediaTypes=["application/pdf"], maximumBytes=1048576)}
        policy["resultSchema"] = dict(type="object", additionalProperties=False,
            required=["lot", "authorization", "report"],
            properties=dict(lot=dict(type="string", minLength=1, maxLength=64),
                            authorization=dict(type="integer", minimum=1, maximum=99),
                            report=dict(type="array", minItems=1, maxItems=3, items=marker),
                            appendix=marker))
        project["trustedProducers"]["requester"].update(
            trustedInitiatorIssuer=self.issuer, trustedInitiatorPrincipalClaim="sub")
        path.write_text(yaml.safe_dump(json.loads(json.dumps(project)), sort_keys=False))

    def staff(self):
        people = lambda *names: [{"issuer": self.issuer, "subject": name} for name in names]
        self.as_("administrator", "POST", "/v1/directory/bootstrap", {
            "teamId": "certification-team", "queueId": "certification",
            "staff": people("officer", "signer"), "supervisors": people("lead"),
        }, revision=0).expect(200)

    def upload(self, path, field, index, content, *, competing=False):
        slot = {"registry-review-file-field": field, "registry-review-file-index": str(index)}
        send = dict(slot, **{"content-type": "application/pdf", "registry-content-digest": base.sha256(content)})

        def put():
            return self.as_("officer", "PUT", path + "/file", content, headers=send)

        reply = put()
        if competing and reply.status == 409:
            reply.expect(409, "review.file-not-attached")
            return None
        version = reply.expect(200).json()["file"]
        assert put().expect(200).json()["file"] == version
        assert version["digest"] == base.sha256(content) and version["byteSize"] == len(content)

        def ready():
            stored = self.as_("officer", "GET", path + "/file", headers=slot).expect(200).json()
            assert stored["file"] == version
            return stored["status"] == "ready"
        base.eventually("file verification", ready)
        return version

    def sign(self, who, task, decision, *, refusal=False, lose_reply=False):
        revision = self.as_(who, "GET", task).expect(200).json()["revision"]
        path = task + "/decisions"
        key = str(uuid.uuid4())
        body = {"decision": decision}
        if lose_reply:
            scope, kind = base.PEOPLE[who]
            token = base.mint(self.key, self.issuer, who, base.CASEWORK_AUDIENCE, scope, kind)
            connection = http.client.HTTPConnection(self.casework_origin.removeprefix("http://"), timeout=15)
            try:
                connection.request("POST", path, json.dumps(body).encode(), headers={
                    "authorization": "Bearer " + token, "if-match": f'"{revision}"',
                    "content-type": "application/json", "idempotency-key": key,
                })
                # The sender loses the response without reading the server's status.
            finally:
                connection.close()
        def send():
            return self.as_(who, "POST", path, body, revision=revision, headers={"idempotency-key": key})
        if refusal:
            refused = send()
            assert refused.status in (400, 409), refused.status
            assert refused.json()["code"] in ("request.invalid", "review.file-not-attached")
            base.step("refused mismatched signature with " + refused.json()["code"])
        else:
            send().expect(204)
            send().expect(204)

    def walk(self):
        policy = self.as_("requester", "GET", "/v1/review-policies/certify-seed-lots").expect(200).json()["identity"]
        initial = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

        def create(revision, *, expected=201, key=None, display="LOT-7"):
            subject = {"source":"seed-certification", "type":"seed-lot", "id":"LOT-7",
                       "version":str(revision), "digest":base.sha256(f"lot-{revision}".encode())}
            response = self.as_("requester", "POST", "/v1/review-requests", {
                "policy": policy, "subject": subject, "requesterReference": f"bundle-{revision}",
                "initiator":{"issuer": self.issuer, "principalClaim":"sub", "subject":"originator"},
                "firstSubmittedAt": initial, "work":{"procedure":"certification","step":"decide","round":1},
                "context":{"mode":"submitted", "snapshot":{"lot":display}},
            }, headers={"idempotency-key":key or str(uuid.uuid4())})
            return response.expect(expected).json()

        def tasks(request, who="officer"):
            queue = self.as_(who, "GET", "/v1/review-tasks?queue=certification&limit=100").expect(200).json()
            return [item for item in queue["items"] if item["requestId"] == request]

        def claim(who, task):
            path = "/v1/review-tasks/" + task["taskId"]
            self.as_(who, "POST", path + "/claim", revision=task["revision"]).expect(200)
            return path

        base.step("admit a filing and refuse a delayed predecessor without closing either task")
        first_key = str(uuid.uuid4())
        first = create(10, key=first_key)
        request = first["requestId"]
        create(9, expected=409)
        assert len(tasks(request)) == 2
        a = claim("officer", tasks(request)[0])
        self.sign("officer", a, dict(type="changes-requested", outcome="correct",
                                     reason="Internal correction detail", publicReason="Update the filing"))
        original = self.as_("requester", "GET", f"/v1/review-requests/{request}/result").expect(200).json()
        assert original["status"] == "changes-requested" and original["publicReason"] == "Update the filing"
        assert "reason" not in original

        base.step("admit a corrected filing while recovering the original exact acceptance")
        accepted = create(11)
        assert create(10, key=first_key, expected=200) == first
        request = accepted["requestId"]
        outcome = f"/v1/review-requests/{request}/result"
        open_tasks = tasks(request)
        assert len(open_tasks) == 2
        a = claim("officer", open_tasks[0])
        b_id = open_tasks[1]["taskId"]
        b = "/v1/review-tasks/" + b_id

        base.step("replace one file and sign two report pages and an appendix")
        obsolete = self.upload(a, "report", 0, base.CORRECTED)
        page = self.upload(a, "report", 0, base.REPORT)
        base.step("upload and retry independent report and appendix slots concurrently")
        items = [("report", 1, base.CORRECTED), ("appendix", 0, base.REPORT)]
        with ThreadPoolExecutor(max_workers=2) as uploads:
            pending = [uploads.submit(self.upload, a, *item, competing=True) for item in items]
            attached = [attempt.result() for attempt in pending]
        # The owner serializes changes to a task. If the other slot
        # advanced that history, reconcile the unused slot just once.
        assert attached.count(None) <= 1
        for position, (field, index, content) in enumerate(items):
            if attached[position] is not None:
                continue
            held = self.as_("officer", "GET", a).expect(200).json()
            assert held["heldByCaller"] and held["requestId"] == request
            slot = {"registry-review-file-field": field, "registry-review-file-index": str(index)}
            self.as_("officer", "GET", a + "/file", headers=slot).expect(404, "request.not-found")
            base.step("confirmed an empty slot on the same held task and retried its unchanged upload")
            attached[position] = self.upload(a, field, index, content)
        second, appendix = attached
        assert len({file["versionId"] for file in (obsolete, page, second, appendix)}) == 4
        form = dict(lot="LOT-7", authorization=42, report=[page, second], appendix=appendix)
        approval = dict(type="approve-form", outcome="certified", result=form)
        for invalid in ([obsolete, second], [second, page], [page, page], [appendix, second]):
            self.sign("officer", a, dict(approval, result=dict(form, report=invalid)), refusal=True)
        self.sign("officer", a, approval, lose_reply=True)
        self.as_("requester", "GET", outcome).expect(202)
        self.as_("requester", "GET", outcome + "/file").expect(404)
        select = lambda file: {"registry-review-file-version": file["versionId"]}
        self.as_("signer", "GET", b + "/file/content", headers=select(page)).expect(404)
        pending = self.as_("signer", "GET", b + "/context")
        assert pending.status == 404 or "signedForm" not in pending.expect(200).json()

        base.step("restart both owners and release only the exact signed form to the second holder")
        self.casework.kill()
        self.documents.kill()
        self.documents.start()
        self.casework.start()
        claim("signer", next(t for t in tasks(request,"signer") if t["taskId"] == b_id))
        candidate = self.as_("signer", "GET", b + "/context").expect(200).json()
        assert candidate["signedForm"] == {"outcome": "certified", "result": form}
        kept = [(page,base.REPORT), (second,base.CORRECTED), (appendix,base.REPORT)]
        for file, content in kept:
            assert self.as_("signer", "GET", b + "/file/content", headers=select(file)).expect(200).body == content
        self.as_("signer", "GET", b + "/file/content", headers=select(obsolete)).expect(404)
        self.sign("signer", b, dict(approval,result=dict(form,authorization=43)), refusal=True)
        self.sign("signer", b, dict(approval,result=dict(form,report=[second,page])), refusal=True)
        self.as_("requester", "GET", outcome).expect(202)
        self.sign("signer", b, approval, lose_reply=True)
        self.as_("signer", "GET", b + "/file/content", headers=select(page)).expect(404)
        result = self.as_("requester", "GET", outcome).expect(200).json()
        assert all(result[field] == accepted[field] for field in ("policy","subject","requestId","submissionDigest"))
        assert result["status"] == "approved" and result["outcome"] == "certified"
        assert result["result"] == form
        self.as_("requester", "GET", outcome + "/file").expect(404)
        self.as_("requester", "GET", outcome + "/file", headers=select(obsolete)).expect(404)
        for file, content in kept:
            assert self.as_("requester", "GET", outcome + "/file", headers=select(file)).expect(200).body == content
            self.as_("signer", "GET", outcome + "/file", headers=select(file)).expect(403)
        base.step("verify custody at the document owner and check the audit boundaries")
        service = base.mint(self.key, self.issuer, base.SERVICE, base.DOCUMENTS_AUDIENCE, "documents:custody", "service")
        def direct(file):
            url = f"{self.documents_origin}/v1/documents/{file['documentId']}/versions/{file['versionId']}/content"
            return base.call(url, service)
        def status(file):
            url = f"{self.documents_origin}/v1/documents/{file['documentId']}"
            version = base.call(url, service).expect(200).json()["version"]
            assert version["id"] == file["versionId"]
            return version["status"]
        base.eventually("obsolete version relinquished", lambda: self.waiting_removals() == 0)
        # Document Store retains the bytes for its configured 24 hours.
        # Release ends immediately and the custodian sees pending erasure.
        assert status(obsolete) == "erasure-pending"
        base.step("confirmed immediate withdrawal and owner-recorded pending erasure")
        direct(obsolete).expect(409)
        for file, content in kept:
            assert status(file) == "ready"
            assert direct(file).expect(200).body == content
        journal = self.casework_audit.read_text()
        logs = journal + self.casework.log.read_text() + self.documents.log.read_text()
        for private in ("synthetic seed test", base.sha256(base.REPORT), page["documentId"],
                        "Internal correction detail", "eyJ"):
            assert private not in logs
        releases = [json.loads(line)["record"] for line in journal.splitlines()]
        assert sum(r.get("event") == "casework.review-file-opened" and "documentPseudonym" in r
                   for r in releases) == len(kept)*2
        self.after_settlement(outcome, obsolete, [file for file, _ in kept], status, direct)

    def after_settlement(self, outcome, obsolete, retained, status, direct):
        """Optional checks before tearing down the isolated custodians."""


def main():
    os.umask(0o077)
    binaries = base.programs()
    def binary_digests():
        digests = {}
        for name, path in binaries.items():
            with path.open("rb") as binary:
                digests[name] = hashlib.file_digest(binary, "sha256").hexdigest()
        return digests
    digests = binary_digests()
    with tempfile.TemporaryDirectory(prefix="casework-signed-file-") as directory:
        journey = SignedJourney(Path(directory).resolve())
        try:
            base.step("starting isolated PostgreSQL, S3 and separately installed services")
            journey.infrastructure()
            journey.configure()
            journey.install(binaries)
            journey.staff()
            journey.walk()
        finally:
            journey.close()
    assert digests == binary_digests()
    print(json.dumps({"signedForms": "passed", "sha256":digests},sort_keys=True))
    base.step("passed")


if __name__ == "__main__":
    main()
