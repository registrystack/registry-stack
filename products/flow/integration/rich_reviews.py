# SPDX-License-Identifier: Apache-2.0
"""Authenticated staff, producer and task-holder probes for an inspection."""
from io import BytesIO

import human_runs as office
from delivery import digest, reject_leaks
from human_runs import ReviewClient
from issuance_archive import report
from receiver import wait_for

VISIT = "2027-01-08"
NOTES = "Staff-only observations 9731"


def photo(index):
    """The JPEG fixtures are different images and have no customer content."""
    from PIL import Image

    output = BytesIO()
    image = Image.new("RGB", (48, 32), (20 + 17 * index, 127, 55))
    image.paste((50, 90, 150), (2, 2, 8 + 3 * index, 26))
    image.save(output, format="JPEG")
    return output.getvalue()


def slot_headers(field, index):
    return {"Registry-Review-File-Field": field, "Registry-Review-File-Index": str(index)}


def upload_headers(field, index, mime, content):
    return {"Content-Type": mime, "Registry-Content-Digest": digest(content), **slot_headers(field, index)}


def changed_digest(file):
    return dict(file, digest=digest(b"different document"))


def version(file):
    return {"Registry-Review-File-Version": file["versionId"]}


def confidential(answer, *, shown=False):
    private = ["submissionDigest", "answerReferences", "initiatorIssuer", "observations",
               "capacity", "photos", "inspectedOn", VISIT, NOTES]
    facts = answer.get("result", {})
    unselected = list(facts.get("photos", []))
    if not shown and "report" in facts:
        private.append('"report"')
        unselected.append(facts["report"])
    for item in unselected:
        private.extend(item[k] for k in ("digest", "versionId", "documentId"))
    return private


def pending(owners, person):
    return owners.request("casework", "/v1/review-tasks?queue=licensing", person)[1]["items"]


def claim(owners, host, admission, policy, person, seen):
    def active():
        status = host.status(admission)
        assert status["state"] not in ("blocked", "failed", "completed"), status["reason"]
        return pending(owners, person)

    task, = wait_for(active, 75)
    assert task["requestId"] not in seen
    seen.add(task["requestId"])
    return Held(owners, person, task, policy)


class Held:
    def __init__(self, owners, person, task, policy):
        self.owners = owners
        self.person = person
        self.task = "/v1/review-tasks/" + task["taskId"]
        self.request = "/v1/review-requests/" + task["requestId"]
        self.call("/claim", method="POST", key="claim-" + task["taskId"], revision=task["revision"])
        self.context = self.call("/context")
        self.snapshot = self.context["context"]["snapshot"]
        self.subject = task["subject"]
        receipt = self.producer("/acceptance")
        self.accepted = receipt["accepted"]
        assert self.accepted["policy"] == self.context["policy"] == policy
        assert self.accepted["subject"] == self.context["subject"] == self.subject
        assert self.accepted["requestId"] == task["requestId"] and "dueAt" not in receipt
        self.producer("/result", expected=(202,))
        reject_leaks(self.context, "submissionDigest", "answerReferences", "initiatorIssuer")

    def call(self, suffix, **options):
        return self.owners.request("casework", self.task + suffix, self.person, **options)[1]

    def producer(self, suffix, **options):
        return self.owners.request("casework", self.request + suffix, office.WORKER, **options)[1]

    def reject_photo(self, field, index):
        content = photo(index)
        headers = upload_headers(field, index, "image/jpeg", content)
        refusal = self.call("/file", method="PUT", headers=headers, body=content, expected=(422,))
        assert refusal["code"] == "review.file-not-accepted"
        print("Owner refusal", field, index, refusal["code"], flush=True)

    def attach(self, field, index, mime, content):
        slot = slot_headers(field, index)
        headers = upload_headers(field, index, mime, content)
        client = ReviewClient(self.owners)
        attached = client.request("casework", self.task + "/file", self.person,
                                  method="PUT", headers=headers, body=content)[1]["file"]
        assert attached["mediaType"] == mime and attached["byteSize"] == len(content)
        assert attached["digest"] == digest(content)

        def ready():
            response = self.call("/file", headers=slot)
            assert response["file"] == attached and response["status"] != "rejected"
            return response["status"] == "ready"

        wait_for(ready, 90)
        return attached

    def settle(self, decision, *, refusal=None):
        task = self.call("")
        assert task["heldByCaller"]
        key = (refusal or "decide") + "-" + task["taskId"]
        options = dict(method="POST", key=key, revision=task["revision"], body=dict(decision=decision))
        if refusal:
            mismatched = refusal == "changed-digest"
            failure = self.call("/decisions", **options, expected=(409,) if mismatched else (400,))
            assert failure["code"] == ("review.file-not-attached" if mismatched else "request.invalid")
            print("Owner refusal", refusal, failure["code"], flush=True)
            self.producer("/result", expected=(202,))
            return None
        for _ in range(2):
            self.call("/decisions", **options, expected=(204,))
        result = self.producer("/result")
        assert all(result[field] == self.accepted[field]
                   for field in ("policy", "requestId", "subject", "submissionDigest"))
        assert result["outcome"] == decision["outcome"] and "reason" not in result
        assert result.get("result") == decision.get("result")
        assert result.get("publicReason") == decision.get("publicReason")
        assert self.producer("/result") == result
        return result


def inspect(task, count, shown):
    if count is None:
        return task.settle(dict(type="answer", outcome="no-visit")), []
    answer = dict(type="answer", outcome="inspected")
    fields = dict(finding="blocked" if count == 2 else "clear", inspectedOn=VISIT,
                  capacity={0: 0, 2: 364, 10: 10000}[count])
    if count == 0:
        task.reject_photo("report", 0)
        task.settle(dict(answer, result=fields), refusal="missing-report")
    pdf = report(101 + count)
    fields["report"] = task.attach("report", 0, "application/pdf", pdf)
    if count == 0:
        altered = dict(fields, report=changed_digest(fields["report"]))
        task.settle(dict(answer, result=altered), refusal="changed-digest")
    contents = [pdf]
    if count or shown:
        fields["photos"] = []
    if count:
        fields["observations"] = NOTES
    for index in range(count):
        content = photo(index)
        fields["photos"].append(task.attach("photos", index, "image/jpeg", content))
        contents.append(content)
    if count == 10:
        task.reject_photo("photos", 10)
        for reason, changes in (("too-many", dict(photos=fields["photos"] + [fields["photos"][0]])),
                                ("too-large", dict(capacity=10001)), ("negative", dict(capacity=-1)),
                                ("bad-date", dict(inspectedOn="2027-02-31")),
                                ("bad-code", dict(finding="unknown"))):
            task.settle(dict(answer, result=dict(fields, **changes)), refusal=reason)
    settled = task.settle(dict(answer, result=fields))
    return settled, contents


def verify_retained(owners, answer, contents):
    """Authenticate as the producer and re-open each retained version after settlement."""
    path = "/v1/review-requests/" + answer["requestId"] + "/result"
    assert owners.request("casework", path, office.WORKER)[1] == answer
    if not contents:
        assert "result" not in answer
        return
    facts = answer["result"]
    files = [facts["report"], *facts.get("photos", [])]
    for key in ("documentId", "versionId", "digest"):
        assert len({file[key] for file in files}) == len(files)
    for file, body in zip(files, contents, strict=True):
        _, retained, headers = owners.request("casework", path + "/file", office.WORKER, headers=version(file))
        assert retained == body and headers.get_content_type() == file["mediaType"]
        assert digest(retained) == file["digest"]
        owners.request("casework", path + "/file", "relief", headers=version(file), expected=(403,))
    print("Owner versions reopened with exact digests", len(files), flush=True)


def decide(task, display, answer, contents, shown, approved):
    """Inspect precisely the authorized answer while the second human holds the decision."""
    facts = answer["result"]
    selected = facts["report"]
    if shown:
        display["report"] = selected
    assert task.snapshot == display
    reject_leaks(task.context, *confidential(answer, shown=shown))
    path = "/context/file"
    for photo_file in facts.get("photos", []):
        task.call(path, headers=version(photo_file), expected=(404,))
    if shown:
        assert task.call(path, headers=version(selected)) == contents[0]
        task.owners.request("casework", task.task + path, "staff", headers=version(selected), expected=(404,))
    else:
        task.call(path, headers=version(selected), expected=(404,))
    print("Decision saw", sorted(display), "unselected photo versions refused", len(facts.get("photos", [])),
          flush=True)
    decision = (dict(type="approve", outcome="renew") if approved else
                dict(type="reject", outcome="decline", reason=NOTES, publicReason="Unresolved finding"))
    result = task.settle(decision)
    task.call(path, headers=version(selected), expected=(404,))
    return result
