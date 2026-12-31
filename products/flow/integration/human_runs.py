# SPDX-License-Identifier: Apache-2.0
"""A local office with independent producer and human identities for the hosted suite."""

import time
from datetime import datetime, timedelta
from hashlib import sha256

from delivery import reject_leaks
from projects import CASEWORK, MUNICIPAL, closed, read, write
from receiver import wait_for
from reviews import staff_queue

ISSUER = "https://identity.licensing.example.test"
WORKER = "licensing-worker"
REGISTRATION = dict(type="string", minLength=1, maxLength=64)
DATE = dict(type="string", format="date")
VISIT = dict(inspectedOn=DATE, finding=dict(type="string", enum=["clear", "blocked"]))


CHECK = dict(type="string", enum=["complete", "incomplete"])


def renewal_findings(filing_pin, visit_pin, *, procedure="licence_renewal", verify="verify",
                     inspect="inspect", seconds=None):
    """Require independent owner evidence. Install these same roles on the Flow decision."""
    assert filing_pin["id"] == "filing_check" and visit_pin["id"] == "site_visit"
    assert verify != inspect

    def required(pin, step, names):
        source = dict(policy=pin["id"], procedure=procedure, step=step,
                      question=dict(registrationNumber="registrationNumber"), result={k:k for k in names})
        role = {"from": source, "version": pin["version"], "digest": pin["digest"],
                "outcome": "inspected"}
        if seconds is None:
            source["untimed"] = True
        else:
            role["expiresAfterSeconds"] = [seconds]
        return role

    return dict(filing=required(filing_pin, verify, ["check"]),
                visit=required(visit_pin, inspect, VISIT))


def policies(signers, with_class, *, signed=False, visits=None, findings=None):
    """Actual office outcomes differ from Flow codes. No payload accompanies inability."""
    def policy(name, visible, fields=None):
        stage = dict(id="review", queue="licensing", decidingProfiles=["licensing_reviewer"],
                     excludeInitiator=True, requiredApprovals=signers if not fields else 1)
        result = dict(version="1", label=name, purpose="answer" if fields else "approval",
                      context={"mode": "submitted"}, stages=[stage],
                      retention=dict(terminalRetentionDays=90, accountabilityRetentionDays=365),
                      displaySchema=closed(**visible))
        if fields:
            result["resultSchema"] = closed(**fields)
            result["outcomes"] = {
                "inspected": dict(label="Send findings", settlement="answered",
                                  reasonRequired=False, publicReason="none", resultRequired=True),
                "no-visit": dict(label="Unable to inspect", settlement="answered",
                                 reasonRequired=False, publicReason="none"),
            }
        else:
            result["outcomes"] = {
                "renew": dict(label="Renew", settlement="approved",
                              reasonRequired=False, publicReason="none"),
                "decline": dict(label="Decline", settlement="rejected", reasonRequired=True,
                                publicReason="required", maximumPublicReasonLength=128),
            }
        return result

    renewal = dict(registrationNumber=REGISTRATION, currentExpiry=DATE, newExpiry=DATE)
    if with_class:
        renewal["class"] = dict(type="string", enum=["ordinary", "special"])
    inspection = dict(registrationNumber=REGISTRATION)
    if visits:
        assert visits["id"] == "site_visit"
        renewal.update(firstFinding=VISIT["finding"], finalFinding=VISIT["finding"])
    if findings:
        assert visits is None
        renewal.update(check=CHECK, **VISIT)
    decision = policy("Renew a licence", renewal)
    if findings:
        decision["requiredAnswers"] = findings
    if visits:
        def required(step, target):
            source = dict(policy=visits["id"], procedure="licence_renewal", step=step, untimed=True,
                          question=dict(registrationNumber="registrationNumber"), result=dict(finding=target))
            return {"from": source, "version": visits["version"], "digest": visits["digest"],
                    "outcome": "inspected"}
        decision["requiredAnswers"] = dict(inspection=required("inspect", "firstFinding"),
                                           confirmation=required("recheck", "finalFinding"))
    if signed:
        fields = dict(newExpiry=DATE)
        if with_class:
            fields["class"] = renewal["class"]
        marker = {"x-registry-file": dict(mediaTypes=["application/pdf"], maximumBytes=1024 * 1024)}
        fields["report"] = dict(type="array", minItems=1, maxItems=3, items=marker)
        decision["resultSchema"] = closed(**fields)
        decision["outcomes"]["renew"]["resultRequired"] = True
    return {
        "licence_renewal": decision,
        "premises_inspection": policy("Inspect premises", inspection, VISIT),
        "filing_check": policy("Check the filing", inspection,
                               dict(check=CHECK)),
        "site_visit": policy("Record a visit", inspection, VISIT),
    }


def licensing_office(root, *, signers=1, with_class=False, signed=False, visits=None, findings=None):
    """Write the owner project. Caller composes the returned dev plan with other products."""
    casework = read(MUNICIPAL / "casework.yaml")
    casework["project"]["id"] = "licensing"
    profiles = casework["accessProfiles"]
    profiles["licensing_reviewer"] = profiles.pop("staff")
    profiles["licensing_producer"] = profiles.pop("producer")
    casework["queues"] = dict(licensing={"label": "Licensing"})
    casework["teams"] = {
        "licensing-office": dict(label="Licensing staff", serves=["licensing"],
                                 memberProfiles=["licensing_reviewer"], supervisorProfiles=["supervisor"])
    }
    casework["reviewPolicies"] = policies(signers, with_class, signed=signed, visits=visits, findings=findings)
    casework["trustedProducers"] = {
        "flow": dict(profile="licensing_producer", issuer=ISSUER, subject=WORKER,
                     trustedInitiatorIssuer=ISSUER, trustedInitiatorPrincipalClaim="sub",
                     sourceNamespaces=["licensing"], reviewPolicies=list(casework["reviewPolicies"]),
                     retention={"receiptRetentionDays": 90})}
    write(root / "casework/casework.yaml", casework)
    service, dev = read(CASEWORK / "service.yaml"), read(CASEWORK / "dev.yaml")
    service["products"]["casework"]["path"] = "casework"
    dev["issuer"] = ISSUER
    dev["audiences"]["casework"] = "urn:example:licensing-office"
    role = service["roles"].pop("requester")
    role["accessProfiles"]["casework"] = ["licensing_producer"]
    service["roles"][WORKER] = role
    service["roles"]["staff"]["accessProfiles"]["casework"] = ["licensing_reviewer"]
    people = dev["people"]
    people.pop("requester")
    people[WORKER] = dict(subject=WORKER, client=WORKER, roles=[WORKER])
    people["relief"] = dict(people["staff"], subject="relief")
    return service, dev, ("casework", "staff", "/v1/review-policies")


def human_variant(policy_binding, *, with_class=False, signed=False, visits=None, findings=None):
    """Pin only the checked owner's binding. Use caseworkctl check for its digest."""
    name = policy_binding["id"]
    policy = policies(1, with_class, signed=signed, visits=visits, findings=findings)[name]
    answer = policy["purpose"] == "answer"
    mappings = dict(inspected="answered", **{"no-visit": "unable"}) if answer else dict(
        renew="approved", decline="rejected")
    binding = dict(
        producerId="flow", source="licensing", subjectType="licence",
        policy=policy_binding, subject="subject", initiatorIssuer=ISSUER, initiatorClaim="sub",
        display={field: field for field in policy["displaySchema"]["properties"]},
        outcomes={value: dict(settlement=policy["outcomes"][value]["settlement"], code=code)
                  for value, code in mappings.items()},
    )
    if answer:
        binding["results"] = {field: field for field in policy["resultSchema"]["properties"]}
    else:
        binding.update(completedAt="completedAt", receipt="receipt", outcome="outcome")
        if signed:
            binding.update(approvalForm=True, results=dict(newExpiry="approvedExpiry"),
                           fileVersions={"reportVersion": dict(field="report", index=0)})
            if with_class:
                binding["results"]["class"] = "approvedClass"
        if visits or findings:
            binding["answers"] = {role: role for role in policy["requiredAnswers"]}
    return dict(settings=dict(policy=name, version=policy_binding["version"], office="licensing"),
                human=binding)


def staff_office(service):
    return staff_queue(service, "licensing", "licensing-office", ["staff", "relief"])


class ReviewClient:
    """Retry only Casework's explicitly retryable response for the same file slot."""

    def __init__(self, owners):
        self.owners = owners

    def request(self, product, path, person, **options):
        request = self.owners.request
        if (product == "casework" and path.startswith("/v1/review-tasks/") and path.endswith("/file")
                and options.get("method") == "PUT"):
            for delay in (1, 2, 4):
                result = request(product, path, person, expected=(200, 503), **options)
                if result[0] == 200:
                    return result
                assert result[0] == 503 and result[1]["code"] == "review.file-store-unavailable"
                print("Casework file store unavailable, retrying the identical attachment", flush=True)
                time.sleep(delay)
        return request(product, path, person, **options)


def attach_report(call, task_path, person, number, content):
    slot = {"Registry-Review-File-Field": "report", "Registry-Review-File-Index": str(number)}
    digest = "sha256:" + sha256(content).hexdigest()
    headers = {"Content-Type": "application/pdf", "Registry-Content-Digest": digest, **slot}
    options = dict(method="PUT", headers=headers, body=content)
    path = task_path + "/file"
    attached = call(path, person, **options)["file"]
    assert call(path, person, **options)["file"] == attached
    assert attached["digest"] == digest and attached["byteSize"] == len(content)

    def ready():
        record = call(path, person, headers=slot)
        assert record["file"] == attached
        return record["status"] == "ready"

    wait_for(ready, 90)
    return attached


def decide(service, policy, display, decision, *, people=("staff",), seconds=None, reports=(),
           check_distinct=False):
    """Claim and settle via the live staff API, checking the producer receipt independently."""
    client = ReviewClient(service) if reports else service

    def call(path, who, **options):
        return client.request("casework", "/v1/" + path, who, **options)[1]

    request_id = None
    for index, person in enumerate(people):
        def pending():
            tasks = call("review-tasks?queue=licensing", person)["items"]
            return [task for task in tasks if request_id is None or task["requestId"] == request_id]

        tasks = wait_for(pending, 90)
        assert len({task["requestId"] for task in tasks}) == 1
        task = tasks[0]
        request_id = task["requestId"]
        task_path = "review-tasks/" + task["taskId"]
        request_path = "review-requests/" + request_id
        if check_distinct and index:
            refused = call(task_path + "/claim", people[index - 1], method="POST",
                           key="duplicate-" + task["taskId"], revision=task["revision"], expected=(403,))
            assert refused["code"] == "review.distinct-approver-required"
        claim = call(task_path + "/claim", person, method="POST",
                     key="claim-" + task["taskId"], revision=task["revision"])
        context = call(task_path + "/context", person)
        receipt = call(request_path + "/acceptance", WORKER)
        accepted = receipt["accepted"]
        assert accepted["policy"] == context["policy"] == policy
        assert accepted["requestId"] == request_id
        assert accepted["subject"] == context["subject"] == task["subject"]
        assert context["context"]["snapshot"] == display
        reject_leaks(context, "submissionDigest", "answerReferences", "initiatorIssuer")
        start = datetime.fromisoformat(receipt["createdAt"])
        if seconds is None:
            assert "dueAt" not in receipt
        else:
            due = datetime.fromisoformat(receipt["dueAt"])
            assert due - start == timedelta(seconds=seconds)
        if reports:
            if index == 0:
                assert decision["type"] == "approve-form"
                pages = [attach_report(call, task_path, person, number, content)
                         for number, content in enumerate(reports)]
                claim = call(task_path, person)
                assert claim["heldByCaller"]
                decision = dict(decision, result=dict(decision["result"], report=pages))
            else:
                assert context["signedForm"] == dict(outcome=decision["outcome"], result=decision["result"])
                for content, file in zip(reports, decision["result"]["report"], strict=True):
                    headers = {"Registry-Review-File-Version": file["versionId"]}
                    assert call(task_path + "/file/content", person, headers=headers) == content
        options = dict(method="POST", key="decide-" + task["taskId"], revision=claim["revision"],
                       body=dict(decision=decision), expected=(204,))
        call(task_path + "/decisions", person, **options)
        call(task_path + "/decisions", person, **options)
        if index + 1 != len(people):
            call(request_path + "/result", WORKER, expected=(202,))
    result = call(request_path + "/result", WORKER)
    assert all(result[field] == accepted[field]
               for field in ("policy", "requestId", "subject", "submissionDigest"))
    assert result["outcome"] == decision["outcome"]
    assert result.get("result") == decision.get("result")
    assert result.get("publicReason") == decision.get("publicReason")
    assert "reason" not in result
    completed = datetime.fromisoformat(result["completedAt"])
    assert completed >= start and (seconds is None or completed < due)
    assert call(request_path + "/result", WORKER) == result
    if reports:
        for content, file in zip(reports, result["result"]["report"], strict=True):
            headers = {"Registry-Review-File-Version": file["versionId"]}
            assert call(request_path + "/result/file", WORKER, headers=headers) == content
    return result
