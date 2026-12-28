# SPDX-License-Identifier: Apache-2.0
"""Submit the native conditional document proposal and observe signed redelivery."""

import json
import time

from admission import describe
from delivery import reject_leaks
from receiver import unique_fields, wait_for

APPLICANT = "Synthetic applicant"
PERMIT = "Synthetic permit 100"
SCAN = b"synthetic scan for "
METADATA = {
    "actionId", "actionRevision", "proposalId", "submissionVersion", "revision",
    "fromState", "state", "transition", "effectDigest", "authorityKind",
    "systemApplyGrantRevision", "turn",
}


def verify_event(delivery, source, submitted):
    path, raw, headers = delivery
    assert path == "/v1/triggers/conditional_submit/events"
    reject_leaks(raw, APPLICANT, PERMIT, SCAN.decode(), "passport", "nationalityStatus",
                 "residence-permit", "zone-a", "proof-of-identity")
    event = json.loads(raw, object_pairs_hook=unique_fields)
    assert event["source"] == source
    assert event["type"] == "proposal.submitted"
    assert event["id"] == headers["webhook-id"]
    assert event["dataschema"] == "https://id.registrystack.org/contracts/breg/proposal-event/v1"
    data = event["data"]
    assert set(data) == METADATA
    assert data["actionId"] == "apply-licence"
    assert data["proposalId"] == submitted["id"]
    assert data["submissionVersion"] == submitted["submissionVersion"]
    assert data["revision"] == submitted["revision"]
    assert event["subject"] == {"proposalReference": f'/v1/proposals/{submitted["id"]}',
                               "proposalRevision": submitted["revision"]}
    assert data["fromState"] == "draft"
    assert data["transition"] == data["state"] == "submitted"
    return event["source"], event["id"]


def submit_licence(service):
    def call(path, **options):
        return service.request("breg", path + "?accessProfile=clerk", "clerk", **options)[1]

    form = dict(applicantName=APPLICANT, nationalityStatus="foreign", permitNumber=PERMIT,
                jurisdiction="zone-a")
    started = call("/v1/actions/apply-licence/proposals", method="POST", key="start-licence",
                   body={"input": form}, expected=(201,))
    path = "/v1/proposals/" + started["id"]

    def submit(link, key, expected=(200,)):
        return call(link["path"], method=link["method"], key=key,
                    headers={"If-Match": link["ifMatch"]}, body={}, expected=expected)

    for slot in ("proof-of-identity", "residence-permit"):
        links = call(path)["links"]
        assert links["submit"]["availability"]["available"] is False
        error = submit(links["submit"], f"missing-{slot}", expected=(422,))
        assert error["code"] == "attachment.required"
        assert error["fieldPath"] == "/attachments/" + slot
        headers = {"If-Match": links["edit"]["ifMatch"], "Content-Type": "text/plain"}
        if slot == "proof-of-identity":
            headers["Registry-Document-Type"] = "passport"
        call(f"{path}/attachments/{slot}", method="PATCH", key="upload-" + slot,
             headers=headers, body=SCAN + slot.encode())
    link = call(path)["links"]["submit"]
    assert link["availability"]["available"] is True
    assert not service.events
    first = submit(link, "submit-licence")
    assert first == submit(link, "submit-licence")
    latest = call(path)
    assert latest["revision"] == first["revision"]
    assert latest["submissionVersion"] == first["submissionVersion"]
    print("Required uploads, committed Submit and identical HTTP replay passed", flush=True)

    return first


def exercise(service):
    first = submit_licence(service)
    # The listener loses its first response after verifying the bytes. Check that
    # the retry identifies the same source event, including after a quiet period.
    wait_for(lambda: len(service.events) >= 2, 45)
    time.sleep(3)
    source = "urn:registrystack:registry:conditional-documents:instance:dev-" + service.run + "-breg"
    events = {verify_event(item, source, first) for item in service.events}
    assert len(events) == 1
    assert len({body for _, body, _ in service.events}) == 1
    assert len(service.events) >= 2
    describe(service.events[0])
    print("One signed BReg event identity and exact redelivery observed", flush=True)
