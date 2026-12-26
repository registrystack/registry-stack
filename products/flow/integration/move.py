# SPDX-License-Identifier: Apache-2.0
"""Trigger a real resident change, preserving the BReg-generated event bytes."""

import json
import time

from admission import describe
from delivery import reject_leaks
from receiver import unique_fields, wait_for


def change(service):
    def call(path, **options):
        return service.request("breg", "/v1/records/residents" + path, "clerk", **options)

    before, after = "First Example Street", "Second Example Street"
    _, created, headers = call("", method="POST", key="add-resident", expected=(201,),
                               body={"data": {"street": before}})
    record = created["data"]["recordId"]
    path = "/" + record
    assert not service.events
    request = dict(method="PATCH", key="change-street",
                   headers={"If-Match": headers["ETag"], "Content-Type": "application/json-patch+json"},
                   body=json.dumps([dict(op="replace", path="/data/street", value=after)]).encode())
    _, changed, _ = call(path, **request)
    assert call(path, **request)[1] == changed
    call(path, **dict(request, key="stale-condition"), expected=(412,))
    assert call(path)[1]["data"]["domainData"] == {"street": after}
    return record, int(changed["data"]["revisionId"]), before, after


def exercise(service):
    record, revision, before, after = change(service)
    wait_for(lambda: len(service.events) >= 2, 45)
    time.sleep(3)
    source = "urn:registrystack:registry:residents:instance:dev-" + service.run + "-breg"
    assert len({body for _, body, _ in service.events}) == 1
    assert len(service.events) >= 2
    for route, raw, signature in service.events:
        assert route == "/v1/triggers/notify/events"
        reject_leaks(raw, before, after)
        event = json.loads(raw, object_pairs_hook=unique_fields)
        assert event["source"] == source
        assert event["id"] == signature["webhook-id"]
        data = event["data"]
        assert data["recordType"] == "resident"
        assert data["recordId"] == record
        assert data["trigger"] == "patched"
        assert data["values"] == {}
        assert event["subject"]["recordRevision"] == revision
        assert event["subject"]["recordReference"] != record
    describe(service.events[0])
    print("BReg conditional patch, stale refusal and signed metadata-only retry passed", flush=True)
