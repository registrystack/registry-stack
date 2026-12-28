# SPDX-License-Identifier: Apache-2.0
"""Exercise the event registry's authenticated, condition-bound submission API."""

import json
import time
from collections import defaultdict

from admission import describe
from delivery import reject_leaks
from receiver import unique_fields, wait_for

VENUE = "East Example Hall"
DAY = "2027-05-04"


def check_projection(data, record, revision, previous):
    assert data["recordType"] == "application"
    assert data["recordId"] == record
    assert data["revision"] == revision
    assert data["trigger"] == "patched"
    assert data["values"] == {"replaces-revision": previous}


def counter_action(service, action, inputs, key):
    endpoint = "/v1/actions/" + action
    command = {"input": inputs}
    if "applicationId" in inputs:
        _, conditions, _ = service.request(
            "breg", endpoint + "/target-conditions", "counter", method="POST",
            body={"input": {"applicationId": inputs["applicationId"]}})
        command["preconditions"] = conditions["preconditions"]

    def post(body):
        return service.request("breg", endpoint, "counter", method="POST", body=body, key=key)[1]

    receipt = post(command)
    assert post({"lookupReceipt": command}) == receipt
    assert post(command) == receipt
    return receipt["results"]["application"]


def read_application(service, record, *, profile="permit_review"):
    path = f"/v1/records/applications/{record}?accessProfile={profile}"
    return service.request("breg", path, "read-worker")[1]["data"]["domainData"]


def exercise(service, *, cross_office=False):
    profile = "permit_review_attendance" if cross_office else "permit_review"
    trigger = "request" if cross_office else "permit_issue"
    form = dict(venue=VENUE, day=DAY)
    draft = counter_action(service, "save_draft", form, "draft")
    record = draft["recordId"]
    assert draft["revision"] == 1
    assert read_application(service, record, profile=profile)["status"] == "draft"
    assert not service.events
    form.update(applicationId=record)
    if cross_office:
        form["attendance"] = 120
    initial = counter_action(service, "submit_application", dict(form, socialLevel=3), "submit")
    assert initial["revision"] == 2
    original = read_application(service, record, profile=profile)
    assert original["socialLevel"] == 3 and original["status"] == "submitted"
    if cross_office:
        assert original["attendance"] == form["attendance"]
    assert original["submitterSubject"] == "counter" and original["submitterClaim"] == "sub"
    assert original["submitterIssuer"] == "https://identity.municipal.example.test"
    wait_for(lambda: len(service.events) >= 2, 45)
    replacement = counter_action(service, "resubmit_application", form, "resubmit")
    assert replacement["revision"] == 3
    changed = read_application(service, record, profile=profile)
    assert changed["replacesRevision"] == 2 and changed.get("socialLevel") is None
    assert changed["firstSubmittedAt"] == original["firstSubmittedAt"]
    wait_for(lambda: len(service.events) >= 3, 45)
    withdrawn = counter_action(service, "withdraw_application", dict(applicationId=record), "withdraw")
    assert withdrawn["revision"] == 4
    assert read_application(service, record, profile=profile)["status"] == "withdrawn"
    time.sleep(3)
    deliveries = defaultdict(set)
    for item in service.events:
        route, raw, headers = item
        assert route == f"/v1/triggers/{trigger}/events"
        reject_leaks(raw, VENUE, DAY, "socialLevel", "attendance", "submitterIssuer", "submitterSubject")
        event = json.loads(raw, object_pairs_hook=unique_fields)
        assert event["type"] == "application_submitted"
        assert event["source"] == "urn:registrystack:registry:events:instance:dev-" + service.run + "-breg"
        assert event["id"] == headers["webhook-id"]
        revision = event["subject"]["recordRevision"]
        check_projection(event["data"], record, revision, {2: None, 3: 2}[revision])
        deliveries[revision].add(raw)
    assert {revision: len(bodies) for revision, bodies in deliveries.items()} == {2: 1, 3: 1}
    assert service.request("breg", "/v1/records/permits?accessProfile=inspector",
                           "inspector")[1]["items"] == []
    describe(service.events[0])
    print("Draft, two submissions, original receipts, withdrawal and empty permit register passed",
          flush=True)
