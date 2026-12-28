# Follow up on an open review or correct a filing

Use a **follow-up** when the submitted facts still stand and the officer
needs an additional answer or file. The applicant can decline an optional
question. The original task, assignment, deadline and reviewed facts stay
in place.

Use a **successor** when a reviewed fact changed after an answer or
decision. The producer names the exact retained result. Casework opens a
new review at the first stage and preserves the earlier result as history.
A successor creates no register mutation.

## Configure the office

Add a separate requester profile for the direct human who initiated the
filing. In the example below, the issuing authority uses the same `sub`
claim for staff and applicants. Keep the existing service profile and
the producer's issuer, subject, source, policy and retention grants.

```yaml
accessProfiles:
  initiator:
    actsAs: requester
    principalClaim: sub
    requiredScopes: [casework:reply]
trustedProducers:
  requester:
    trustedInitiatorIssuer: https://identity.laboratory.example.test
    trustedInitiatorPrincipalClaim: sub
    initiatorProfile: initiator
```

On an answer or approval policy with submitted context, set
`excludeInitiator: true` on each stage. Keep the default resubmission
behavior. Include the following extension in its closed display schema.
The stage `decide` must exist in the policy.

```yaml
displaySchema:
  type: object
  additionalProperties: false
  required: [lot]
  properties:
    lot: {type: string, maxLength: 64}
  x-registry-office:
    procedure: certification
    step: decide
    corrections: true
    questions:
      comment:
        stage: decide
        prompt: Any additional detail?
        optional: true
        input: {type: text, maximumLength: 120}
      note:
        stage: decide
        prompt: Attach the laboratory note.
        input:
          type: file
          mediaTypes: [application/pdf]
          maximumBytes: 1048576
```

Declare only the controls needed. `corrections` defaults to false. Omit
`questions` for corrections alone. Questions use separate names from
reviewed fields and decision outputs. Configure at most 16 questions with
at most 64 MiB total declared file capacity. A text response is nonblank
and meets both the character limit and the 2,000-byte reason limit.
Files require a configured Document Store with Casework as custodian.
All producers of a policy with questions must bind the responding person.

Run `caseworkctl check PROJECT --format json`. Pin the exact policy
identity returned in `policyBindings`. Use the deployment's normal
package, plan and apply process. Apply additive migration 0212 with the
migration role before starting the new service. Upgrade every reader
before enabling this v5 closure. Existing v1 through v4 closures retain
their digests and behavior. Keep the original grants and file owner
available while work remains open.

Supply the checked procedure, step, first filing time and initiator at
admission. A corrections-enabled filing begins at round 1 with a
positive decimal revision without leading zeros. A producer must order
these revisions within the same source, type and record ID.

## Ask for a supplement

The following paths are relative to the Casework origin. Authenticate
each call with the caller's own profile. Use an `Idempotency-Key` for
each POST and retain the body and key for explicit recovery.

1. The current holder sends `POST /v1/review-tasks/{taskId}/follow-ups`
   with the quoted current revision in `If-Match` and body
   `{"question":"note"}`. Casework returns the pinned prompt and
   `followupId`. Each question can be asked once per request.
2. The filing initiator reads
   `GET /v1/review-requests/{requestId}/follow-ups` using their direct
   human credential. Casework checks current and frozen producer and
   initiator authority. The response omits the submitted snapshot.
3. For a file, upload bytes with
   `PUT /v1/review-requests/{requestId}/follow-ups/{followupId}/file`.
   Use the accepted content type, exact length and
   `Registry-Content-Digest` in `sha256:<lowercase hex>` form. Repeating
   identical bytes recovers the version. Another upload replaces this
   draft. The officer cannot read an unoffered draft.
4. Send `POST /v1/review-requests/{requestId}/follow-ups/{followupId}/reply`.
   Use `{"type":"file","file":...}` with the complete ready reference
   returned by the upload, `{"type":"text","text":"Local office"}` for a
   text field or `{"type":"decline"}` for an optional prompt. Declining
   a file question queues immediate removal of its private draft. An extra
   field, a stale version or a reply outside the active review is refused.
5. The current holder reads `GET /v1/review-tasks/{taskId}/follow-ups`.
   To open the bytes, use `GET /v1/review-tasks/{taskId}/follow-ups/{followupId}/file`
   and send the exact `Registry-Review-File-Version`. Read the new task
   revision before deciding. Each required question must be answered
   before an approval or finding can be recorded.

Releasing a task withdraws the former holder's access. Closure withdraws
access to supplementary files and queues removal at the document owner.
Physical erasure follows the document owner's retention rules. The
Casework result omits supplementary text and attachments. Their private
records and replay bodies expire with the review content.

## Admit a material correction

The original trusted producer sends
`POST /v1/review-requests/{previousRequestId}/successors`. Build the body
from the protected earlier result and the corrected filing. For example,
in Python, given the earlier result, a prepared request and an original
one-hour interval, use

```python
correction = {
    "previous": {key: result[key] for key in ("resultId", "submissionDigest")},
    "request": corrected_request,
    "expiresAfterSeconds": 3600,
}
```

The previous decision must still be retained and unexpired. Keep the
same producer, policy identity, procedure, step, initiator, original
filing time, record identity and timer interval. Omit the interval for an
untimed review. Advance the round exactly once. Increase the revision
within the positive unsigned 64-bit range and supply the changed subject
digest and complete corrected snapshot. Omit `changedInputs` and
`comparedSubmissionDigest`. The new review carries no signatures.

Persist both `previous` and `accepted` from the receipt. Check the prior
request, result and digest, then the new subject, policy, submission
digest and producer header. Read the new deadline from
`GET /v1/review-requests/{requestId}/acceptance`. Recovery repeats the
successor POST. The owner returns 201 once, 200 for exact recovery and
409 for competing replacements. An ordinary create cannot open a new
round of that chain. If the prior result, ordering or authority cannot
be established, stop and reconcile with the owners.

A decision using a corrected answer needs fresh evidence. Casework checks
the prior row and successor link at admission and again before approval,
even without a notification. A completed register action remains under
the register's authority. Any separate change requires its own current
evidence, permission and register operation.

## Run the exercise

Run `python3 products/casework/scripts/office-exchange-journey.py` with
the [signed-file exercise prerequisites](signed-forms.md#run-the-signed-file-exercise).
It packages synthetic profiles and policies with the installed tools,
checks a direct applicant exchange, verifies withdrawal at Documents,
races two corrections and restarts the services. A second example tests
stale evidence at signature without a completion notification.
