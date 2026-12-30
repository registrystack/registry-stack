# Signed forms and independent answers

A producer can ask the same office several questions under one policy. Give
each step a distinct `work.step` within `work.procedure`. A new filing uses
the authoritative integer subject revision. Keep the person's identity and
first filing time on every request. On retry, keep the exact policy, work,
subject, context, timer and idempotency key. Read the acceptance by its
submission digest after a lost reply. Each unexpired answer has its own
request ID, result ID and submission digest.

## Ask for a signed result

Start with the approval policy in the [laboratory example](examples/laboratory-report/casework.yaml).
Set the approval stage's `requiredApprovals` to two, add `resultRequired: true`
on the approved outcome `certified` and add a closed result schema to the policy.

```yaml
resultSchema:
  type: object
  additionalProperties: false
  required: [lot, report]
  properties:
    lot:
      type: string
      minLength: 1
      maxLength: 64
    report:
      type: array
      minItems: 1
      maxItems: 3
      items:
        x-registry-file:
          mediaTypes: [application/pdf]
          maximumBytes: 1048576
    appendix:
      x-registry-file:
        mediaTypes: [application/pdf]
        maximumBytes: 1048576
```

Check the complete project with `caseworkctl check` and install the new
policy binding in each producer. The policy requires a connected Document
Store. The [runtime example](examples/laboratory-report/runtime.example.yaml)
shows how the Casework custodian authenticates.

A person who holds the task uploads each item with
`PUT /v1/review-tasks/{taskId}/file`. Send the declared media type, exact
length, `Registry-Content-Digest` and both file selectors. For the first report
use `Registry-Review-File-Field: report` and `Registry-Review-File-Index: 0`.
Use index zero on a singular field. Multi-file field names use 1 to 128
visible ASCII characters without commas. GET and DELETE on the same path
use the same selectors. A single legacy field still works without selectors.

A repeated upload continues the reservation for that slot. Changing the bytes
replaces that slot and queues its old document for removal. A policy can
declare at most 16 slots and 64 MiB combined, counting every item up to its
declared maximum. Put the exact ready reference from each response in the
result, preserving array order and every document ID, version ID, digest, media
type and byte count. Casework refuses missing, duplicated, reordered, stale
and foreign files. It retains only the files in the settlement and queues the
rest for removal.

Two concurrent uploads can compete for the same task's file history even
when they use different slots. On `409 review.file-not-attached`, read the
task again and confirm that you still hold the same request. Check the
specific slot. If a previously empty slot is still empty, repeat the same
upload with the original selectors, media type, length, digest and bytes.
If that slot already has a different file, stop and resolve the change
with the holder. A missing file alone cannot prove you still have access.

Submit `decision.type: approve-form`, the declared `outcome` and `result`
with the current task revision and an idempotency key. A subsequent holder
at the same stage receives `signedForm` in the task context. They can inspect
a file at `GET /v1/review-tasks/{taskId}/file/content` with its exact
`Registry-Review-File-Version`. They must sign the same outcome, fields
and ordered file references. Their private notes and other reviewers'
identities stay out of the signed form. The last required signature at the
final stage settles the request. The producer receives the approved result and
can read each retained version at `GET /v1/review-requests/{requestId}/result/file`.
Access ends when the result expires.

## Verify answers before approval

A key under `requiredAnswers` may name a role. Under each role, pin `version`,
`digest` and `outcome` of the answer policy. Add a `from` mapping with
`policy`, `procedure` and `step`. Map required source names to required
approval display names in `question` and `result`. Each selected property
must have the same schema at both ends. An omitted mapping releases no
properties from that part. For timed answers list `expiresAfterSeconds` on
the role. For untimed answers omit the list and set `from.untimed: true`.
The original policy-keyed timed contract continues to require every field.

For example, the `inspection` and `confirmation` roles can use the same
inspector policy and different steps. Each has a separate reference in
`context.snapshot.answers` beside `context.snapshot.display`. A reference
contains only `requestId`, `resultId` and `submissionDigest`. The owner
rechecks these facts at admission and before each approval. The reviewer sees
the configured display. The correlation references stay protected.

## Activate a policy without changing open work

Start v0.63.0 on a fresh database. Finish earlier work on its original installation.
Test the new policy in a disposable deployment before activating it.
Migrations 0210 and 0211 add nullable signed results and file slots.
Existing single files keep their original reservations. Leave earlier
migrations intact. Keep the old producer grants, policy dependencies and
Document Store connected until retained work and erasures finish. Earlier
closures keep their original formats and digests. Signed approvals, mapped
roles and multiple file slots use the v4 closure. Upgrade all readers before
activating such a policy. An older reader cannot run the new closure.

For the Rust producer client, call `with_approval_form` with the exact installed
policy binding. Obtain the binding independently of the response. Ordinary
clients reject an approval carrying a result. Verify the approved values
against the installed contract before authorizing any separate effect.


## Run the signed-file exercise

Run `python3 products/casework/scripts/signed-file-journey.py` from the
checkout with PyYAML, Cargo, Docker, curl and OpenSSL. The test starts
independent Casework and Documents services with disposable PostgreSQL
and S3 storage. Set `CASEWORK_JOURNEY_POSTGRES_BIN` to an installed
PostgreSQL bin directory to use an isolated native cluster. Supply
`CASEWORK_BIN`, `CASEWORKCTL_BIN`, `DOCUMENTS_BIN` and `DOCUMENTSCTL_BIN`
to exercise existing executables. The report records their SHA-256 digests.

The journey submits a correction, signs an ordered report and an appendix,
restarts both owners and checks the second signer's exact view. It checks
the returned bytes at the custodian and the requesting producer. The
superseded version enters pending erasure immediately. Physical deletion
follows the document owner's configured 24-hour grace period, outside the
exercise.
