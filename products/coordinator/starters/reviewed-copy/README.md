# Release a document to the person who asked for it

A person asks a records office for a document. An officer reads the request and
decides whether to release that version to the named recipient. The register
records the approval, and another service is asked to give the recipient access.
The ids in the files keep the short word `copies`. The labels are what people
read.

This installation supplies one start event, four activities, two offices, a
synthetic BReg action contract, a synthetic BReg event contract and a synthetic
Casework policy pin. It contains no route, diagram or example. All identifiers,
endpoints and digests in `actions.contract.json`, `submitted.schema.json` and
the `central` policy pin are synthetic and for offline rehearsal only.

| Installed activity | What it does | Results |
| --- | --- | --- |
| Read the document request | Reads the `copy-request` record from BReg | `next` |
| Decide whether to release the document | Asks `central` to approve, refuse or request corrections on the exact read | `approved`, `rejected`, `changes-requested`, `cancelled`, `superseded`, `pending-at-limit` |
| Record the approval | Calls the pinned `record-copy-approval` immediate Action with `ifUnchanged` on the exact read | `next` |
| Request access for the recipient | Calls `service.invoke-function/v1` (`issue-disclosure-grant`) with only the posted disposition reference | `next`, `refused` |

## The event that starts the procedure

The start follows the event that BReg sends when a document request is created. The
identifier of the record is in `/data/recordId`. The event's `subject` holds a
keyed hash of the record instead, so no activity could read the record with it.
`submitted.schema.json` is the event contract that `bregctl generate schemas`
exports. Coordinator compares the start with it and refuses a field that the
register does not send.

## What stays distinct

- **Review fingerprint vs content digest.** `contentDigest` is the SHA-256 of
  the bytes of the document to release. `reviewFingerprint` (read from
  `/data/domainData/fingerprint`) is the SHA-256 of the canonical JSON of all
  six reviewed facts (`proposedCopy`, `documentId`, `versionId`,
  `contentDigest`, `granteeSubject`, `granteeKind`). `review.subject.digestFrom`
  pins `reviewFingerprint`, never `contentDigest`. `internalNote` is never
  shown to reviewers or passed downstream.
- **Decision, disposition, function receipt and retrieval.** A Casework
  decision settles the review only. The guarded BReg disposition receipt
  (`receiptProves` equals `disposition-only`) records the approval on the
  unchanged record. The `service.invoke-function/v1` call receives only
  `{recordId, revision, applicationId}` from the posted disposition and
  returns a typed receipt (`receiptProves` equals `function-receipt-only`).
  An approval gives nobody access. An accepted request for access does not prove
  that the recipient retrieved the document.

Do not edit generated workflows by hand. Always author and promote through
`coordinatorctl author`.

## Inspect the installed activities

Copy this directory to a writable folder, then run these commands inside the
copy.

```sh
coordinatorctl --format json author . --draft > installed.json
jq '.activities[] | {id, kind, exits, disposition, function}' installed.json
```

Expect `copies.record-approval` to report `onDecision` equal to `"approved"`
and `receiptProves` equal to `"disposition-only"`, and
`copies.request-grant` to report `after` equal to `"copies.record-approval"`,
`onDecision` equal to `"approved"` and `receiptProves` equal to
`"function-receipt-only"`.

## Optional minimal journey

Save this as `choices.json` in your writable copy to wire event, read,
decision, guarded disposition on `approved` only, and service function on
`next`.

```json
{
  "start": "copies.submitted",
  "limitSeconds": 2592000,
  "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished document request."},
  "placements": [
    {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
    {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next", "office": "central", "waitSeconds": 1209600},
    {"id": "work-3", "offer": "copies.record-approval", "from": "work-2", "exit": "approved"},
    {"id": "work-4", "offer": "copies.request-grant", "from": "work-3", "exit": "next"}
  ],
  "endings": [
    {"id": "end-1", "from": "work-4", "exit": "next", "label": "Access requested", "followUp": {"office": "intake", "work": "Confirm that the recipient's access was withdrawn.", "confirmation": {"receipt": "work-4", "state": "revoked", "at": "revokedAt"}}},
    {"id": "end-2", "from": "work-2", "exit": "rejected", "label": "Document not released", "followUp": {"office": "intake", "work": "Follow up the document request."}},
    {"id": "end-3", "from": "work-2", "exit": "changes-requested", "label": "Corrections requested", "followUp": {"office": "intake", "work": "Follow up the document request."}},
    {"id": "end-4", "from": "work-2", "exit": "cancelled", "label": "Request cancelled", "followUp": {"office": "intake", "work": "Follow up the document request."}},
    {"id": "end-5", "from": "work-2", "exit": "superseded", "label": "Newer version submitted", "followUp": {"office": "intake", "work": "Follow up the document request."}},
    {"id": "end-6", "from": "work-2", "exit": "pending-at-limit", "label": "No decision in time", "followUp": {"office": "intake", "work": "Follow up the document request."}},
    {"id": "end-7", "from": "work-4", "exit": "refused", "label": "Access refused", "followUp": {"office": "intake", "work": "Find out why access was refused."}}
  ]
}
```

### Close the grant handover

`end-1` leaves work with the `intake` office until the custody service reports
that the grant was revoked. `confirmation.receipt` names `work-4`, the call that
issued the receipt. It must be a function that follows a disposition, and every
route to the ending must have passed its `next` result. The planner refuses any
other step.

A recovery operator runs `coordinatorctl confirm-follow-up` with the run and a
reason code. Coordinator then
sends `GET /functions/issue-disclosure-grant` to the original `custody`
connection with the saved `receiptId`, `recordId` and `revision`. The service
answers with status 200 and exactly these members:

| Member | Value |
| --- | --- |
| `receiptId`, `recordId`, `revision` | The same text as in the saved receipt |
| `state` | `active`, `expired` or `revoked` |
| `observedAt` | RFC 3339 time of this answer |
| `revokedAt` | RFC 3339 time of revocation, only when `state` is `revoked` |

Only `revoked`, with `revokedAt` no later than `observedAt`, closes the work. It
stays open if the grant is active or expired, if the service is unavailable or
if the connection has changed. An operator cannot close it with a reference.
Remove `confirmation` if your service has no such lookup.

Plan the draft and check placement eligibility.

```sh
coordinatorctl --format json author . --plan > plan.json
jq '.points[] | {from, exit, missing_disp: (.available[] | select(.id == "copies.record-approval") | .missing), missing_fn: (.available[] | select(.id == "copies.request-grant") | .missing)}' plan.json
```

Expect `copies.record-approval` to require `decision.approved` everywhere
except `work-2` / `approved`, and `copies.request-grant` to require
`record-approval.next` everywhere except `work-3` / `next`.

Save the emitted draft files into `draft/` and reopen them from the same
project directory.

```sh
mkdir -p draft
jq -r '.files | keys[]' plan.json | while IFS= read -r file; do
  mkdir -p "$(dirname "draft/$file")"
  jq -ej --arg file "$file" '.files[$file]' plan.json > "draft/$file"
done
coordinatorctl --format json author . --draft > reopened.json
jq -en --slurpfile plan plan.json --slurpfile reopen reopened.json '
  ($plan[0].files == $reopen[0].files) and ($plan[0].choices == $reopen[0].choices)
'
```

Expect `true`.

## Optional correction wait

If your register does not use the codes `submitted`, `draft` and `withdrawn`, add
`statuses: {submitted: LODGED, draft: IN_PREP, withdrawn: PULLED}` to
`record.revision` with your own codes. Examples still name the state, such as
`"status": "draft"`.

The default route above sends `changes-requested` straight to an ending.
Because `packs/copies/service.yaml` declares `record.revision` with
`statusField` set to `disposition` and `submittedAtField` set to
`submittedAt`, you can opt into waiting for a later submitted revision of the
same record before returning to a fresh review.

A new revision number alone cannot reopen the review. If the register marks
the revision as submitted but its `submittedAt` predates the request for
changes, Coordinator holds the run for attention. Once the applicant has
resubmitted and the register shows the new submission time, a recovery
operator can use `retry-same` to read the record again. The original
correction deadline still applies.

```sh
jq '
  (.placements[] | select(.id == "work-2")).correctionWaitSeconds = 604800
  | (.endings[] | select(.from == "work-2" and .exit == "changes-requested")) |= {
      id,
      from,
      exit: "correction-overdue",
      label: "Correction overdue",
      followUp: {office: "intake", work: "Follow up the overdue correction."}
    }
' choices.json > choices-correction.json
mv choices-correction.json choices.json
coordinatorctl --format json author . --plan > plan-correction.json
jq '{rehearsalBlocker: (.rehearsalBlocker // null), overdue_exit: (.points[] | select(.from == "work-2" and .exit == "correction-overdue") | .exit)}' plan-correction.json
```

Expect `rehearsalBlocker` to be `null` and `overdue_exit` to be
`"correction-overdue"`. Save the files from `plan-correction.json` into
`draft/` and reopen with `coordinatorctl --format json author . --draft`.

```sh
jq -r '.files | keys[]' plan-correction.json | while IFS= read -r file; do
  mkdir -p "$(dirname "draft/$file")"
  jq -ej --arg file "$file" '.files[$file]' plan-correction.json > "draft/$file"
done
```

## Rehearse, promote, check, test, package and reopen

All values below are synthetic rehearsal data. They never call a live
register, review office or custody service, and they prove no real grant or
document retrieval.

Trying to promote before writing `examples.json` fails as expected with
`coordinator.pack.read`.

```sh
coordinatorctl --format json author . --promote
```

Generate `examples.json` covering a twice-corrected approval with one
disposition and one function receipt, grant refusal, correction expiry,
negative decision, cancellation, superseding and timeout. In `examples.json`,
predict only `recordId` and the decimal post-disposition `revision` (`"4"` in
`correct-twice`, `"2"` in `grant-refused`) for `work-4`. The runtime command
always supplies `applicationId` directly from the posted disposition receipt.

```sh
jq -n '
  "00000000-0000-4000-8000-000000000021" as $rec
  | "00000000-0000-4000-8000-000000000101" as $doc
  | "00000000-0004-4000-8000-000000000001" as $rcpt
  | def read($ver; $vid; $cd; $fp; $copy):
      {id:"work-1",query:{recordId:$rec},result:"next",
       output:{requestId:$rec,version:$ver,reviewFingerprint:$fp,proposedCopy:$copy,
               documentId:$doc,versionId:$vid,contentDigest:$cd,
               granteeSubject:"citizen-recipient-42",granteeKind:"human",
               internalNote:"do-not-disclose"}};
    def decide($copy; $vid; $cd; $result; $after):
      {id:"work-2",
       query:{proposedCopy:$copy,documentId:$doc,versionId:$vid,contentDigest:$cd,
              granteeSubject:"citizen-recipient-42",granteeKind:"human"},
       result:$result}
      + (if $after == null then {} else {response:{status:$result,afterSeconds:$after}} end);
    def approve: {id:"work-3",query:{requestId:$rec},result:"next"};
    def grant($rev):
      {id:"work-4",query:{recordId:$rec,revision:$rev},result:"next",
       output:{receiptId:$rcpt,recordId:$rec,revision:$rev}};
    def grant_refused($rev; $code):
      {id:"work-4",query:{recordId:$rec,revision:$rev},
       result:"refused",refusalCode:$code};
    def ex($id; $reads; $end):
      {id:$id,start:{requestId:$rec},
       events:{"copies.submitted":{"/data/recordId":$rec}},
       reads:$reads,ending:$end,office:"intake"};
    "00000000-0000-4000-8000-000000000201" as $v1
  | "00000000-0000-4000-8000-000000000202" as $v2
  | "00000000-0000-4000-8000-000000000203" as $v3
  | "sha256:0000000000000000000000000000000000000000000000000000000000000001" as $d1
  | "sha256:0000000000000000000000000000000000000000000000000000000000000002" as $d2
  | "sha256:0000000000000000000000000000000000000000000000000000000000000003" as $d3
  | "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1" as $f1
  | "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2" as $f2
  | "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3" as $f3
  | {project:{id:"reviewed-copy",label:"Release a document"},examples:[
      ex("correct-twice"; [
        read("1"; $v1; $d1; $f1; "Residence certificate, version 1"),
        decide("Residence certificate, version 1"; $v1; $d1; "changes-requested"; 86400),
        (read("2"; $v2; $d2; $f2; "Residence certificate, version 2") + {revision:{status:"submitted",afterSeconds:86400}}),
        decide("Residence certificate, version 2"; $v2; $d2; "changes-requested"; 86400),
        (read("3"; $v3; $d3; $f3; "Residence certificate, version 3") + {revision:{status:"submitted",afterSeconds:172800}}),
        decide("Residence certificate, version 3"; $v3; $d3; "approved"; 86400),
        approve, grant("4")
      ]; "end-1"),
      ex("grant-refused"; [
        read("1"; $v1; $d1; $f1; "Residence certificate, version 1"),
        decide("Residence certificate, version 1"; $v1; $d1; "approved"; null),
        approve, grant_refused("2"; "custody.document-not-ready")
      ]; "end-7"),
      ex("correction-overdue"; [
        read("1"; $v1; $d1; $f1; "Residence certificate, version 1"),
        decide("Residence certificate, version 1"; $v1; $d1; "changes-requested"; 86400),
        (read("1"; $v1; $d1; $f1; "Residence certificate, version 1") + {result:"correction-overdue",revision:{afterSeconds:604800}})
      ]; "end-3"),
      ex("rejected"; [read("1"; $v1; $d1; $f1; "Residence certificate, version 1"), decide("Residence certificate, version 1"; $v1; $d1; "rejected"; null)]; "end-2"),
      ex("cancelled"; [read("1"; $v1; $d1; $f1; "Residence certificate, version 1"), decide("Residence certificate, version 1"; $v1; $d1; "cancelled"; null)]; "end-4"),
      ex("superseded"; [read("1"; $v1; $d1; $f1; "Residence certificate, version 1"), decide("Residence certificate, version 1"; $v1; $d1; "superseded"; null)]; "end-5"),
      ex("undecided"; [read("1"; $v1; $d1; $f1; "Residence certificate, version 1"), decide("Residence certificate, version 1"; $v1; $d1; "pending-at-limit"; null)]; "end-6")
    ]}
' > examples.json
```

Promote the draft, save the checked procedure into `checked/`, copy the
installed pack beside it, then check, test, package and reopen.

```sh
coordinatorctl --format json author . --promote > checked.json
mkdir -p checked
jq -r '.files | keys[]' checked.json | while IFS= read -r file; do
  mkdir -p "$(dirname "checked/$file")"
  jq -ej --arg file "$file" '.files[$file]' checked.json > "checked/$file"
done
cp -R dependencies.yaml packs checked/
coordinatorctl check checked --deny-warnings --explain
coordinatorctl test checked
coordinatorctl package checked --output package
coordinatorctl --format json author checked --draft | jq '{ok, examples: (.choices.examples | length)}'
```

Expect seven passing fixtures, a package under `package/`, and
`{ "ok": true, "examples": 7 }` when reopening `checked`.

## Before live use

1. Replace `packs/copies/actions.contract.json` with the output of
   `bregctl generate actions` for your register project. Replace
   `packs/copies/submitted.schema.json` with the event schema that
   `bregctl generate schemas` writes for the hook that announces a document request.
   Copy `type` and `dataschema` from `bregctl hook sample` into `eventType` and
   `dataSchema` of the start.
2. Replace the synthetic `central` policy digest in `packs/copies/service.yaml`
   with the compiled digest from `caseworkctl explain`.
3. Confirm your register writes the `submitted` marker in `disposition` and
   an authoritative RFC3339 timestamp in `submittedAt` (or update
   `record.revision` in `packs/copies/service.yaml` to match your register).
   Only a higher revision marked `submitted` within `correctionWaitSeconds`
   starts a fresh review.
4. Run `coordinatorctl project lock .` to renew the digests in
   `packs/copies/pack.yaml` and `dependencies.yaml`. Check that it names only
   the files you changed.
5. Configure real `copies` (BReg), `review` (Casework) and `custody`
   (`service-function`) connections in your runtime deployment config.
