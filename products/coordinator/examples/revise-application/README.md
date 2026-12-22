# Review a corrected application

An officer asks twice for changes before approving revision 3.
The applicant submits corrections through the application service.
Coordinator reads the same application again and asks Casework to review the new revision.

From the source checkout, use the matching development build of `coordinatorctl`.

```sh
coordinatorctl check products/coordinator/examples/revise-application --explain
coordinatorctl test products/coordinator/examples/revise-application
```

All six offline cases use synthetic replies. In `fixtures/correct-twice.yaml`,
`expect.messages` requires one notice to the permits office for revision 3
with the third decision's result ID. The other five cases require no notice.
Messaging acceptance leaves delivery unconfirmed.

To check the rule on a copy, change `reviewedRevision` in the expected
notice to `"1"` and rerun the test. It fails at `/expect/messages/0` even
though the simulated Messaging reply still says `queued`.

## Start one run for each application

Start the run once, when the applicant first submits. Choose one idempotency key
for the application and keep it. If the reply is lost, repeat the start with the
same key, input and workflow revision to get the same run. A new key starts
another run.

Do not start a run for a correction. The open run reads the application again
and finds the new revision.

For an application that starts as a draft, give the first submission its
own BReg record hook. On a patch, require both a missing submission time
before the change and a submitted status afterwards. The first submission
can be revision 2 or later. If the record starts submitted, use a creation
hook for that event.

Keep the timestamp field populated while corrections are in progress.
Replace its value with the new submission time when the applicant resubmits.
Clearing it would let the next submission fire the first hook again.
Coordinator recognises a retry by its event ID. A new event of the same type
with a new ID starts another run.

## Two separate 14-day limits

The officer has 14 days for each decision. If the officer requests changes,
the applicant has another 14 days from the recorded decision time to submit
a higher revision. All visits share the original 30-day run limit.

In `procedure.bpmn`, follow `changes-requested` to `await-revision`. Its timer
leads to `correction-overdue`. The `wait-for-revision` binding names the original
read and review request. Coordinator repeats that read of the same application,
so the trace shows `read-application` once for the visit even when it polls
several times. The successful read supplies the next review directly.

The register must return a positive decimal `data.revisionId`.
The binding selects two fields inside `data.domainData`. Here `statusField`
selects `status` and `submittedAtField` selects `submittedAt`. For a register
that calls these fields `lifecycle` and `lodgedOn`, put those names in the
binding and use `data.domainData.lifecycle` in the review transform.

The binding expects the codes `submitted`, `draft` and `withdrawn`. If your
register uses others, add them, compare with your submitted code in the review
transform and use your codes in the fixtures:

```yaml
statuses: {submitted: LODGED, draft: IN_PREP, withdrawn: PULLED}
```

Quote a code that looks like a number. Leave out `draft` or `withdrawn` if the
register has no such state. Codes must match exactly. A missing or unlisted code
does not count as a submission.

A submitted revision needs an RFC 3339 timestamp no earlier than the officer's
request. An earlier submission, an unreadable time, an unchanged revision, a draft
or a withdrawal keeps the wait open. If nothing newer arrives by the limit, the
permits office takes over. `revisionFinding` on the run says whether a newer
revision was `revision-unrecognized` or `revision-before-request`. A failed read
cannot establish a missed submission.
A submission recorded exactly at the limit still counts if visible on the
final read. The fixture's optional `at` on a repeated successful read simulates
a delay in observing the register.

- In `fixtures/correction-overdue.yaml`, the officer requests changes on day 3.
  The register still shows revision 1 on day 17. The permits office looks for a
  newer version in the register, then asks the applicant for the correction.
- In `fixtures/correction-run-limit.yaml`, the applicant resubmits on day 12.
  The next officer requests changes on day 16. The run limit wins on day 30.
  The permits office checks the application and any outstanding review.
- In `fixtures/no-answer.yaml`, the office checks the original Casework task.
  Ending a wait does not cancel that task.

The remaining cases cover rejection and a refusal of register access.
