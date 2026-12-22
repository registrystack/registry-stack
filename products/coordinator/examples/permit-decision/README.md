# Check a permit decision

Does an approval on day ten count?
The permits office allows 14 days for a decision.
An approval goes to assessment for advice on conditions before the register records it.
A refusal goes straight to the register.
If the wait expires, the permits office checks what happened to the officer's task.

From the source checkout, use the matching development build of `coordinatorctl`.

```sh
coordinatorctl check products/coordinator/examples/permit-decision --explain
coordinatorctl test products/coordinator/examples/permit-decision
```

The eight synthetic cases run without contacting a service.
In `cancelled-before-decision` the office closes the request without approving or refusing the permit.
In `reply-on-day-ten`, the review is pending on day seven.
Messaging accepts a reminder asking the office to check the current reviews.
The template receives no applicant information. Acceptance does not prove delivery.
In `review-times-out`, the submission is uncertain. The review still expires on day fourteen.
In `run-deadline`, the final read is delayed until the overall limit. The office has outstanding work and no reminder was submitted.

In a copy, change the stop timer from `P14D` to `P7D` in `procedure.bpmn`.
Checking fails because the reminder must come before the stop.
Try `P8D` for the stop and test again.
The `reply-on-day-ten` case now reaches `review-timed-out` instead of `approved`.
Restore `P14D` if the decision still counts.
If the office adopted eight days, keep the late reply and change the expected path, outcome and follow-up to match `fixtures/review-times-out.yaml`.
Keep the expected reminder receipt, remove the expected approval output and set the expected elapsed time in both cases to 691200 seconds.

The timer limits this review wait.
The 30-day limit in `workflow.yaml` covers the whole run.
Both time limits refer outstanding work to the `permits` operator list.
Before deployment, verify that the permits office can find that list and that Messaging authorizes the sender, template and destination.
Casework records the decision time and the register controls the write.
The fixtures prove neither permission to write nor the actual state of a permit.

## Allow a late decision

The example leaves this option off. If the office allows a decision after the review times out,
add this line inside the existing `review-timed-out.followUp` in `workflow.yaml`.

```yaml
lateDecision: {from: await-review, policy: accept-late, limit: P2D}
```

The reviewed record must show that it was submitted. By default, Coordinator
looks for `submitted` in `data.domainData.status`. If your register uses another
field or code, add `statusField: lifecycle` and `submittedStatus: LODGED` to
that line, with your own names. Change the comparison in `submitted_route` in
`functions.rhai` as well. If the field is missing or holds any other value, the
officer cannot authorise a late decision.

Review the changed workflow and [bind its revision to a separate officer](https://docs.registrystack.org/reference/coordinator-configuration/#late-permit-decisions).
Keep the recovery operator separate. A late result alone cannot start work.
The officer must check the case and [authorise a linked run](https://docs.registrystack.org/operate/coordinator/#handle-a-late-permit-decision).
The office has at most two days from that admission to finish the linked work.
The original outcome stays `review-timed-out`.
Keep evidence of the register outcome and the notice to the applicant.
The day-seven reminder to staff cannot serve as that notice.

## What the register checks

The officer reviews one application ID, revision and content digest.
Both decision calls send the application ID, activity and site from the original read.
The [permit register](../../../platform/examples/service-previews/permit-review/project/registry.yaml) checks the activity, site and submitted status in the same transaction as the write.
Its profiles prevent changes to the reviewed fields. Keep those protections when adapting this example and guard any additional fields the officer reviews.

Both `approve` and `refuse` set `ifUnchanged: read-application`.
Coordinator obtains the Action's target condition from BReg, then reads the application again.
The record must still match the revision the officer reviewed.
Even if someone changed the site and put it back, the new revision stops the write.
Check the application and arrange a fresh review when the run reports `target-conditions-mismatch`.

BReg checks the saved condition at commit, so a later edit also prevents the write.
Recovery reuses that condition. A successful receipt must identify the same
application and show a newer revision. The offline examples check the receipt.
The live check requires an authoritative read from the same register.
