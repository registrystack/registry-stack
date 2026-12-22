# Standalone review project

Use this source-neutral project to submit bounded context to Registry Casework under a selected
review policy, wait for its result, and withdraw explicitly on timeout or operator cancellation.
The project needs no Base Registry Engine connection and creates no registry effect.
`procedure.bpmn` holds the routes and the fourteen-day limit. `workflow.yaml` binds each step to its
operation and data.

From the repository root:

```sh
coordinatorctl check products/coordinator/examples/standalone-review --explain
coordinatorctl test products/coordinator/examples/standalone-review
```

The workflow input uses the `casework.submit-review-request/v1` contract: a `policy` selection,
subject, requester reference, and reviewer context. Select a policy by ID by default; include both
version and digest when an exact policy is required. Casework freezes a concrete PolicyBinding
at first acceptance. Completion must match that accepted binding, subject, and submission digest.
Retries preserve the original request and key, including its original policy selection. Casework
owns reviewer authority, policy validation, and terminal outcomes.

## When a decision counts

`submit` exposes `result`. `await-result` uses
`completion: {step: submit, name: result}` with `cutoff: completedAt` for up to fourteen days
within a thirty-day run deadline.

- A decision counts if Casework recorded it at or before the fourteen-day limit and Coordinator
  reads it before taking the timeout route. The run finishes `review-result`. An outage can delay
  that read without making an on-time decision late.
- A decision recorded after the limit never finishes `review-result`, even if Coordinator first
  reads it days later. The run takes the timeout route.
- Timeout and operator cancellation take separate withdrawal paths through
  `casework.cancel-review-request/v1`. Each finishes with the receipt Casework returned. Only
  `cancelled` shows that the request was withdrawn. `already-terminal` shows that it had already
  ended, with the result Casework recorded. An approval in that receipt does not count as an
  on-time approval. Repeated cancellation preserves durable cleanup.
- If the thirty-day deadline ends the run first, the run has no outcome. The `Review office`
  handover asks for a check of the review request in Casework and stays open, because only
  Casework can confirm what happened to it.

`Review office` is a synthetic name for this example. Before you deploy, replace its label and work
text under `workLists` and `deadlineFollowUp` with the office that checks unfinished reviews. The
name assigns no person and grants no access.

## Connect Casework

Use `type: casework-review-producer` for the runtime connection. Its profile and producer must
match the Casework declaration, and its ordinary service identity must be independently admitted.
It accepts no task authority. Pending reads default to 900 seconds. Optional authenticated
completion wake-ups bring an eligible read forward without bypassing the durable floor or
providing trusted decision data. Unavailable, refused, invalid, or mismatched evidence cannot
become a negative business outcome. Inspect held work and recover under the original deadline.

Choose the policy from the owning Casework project's `caseworkctl check` report under
`policyBindings`. Use its ID for default selection, or its complete ID, version and digest for
strict selection. The offline fixtures exercise exact synthetic bindings; those digests are not
deployment values. Configure the matching trusted producer, service credentials, completion
destination, and Coordinator access profiles. A producer profile lists in `subjects` the
service-account subject of one trusted backend client, and an operator policy lists the
named operators it serves; Coordinator refuses a token for any other subject and any token
carrying `act`. The calling backend must already have authorized the review subject and
requester reference for the person concerned, because Coordinator does not compare them with
the caller's subject. The template contains synthetic HTTPS endpoints and secret references.
Adapt it outside the package and follow the [deployment runbook](https://docs.registrystack.org/operate/coordinator/).

Offline fixtures check results, timeout, cancellation, and races with synthetic replies. Three of
them read an approval a day after the limit: `approved-before-limit-read-late`,
`approved-at-limit-read-late` and `approved-after-limit-read-late`. Only the last takes the timeout
route. `run-deadline-leaves-review-open` checks the handover.
Maintained Casework-client HTTP checks and Coordinator PostgreSQL checks cover the independent
boundary, correlation, durable waits, and cleanup. None of these imply a Base Registry Engine application or
Messaging delivery.
