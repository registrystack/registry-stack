# Check a permit process offline with Registry Flow

Trace the approval a register needs to issue a permit and see where a refusal stops the process.
Start in an empty directory with the `flow` executable on your path.
You need no source checkout, Rust, network connection or credentials.
Keep notes and comparison copies outside the project directories.

```sh
flow --version
flow help --format json
```

If `inspect` lacks `--at` or `--scaffold`, ask for the matching authoring build before continuing.

## Start with one request

```sh
flow init draft
flow test draft
```

Open `draft/flow.yaml` and follow `request` to `processes/request.bpmn`.
The start uses `local.request`.
Its schema in `contracts/requests/request.schema.json` accepts an empty object.
A live request needs an authenticated machine caller with the `intake` role.

Check that one example from `draft/examples` ran and passed.
Its input and simulated responses are both `{}`.
It expects no calls, the route `start` then `received`, the end `received` and output `{}`.
To try a failure, change only `expect.end` to `other`, repeat `flow test draft`, then restore `received` and retest.

## Trace an approval to its source

```sh
flow init permits --template permit
flow inspect permits
flow inspect permits --at permit_issue issue
flow inspect permits --at permit_issue review --scaffold offices.review
```

In `permits/flow.yaml`, follow each connection alias to its export in `contracts/providers`.
Look for starts under `events` or `requests` and calls under `operations`.
Choose all settings from one variant.
For another service, start from its owners' reviewed exports and grants.

1. In `processes/issue.bpmn`, the `register.application_submitted` event at version `1` supplies `recordId` and `revision`.
   The host verifies the event source.
   The process asks to call `register` and `offices` as `permit-worker`.
2. `register.read` selects the `permit_review` projection.
   For a current application, the register confirms the application reference, venue and day.
   The local decision table derives a fee band from the optional social level.
   A missing or unlisted level ends the process before review.
3. Compare the suggested task with `review`.
   The `street_event` review sends the subject reference, venue, day and band to `permits-office`.
   The initiator must come from the same read.
   Casework controls who can decide.
4. Only approval supplies `review.receipt` for `issue.approval`.
   `read.application` is also a reference, but it identifies the application.
   The register needs the receipt for that application and band to consider `issue_permit`.
   A committed Action supplies the permit.
   A refusal publishes the public reason and skips issuance.

Check each field's `basis`, the outcomes on which it exists and any required `origins`.
A proposed value cannot establish a confirmed fact.
To test this receipt rule, change only the `approval` input in `issue` to `from="read.application"`.
Run `flow check permits`, then restore `from="review.receipt"` before continuing.

## Check the result with the owner

```sh
flow check permits
flow test permits --format json
flow review permits
```

Compare `examples/approved.json` and `examples/refused.json`.
Check the expected calls, end and public output with the office.
Simulations exercise only those routes and create no task or permit.

If you have an earlier copy called `previous`, run `flow review permits --against previous`.
A local copy carries no proof of approval.
If it cannot be read, correct the path before comparing.

## Compare one installation

Ask the operator for a snapshot for this service.
The operator runs this on the host with their own files and a fresh output path.

```sh
flow-host --installation installation.yaml catalogue --service service.yaml --for-check target.json
```

Keep configuration, credentials and owner reports with the operator.
Place only `target.json` beside `permits` for the offline comparison.

```sh
flow check permits --target target.json
```

A match covers provider digests, settings, roles, event fields and limits visible at that snapshot's revision.
For a mismatch, check the selection and ask the operator about support and grants.
For an unresolved check, ask which evidence is missing.
Skipping the snapshot leaves compatibility unchecked.
The projection grants no authority and cannot prove current policy, service availability, a valid approval or a live write.
The operator still needs a current host plan and the owners still check each request.
