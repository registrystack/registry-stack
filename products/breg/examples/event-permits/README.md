# Issue one permit for the reviewed submission

A counter clerk files an event application. A worker can ask the municipal
office for a decision and register a permit for the exact revision it
approved. This example uses invented identities and data.

Check the project and inspect a synthetic notice from the repository root.

```sh
bregctl check products/breg/examples/event-permits
bregctl hook sample products/breg/examples/event-permits --event application_submitted
```

## Configure the two connections

Bind the `submissions` destination to an authenticated receiver with a
restricted delivery ceiling. Bind the `municipal` review authority to a
trusted Casework service and its producer credential. The sample uses the
[municipal project](../../../casework/examples/municipal-review/casework.yaml),
producer `registry`, source namespace `events` and profile `producer`.
The producer's subject is `permit-worker` at
`https://identity.municipal.example.test`. It needs `casework:request`.
If the installation uses another issuer, check the policy again and pin
its new digest in the project before activation.

## File the application

Grant the human clerk the `counter` profile and `registry:events:file`.
Only a clerk authorised to verify the level should receive this scope.
For this development example the issuer must also supply the purpose
`event-permits` in the signed `registry_purpose` claim. Map the runtime’s
`authentication.authorityClaims.purpose` to that claim. This limits the
clerk’s session to the purpose configured for the filing desk.

1. Call `save_draft` with `venue` and `day`. Keep the returned application ID.
2. Request the application's target condition. Invoke `submit_application`
   with that condition, `applicationId`, `venue`, `day` and the optional
   verified integer `socialLevel`. The service records the human issuer,
   principal claim and subject from authentication and stamps the filing time.
3. To correct a submission, use `resubmit_application` with a fresh condition
   and the complete new values. Omitting the level clears it. The application
   ID and first filing time stay fixed. The service records the new submitter
   and the previous revision. To withdraw instead, call `withdraw_application`
   with `applicationId` and its condition.

A committed submission queues `application_submitted`. Use `data.recordId` and
`subject.recordRevision` to locate the submitted revision. On first submission,
`data.values["replaces-revision"]` is `null`. A replacement carries the previous
revision number in that field. Saving a draft, withdrawing and issuing do
not match this hook.

## Review and issue

The `permit-worker` client needs `registry:events:read` for `permit_review`.
Read the application and require the exact submitted revision before opening
a review. Use the protocol's canonical JSON digest of an object containing
`recordId`, numeric `revision`, `venue` and `day`. The subject has source
`events`, type `application`, the record UUID and the decimal revision as
its version. Copy the recorded initiator and first filing time. Send only
`venue`, `day` and the calculated `band` in the submitted snapshot. Keep the
verified level at the register. A missing level cannot authorise issuance.

After approval, use `permit_issuer` with `registry:events:issue`. Supply
`applicationId`, `band`, `approvalRequestId`, `approvalResultId` and
`approvalSubmission` to `issue_permit`. The last input is the original
review creation request serialised as a JSON string. For a timed review,
keep the entire wrapper including `request` and `expiresAfterSeconds`.
Protect the original input and the creation receipt.
The register reads the result from the configured authority and checks
the binding again under the application lock. Issuance updates the
application and creates a permit with unique application and approval
keys in the same transaction.

Persist the client's prepared Action bytes, inputs and idempotency key before
dispatch. If the response is lost, use `lookup_action_receipt` with these
original values. A new condition would refer to a different write. A human
inspector with `registry:events:inspect` can list permits independently.
