# Check a permit against two office answers

This is version 2 of the synthetic [event register](../event-permits/README.md).
It keeps the same register, filing identity, submission hook and conditional
`issue_permit` Action. Use a separate development installation to test it.
Both versions own issuance for the same application. Do not install them as
competing writers.

From the repository root, inspect the project and its Action inputs.

```sh
bregctl check products/breg/examples/event-permits-cross-office
bregctl explain actions products/breg/examples/event-permits-cross-office
```

## File and read a revision

The clerk uses the same profile, scope and signed purpose as in version 1.
Supply `attendance` as an integer from 1 to 10000 on both submission and
resubmission. The submitted event contains no attendance or applicant details.
The original `permit_review` projection stays unchanged. The service client
`permit-worker` with `registry:events:read` can select
`permit_review_attendance` to read the additional field.
When the reader already has the previous revision from the trusted notice,
it can use the same profile and select only the following fields.

```text
$select=status,venue,day,socialLevel,attendance,firstSubmittedAt,submitterIssuer,submitterClaim,submitterSubject
```

This projection omits `replacesRevision`. The notice still identifies any
revision this application replaces.

Use the application's exact ID and numeric revision from the event. Bind the
review subject to the canonical JSON digest of `recordId`, numeric `revision`,
`venue`, `day` and `attendance` together. The subject version is the decimal
revision string. Preserve the verified initiator and the original filing time.
Only the venue and day belong in either office's question.

## Bind the decision to the answers

Configure the `municipal` authority for the version 2 municipal review project.
Check that the installed `street_event` policy matches the pinned version and
digest and verifies the retained answers from `public_places` and
`fire_safety` for this same submission. The submitted review snapshot has
exactly two members.

- `display` contains `venue`, `day`, `attendance`, `band`, `site`, `access`,
  `capacity` and `conditions`.
- `answers` maps each required policy ID to its own `requestId`, `resultId`
  and `submissionDigest`.

The review authority verifies the original answers. BReg checks their
references in the approved submission and reconstructs the displayed facts
from the locked application and the Action inputs. Keep the entire approved
submission, including the outer request and interval for a timed review.

## Issue and read back the permit

Supply the version 1 issuance inputs plus `site`, `access`, `capacity` and
`conditions`. Only a free site and clear access qualify. BReg copies the
approved capacity to the application and checks the stored attendance against
it in the same transaction that creates the permit. A limit of 240 allows
240 attendees and refuses 500. The approved conditions stay intact.
A finding that a site is free does not reserve it.

After a committed receipt, use the permit effect's ID and revision 1 with
the `permit_readback` profile and the service's read scope. This profile can
read revisions of the create-only permit. It grants no list, edit or general
application access. Use `get_record_revision` and validate the response with
`BRegCreationRevision::from_document`. Check the application, band, site,
access, capacity and conditions against the approved issue request.
The creation revision's `createdAt` supplies the recorded issuance time.
Release only the permit reference, capacity, conditions and issuance time
to an authorised template. Keep the revision's audit references private.
