# Require independent answers before approving a review

The permits officer needs two verified answers about one application revision.
Public places reports whether the site is free. Fire safety reports access,
capacity and conditions. Each receives only the venue and date as business
fields. A free site is no reservation.

Inspect the [project](casework.yaml) with `caseworkctl check` and
`caseworkctl --format json explain`. Under `street_event.requiredAnswers`,
each key names an answer policy. Its version and digest pin the policy and
its dependencies. Changing the office, its deciding team or its result schema
requires reviewing that binding again.

## Submit the review

Use the same trusted producer, subject, initiator and original
`firstSubmittedAt` for the questions and the approval. For a three-day limit,
send each timed question with `expiresAfterSeconds` set to `259200`. This
policy also accepts two and four days. Read both results with the original
request bindings. Only the `found` outcome from each office qualifies.

Set `context.mode` to `submitted`. The snapshot has two members.

- `display` has the exact fields listed in the approval's `displaySchema`.
  Copy each question and result field under its original name. Add the fee
  band and proposed attendance from the application and its assessment.
- `answers` is keyed by `public_places` and `fire_safety`. Each entry carries
  the original `requestId`, `resultId` and `submissionDigest` from that
  verified answer.

The Rust client exposes `ReviewAnswerSubmission` and `ReviewAnswerReference`.
Calculate the submission digest over the whole request including both members.
Keep that original request for recovery. Reviewers see the display fields.

## Handle a refusal or missing evidence

Only a free site and clear access match the approval display. An inability
to assess, a missing response, a different revision or a changed value cannot
provide the required evidence. If a retained answer becomes unavailable during
review, approval is blocked. An officer can still refuse with a private reason
and a separate public explanation of up to 128 characters.

The service issuing the permit must check the approved revision and compare
attendance with capacity when it commits. Casework verifies the office
answers. It does not issue a permit or book a site.
