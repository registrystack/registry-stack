# Facility registry

This project combines ordinary record routes, an immediate Action that creates
a facility and assignment atomically, and durable Proposals for later changes.
Every permission and domain rule is authored in `registry.yaml`.

With BReg installed through `rstack` and Docker running, run these commands
in this directory.

```sh
rstack breg check .
rstack breg explain actions .
rstack breg explain proposals .
rstack dev start
```

On the first start, look for `register-facility` in the run report.
This journey in `dev-journeys.yaml` creates an operator, then registers
facility `FAC-EXAMPLE` and its assignment in one atomic Action. It reads
both records and checks that a reader from another district gets a 404
for the facility.

`bregctl check` reports an intentional related-disclosure advisory. The
`operators` related read uses the selected facility root profile, so review that
grant alongside direct operator access. This project gives both reads the same
jurisdiction claim and readable field set. Sharing a claim name does not prove
that linked operator rows meet the direct grant's boundary. The related read
applies the facility boundary; the direct operator grant does not restrict it.

Before serving requests, `rstack dev start` runs `tests/journeys.yaml`.
Follow `captureResults` to see how the test uses both registration results.
It also edits a deactivation Proposal, rejects a stale submission, recovers
the exact Submit and Apply commands and checks cancellation of a separate draft.
Deactivation needs no independent review. The separately authorized `applier`
reads the submitted Proposal before applying it because the ETag depends on
the caller and profile.

The `author`, `applier` and `reviewer` in `dev.yaml` are test callers.
`rstack dev stop` stops the services and keeps the records.
Run `rstack dev start` to resume. Use `rstack dev start . --clean` only if you
want to delete the project's managed data and start fresh.
[Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/)
explains the run report and token expiry.

## Optional independent review

With matching `casework` and `caseworkctl` binaries also on `PATH`, a facility run can submit
changes to a Casework authority for independent review. The `correct-address` journey freezes a
Rhai plan, sends it to the configured `casework` review authority, and applies it automatically
only after fresh approval. The registry independently checks current source authority and target
revisions. Startup, registration, reads, and no-review changes work without Casework.

The optional `supporting-document` PDF slot is projected as `supportingDocument`
under the reviewer's `get-review-context` grant. An empty frozen slot is `null`.
A populated field contains bounded metadata and a source download link; the
download reruns the complete context's current Record/Changes disclosure.
The reviewer needs no Proposal `get` or attachment read grant. The canonical
PostgreSQL journey uploads a synthetic document and downloads its exact bytes
with the maintained review-context client. For consent-sensitive deployments,
keep an authoritative Record/Changes projection that identifies the subject
whose current consent governs the review; document contents do not establish
that binding themselves.

Configure that independent authority in the runtime configuration. The authority must serve
the shared Review protocol and a compatible `facility-address-review` policy, with its own
authenticated reviewer access. The binding has this shape:

```yaml
reviewAuthorities:
  casework:
    endpoint: http://127.0.0.1:8100/
    profile: requester
    producerId: facility-registry
    recoveryDays: 30
    client: requester
```

`casework` matches the authority ID in `registry.yaml`. `profile` selects the
authority's producer profile, `producerId` names its trusted producer binding,
and `client` names the registered client used to authenticate.
`recoveryDays` bounds uncertain-submission recovery. Keep it no larger than
the Casework producer's `retention.receiptRetentionDays`: BReg retries
against a receipt that Casework keeps only that long. A submitted Proposal is
not evidence that application completed. An unavailable authority cannot
approve or apply the correction.

The editable scenario inputs are in `examples/inputs/`. The generated client
contract and promoted Proposal links determine available operations. This
starter contains no application console and needs no Registry Stack source tree.

Set the institution's registry identity and immutable source revision before
preparing a production package. Replace local callers with the institution's
OAuth claims and independently configured grants.
