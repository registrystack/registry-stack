# Review and reuse a procedure

This exercise uses the offline `flow` binary from the [local installation
guide](README.md#check-a-project-offline). Work in an empty directory.
All examples use invented data. No service is contacted.

## Check the procedure and one caller

```sh
flow init rules --template classification
flow init intake --template waiting-room
flow check rules --deny-warnings
flow test intake --trace
flow summary intake
```

The `classify` procedure accepts a finding. Its two outcomes are `pass`
and `refer`. Only `pass` returns the field `acceptedFinding`. The caller
uses `assess.outcome` to choose a route. A clear finding reaches a
14-day wait. The example advances the clock by 1,209,600 seconds. A blocked
finding reaches `referred` immediately. Both traces include the call path.
A wait has no recipient and sends no request.
A return field always has a value. An optional value, such as a public reason,
can leave a service at its own end event but not a procedure.

The summary describes start roles, decisions, recipients, fields, limits and
endings for each service. Each external request counts once, even if delivery
requires several attempts. A recipient's maximum counts repeated calls on
one route. Different recipients can reach their maxima on different routes,
so their maxima need not add up to the total. Cancelling a run cannot recall
information already disclosed or reverse completed work at another product.

Use `flow inspect intake` to check the technical details, including the
procedure's inputs, returns and definition digest. A callable has no start
role, service grant or independent run deadline. Each admitted caller must
cover all providers it needs, including those used by calls at any depth.
The installed products still enforce their own permissions.

## Replace the local definition with a reviewed package

Export the checked supplier project. The package includes its source files
and examples. Review all of them before sharing it.

```sh
flow procedure export rules --output rules.flowpkg
```

To try the import, make a caller that has the same BPMN call and no local
`classify` definition. These commands leave the working examples intact.

```sh
mkdir -p pending/processes
cp -R intake/contracts intake/examples pending/
cp intake/processes/accept.bpmn pending/processes/
cat > pending/flow.yaml <<'YAML'
# yaml-language-server: $schema=https://id.registrystack.org/schemas/flow/project/project.v1alpha2.schema.json
apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: waiting_room, version: "2"}
processes:
  accept:
    file: processes/accept.bpmn
    callers: {machine: {roles: [intake]}}
connections: {office: desk.incoming}
YAML

flow procedure import pending --source rules.flowpkg --process classify \
  --alias classify --output reviewed
flow inspect reviewed
flow summary reviewed --against intake
flow check reviewed --deny-warnings
flow test reviewed --trace --format json
```

The alias must match the BPMN `calledElement`. The import command resolves
the outstanding call, checks the result and writes a new project outside
the original. It records the selected process and SHA-256 digest of the local
copy in `vendor/classify.flowpkg`. Compare that pin with the export command's
digest. The digest printed by the import command covers the whole new project.

To review a new supplier version, export to a fresh file and import it into a
new output directory using the same alias. Supply the previous project with
`--against` to see changed definitions, affected callers, authority and
exposures. A changed local package fails the pin check. No command fetches a
replacement or chooses a version for you.

## Choose a format

Use one profile for the project, provider exports and examples. Version
`v1alpha2` has separate generated schemas for the
[project](generated/authoring/project.v1alpha2.schema.json),
[provider](generated/authoring/provider.v1alpha2.schema.json),
[example](generated/authoring/example.v1alpha2.schema.json) and
[command report](generated/authoring/report.v1alpha2.schema.json).
The original `v1alpha1` examples keep their existing formats. For an ordered
example, give `events` as a list, possibly empty. Each entry supplies either
a positive `advanceSeconds` or both a step path and an object response.
An optional `startAt` uses an RFC 3339 instant with an explicit UTC offset.
The test command includes the simulated trace only with `--trace`.

## Wait before asking an office

For a fixed delay, keep `<timeDuration>P14D</timeDuration>` as in the
[waiting room](examples/waiting-room/processes/accept.bpmn). To wait for an
opening date, put a timer before the question and use an instant instead.

```xml
<intermediateCatchEvent id="opening">
  <timerEventDefinition><timeDate>2027-05-04T09:00:00Z</timeDate></timerEventDefinition>
</intermediateCatchEvent>
```

Use `<timeDate>start.readyAt</timeDate>` when the request supplies a confirmed
instant named `readyAt`. Each visit uses a wait slot. The entry process's
`runDeadlineDays` bounds the run, including calls to other procedures.
A date already past lets the run continue. At the run deadline the worker
stops. Only the office can confirm that a question expired.

In the [site visit](examples/renewal-sites/processes/visit.bpmn), only an
answer from `ask` can lead to `revisit`. If a route bypasses the question or
leaves it on expiry, direct that route to `unavailable`. Merging it with
answered routes still leaves the office without an answer for this visit.

## Inspect external work

Use the status link from the admission receipt to inspect one run. For a
v2 run, a caller with `read-all` also receives `occurrences`. A step inside
a bounded return shows its `round` in `details`, for example `round 2 of 3`.
Each round keeps its own key. The applicant sees one case for the run. The
`byState` counts include every reserved request once, even after retries.
The `byDisposition` counts cover requests with a recorded disposition.
An empty map means no matching work. A mixed wait reports `owner` at
run level. A wait solely for human tasks reports `office`.
`prevented` means that the request can have no further effect. It can also stand
for document access that was given and has ended, or for a document that was
removed. The evidence of the step then names it under `ended` or `removed`.
A cancelled run sends nothing more. A document that it stored stays, and the
entry of that step has its id as `document`. An access that it already gave stays. The
entry of that step then has `access` with the ids of `document` and `grant` and
the `expiry`. [Take it back](https://docs.registrystack.org/dev/operate/flow/#take-an-access-back)
if the person should no longer open the document. If a document is reserved and its file has
not arrived, the run waits until the upload deadline of Registry Documents and
five more minutes have passed. If that is later than the step's recovery time,
order another check then.

Each entry in `details` has an opaque correlation key. Compare it across
status reads of this run to follow the same request. The key cannot start
a request or retrieve its owner's records. The local step ID appears only
when the original checked definition and request are available. The
`cutoff` is the end of the current recovery window, or of the run while the
request has not left or an office has the task. Only the owner can establish expiry. If a connection
gives no answer now, `unanswered` names it as the project does and says since
when. A held request shows `reconcile` only with reconciliation
permission. A read-only operator sees `await-operator` instead.

The ordinary caller view, lookup lists and command receipts omit this
detail. v2 leaves `lastConfirmedStep` empty to keep the private occurrence
address out of responses. Reading a terminal output still requires
`read-result`. Earlier flows keep their existing status fields.

## Check opening hours through a fixed read

From the repository root, try the [district hours project](examples/district-hours/flow.yaml).

```sh
flow inspect products/flow/examples/district-hours --at opening lookup
flow test products/flow/examples/district-hours --trace
flow summary products/flow/examples/district-hours
```

The [provider export](examples/district-hours/contracts/providers/partner.hours.json)
defines a named GET operation. A caller supplies the district and time period.
The operator pins the endpoint, the export digest, the allowed network,
the response size and the operation grant in a separate
[installation](examples/installation-v2/installation.yaml). Use the
[v1alpha2 installation schema](generated/installation/installation.v1alpha2.schema.json).
Replace the example address with an approved test peer and restrict the
allowed address range to that peer.

The three examples simulate these routes. Only the installed test sends requests.

| Peer reply | Declared result | Ending |
| --- | --- | --- |
| 200 with a Boolean at `/available` | `found` supplies `open` | `listed` |
| 404 with `{"code":"district-unknown"}` | `absent` | `unlisted` |
| 503 twice, exhausting the approved attempts | `not-checked` supplies no opening information | `follow_up` |

The peer names the missing district in its answer, and `when` compares that
name. An empty 404 proves less. A server in between, or a wrong address, can
answer 404 too. Then the step takes "does not exist" for true. If the partner
names the thing in its answer, compare it. A mapped 404 or 410 without `when`
and without a required field from the body is allowed, but `flow check` warns with
`flow.external.unproven-refusal`, and the review and the summary tell the
approver. If the partner can only send an empty 404, accept the warning with a
reason in `check-acceptances.yaml`. Then `--deny-warnings` passes.

An answer in any other form, for example an HTML page, a redirect or a compressed
or oversized body, decides nothing. Flow reads again until the attempts are spent.
Then it takes `http.afterBudget`, and the log of the host names the connection,
the operation and the run. Many such lines for one connection mean that the partner
changed its answers or that the address is wrong.

The read can disclose both inputs on each attempt. A failed reply cannot
establish that the recipient saw nothing. Count up to two attempts for
one request. The provider explicitly reserves `http.afterBudget` for
exhaustion. A missing grant or a denial cannot establish
a business result. Map 404 and 410 explicitly. A default mapping applies
to otherwise unmapped 2xx responses. The operation cannot return
an approval receipt or grant authority to change a record.
