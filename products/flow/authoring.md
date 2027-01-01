# Configure a service offline with Registry Flow

Bring the approved exports, the operator’s role and connection names, and the business rules.
You can start from a blank request. The optional permit exercise illustrates a common mapping error.
Start in an empty directory with the `flow` executable on your path.
You need no source checkout, Rust, network connection or credentials.
Keep notes and comparison copies outside the project directories.

```sh
flow --version
flow help --format json
```

Use `v1alpha2` for the project, provider exports, mappings, examples and installation.
The CLI writes `FlowReport` in the same version.
If `inspect` lacks `--at` or `--scaffold`, ask for the matching authoring build before continuing.

## Start with one request

```sh
flow init draft
flow test draft
```

Open `draft/flow.yaml` and follow `request` to `processes/request.bpmn`.
The start uses `local.request`.
Its schema in `contracts/requests/request.schema.json` accepts an empty object.
Everybody who signs in can start a live request.
To let somebody else start it, [change `callers`](#say-who-may-start-the-flow).

Check that one example from `draft/examples` ran and passed.
Its `input` is `{}` and its list of `events` is empty.
It expects no calls, the route `start` then `received`, the end `received` and output `{}`.
To try a failure, change only `expect.end` to `other`, repeat `flow test draft`, then restore `received` and retest.

## Say who may start the flow

Write one line in `flow.yaml`:

| Who starts it | What to write |
| --- | --- |
| Everybody who signs in | `callers: {page: {}}` |
| People with a role | `callers: {page: {roles: [officer]}}` |
| Another system | `callers: {machine: {roles: [partner-library]}}` |
| People and another system | `callers: {page: {roles: [officer]}, machine: {roles: [partner-library]}}` |
| A date | `callers: {schedule: {...}}` with `asService`, and `flow:scheduled` in the diagram |
| An event | Nothing. The start in the diagram names the event. |

A date needs a `v1alpha2` project. The [starts example](examples/starts/flow.yaml) has each kind.
For a page, the operator connects Session to Flow once.

`flow check draft` answers with one sentence for each flow, for example
`"request" can be started by anybody who signs in.`
Compare the role names with the service while you write:

```sh
flow check draft --service service.yaml
```

## Optional v1alpha2 call exercise

Use a separate starter to see what is available before a call and on each exit.

```sh
flow init intake --template waiting-room
flow inspect intake --at accept assess
flow inspect intake --at accept ok --format json
flow inspect intake --at accept manual --format json
flow test intake --trace
```

In `intake/processes/accept.bpmn`, `assess` passes `start.finding` to `classify`.
Compare `authoring.at.references` on the two edges. Only the `pass` route
through `ok` can use `assess.acceptedFinding`. In `intake/examples/clear.json`,
change `advanceSeconds` from `1209600` to `1209599` and repeat the test.
The expected end is one second away. Restore the full wait and retest.
The blocked example goes straight to `referred`.

## Connect the blank project to your own service

Use the operator's aliases and the exact provider identities in the approved files.
Put each original export in `draft/contracts/providers/<provider>.json`.
Declare the aliases together under `connections` in `draft/flow.yaml`.
Each entry maps a local alias to the export's `provider` value.
When the service has several BReg, Casework or Evidence projects, use the ID of the project in `service.yaml` as the alias. A role names its access profiles under the same ID.
Keep the operator snapshot outside the project. Give the project its own ID.
When the operator has assigned a process ID, use it for the manifest key, BPMN process ID and example `process` together.

Run `flow inspect draft`. Identify the event and the read that belongs to it.
The next commands illustrate the form with one register export.
Substitute the process, alias and operation names you just found.
You can do this without opening any other project.

```sh
flow inspect draft --at request start --scaffold register.application_submitted
# Complete the event edits and update the invented input.
flow check draft
flow inspect draft --at request finish --scaffold register.read
```

1. **Start.** Apply the proposed message and event definition together with the start fragment and namespaces.
   Keep the node `start` and the edge `finish`. For an event, remove `callers` from that process.
   Move the local request schema outside the project once its last use is gone.
   Update `examples/received.json` with invented input of the declared shape, including any required revision.
   Keep the original route and end for this check. Ask the operator to bind the event before deployment.
2. **Read.** Choose one settings tuple. Set the process's `asService.role` to the assigned role and
   `asService.products` to the aliases it must call. Follow the proposed edge edit.
   Supply a destination for every status. Inspect the successful **edge** with `--at` to see which fields become available.
   In the register example only `current` provides the application. Handle `superseded` and `withdrawn` separately.
3. **Review and act.** Scaffold the office operation on the successful edge.
   Check the source of the subject, initiator and every displayed field together.
   A proposed value and a confirmed fact can share a type. Follow the export's `origins` and `basis`.
   Inspect the approval edge before mapping any conditional write.
   Route other outcomes to their own destinations. The owner verifies the approval and record version.

A scaffold leaves the files unchanged. An incomplete draft groups snippets, companion edits and open questions.
Resolve the business choices and write the examples yourself.
A complete preview has passed the loader and example checks in memory.
Save its unified diff outside the project, inspect it and apply it to a disposable copy using the paths in the diff.
Check and test that copy. Regenerate the preview whenever the originals change.

When discovery is partial, fix the indicated source or export and inspect
the same point again. The checker tries up to 16,384 input substitutions
per process, prioritizing the requested point. If `complete` is false,
read the blocker before treating an empty list as a lack of choices.
Each suggested input is checked with the other mappings in place. Recheck
after every edit, especially when two inputs must refer to the same filing.

## Update an earlier v1alpha2 draft

Update the source declarations and
re-export the provider before approving its new digest. The checker refuses the
old spellings. Keep the same values and units.

| Where | Earlier draft | Current v1alpha2 |
|---|---|---|
| Evidence installation | `selectorProfile` | `subjectSelectorProfile`, the exact owner-issued identifier |
| Wallet offer or presentation | `expirySeconds` | `walletExpirySeconds` on the provider's evidence selection and on the installation's selection and operations grant |
| Proposal wait | `maximumWaitSeconds` | `maximumProposalWaitSeconds` |
| Named HTTP operation | Transport inferred from `effect` | Set `http.type` to `fixed-read` for a restricted GET or `direct` for a direct mapping |

A direct mapping requires `effect` set to `read` or `write`. A fixed read accepts
only GET and omits `effect`. The project's separate `httpRequests` declarations
still require `effect` and have no transport tag. If a diagnostic asks for
`http.type`, check the approved provider contract before selecting the transport.
Review changes with the operator before replacing an installation pin.

For tools that consume `flow inspect --format json`, read `control.type`
(`items` or `repeat`) and the signed `utcOffsetSeconds` on each preview slot.
The runtime history API still uses `offsetSeconds`. In a decision review,
`table.xmlId` and the `xmlId` of each input and output column retain the XML
spelling. The decision and rule IDs still use `id`. Keep the DMN source unchanged.

| DMN hit policy | DMN aggregation | Report policy |
|---|---|---|
| `UNIQUE` or omitted | none | `unique` |
| `ANY` | none | `any` |
| `FIRST` | none | `first` |
| `RULE ORDER` | none | `rule-order` |
| `COLLECT` | `COUNT` | `collect-count` |
| `COLLECT` | `SUM` | `collect-sum` |

## Write success and refusal examples

Create one JSON file per case in `examples/`. Use the starter's envelope.
Supply `input` and an ordered list of synthetic `events`. Each reply names its `step` and `response`.
Use the exact outcome codes and only fields available for that outcome.
An `advanceSeconds` event moves time. Only the owner response can establish expiry.
Use `flow test intake --trace --format json` to see qualified step paths.
For repeated work, distinguish each arm, item and pass. For example,
`site_path/survey[A]/reassess[2]/ask` identifies the second visit for site A.
At a [merge with a return arrow](activities.md#ask-again-in-the-same-run),
`again[2]/review` names the second review. For a direct step in one round,
`review[2]` also works in events, expected calls and the expected route.
Include an example that returns in the last round and takes the drawn exit.
In a drawing with rounds, use `field = null` with a default arrow to test for
a missing optional value.
Keep requests in send order even when responses arrive in reverse order.

Independently specify each route and what the office should see.

- Under `expect.calls`, list `step`, `operation`, exact `values` and applicable `policy`, `initiator` and `deadlineSeconds` in send order.
  A refusal that stops at review should have no later write call.
- Under `expect.disclosures`, key by task and assert `operation`, `recipient`, `purpose`, `settings`, `fields` and `verifiedInitiator`.
- Include `expect.route` in visit order, `expect.end` and the complete public `expect.output`.
  Use `expect.rule` for a single-code decision and `expect.values` for named results.
  For multi-output tables, compare the ordered IDs in the report's `matchedRules` too.

Run `flow test draft --format json`. Compare the passed, failed and skipped counts with the files you intended to run.
Only passing simulations cover outcomes. Two statuses on a shared edge count separately.
An invalid source can leave coverage unknown. An empty suite fails `test`.
A simulated commitment sends nothing. Use `flow review draft` to check disclosures and effects with the owner,
then `flow check draft --target office.json` if you have the snapshot.
Once the owner accepts the proposal, `flow build draft --output package` writes a new package and reports its digest.

## Optional permit exercise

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
   Casework controls who can decide. Keep the existing gateway and its four routes.
   Only `approved` supplies `receipt`. Only `rejected` supplies `publicReason`.
   The other routes are `superseded` and `withdrawn`.
4. Only approval supplies `review.receipt` for `issue.approval`.
   `read.application` is also a reference, but it identifies the application.
   The register needs the receipt for that application and band to consider `issue_permit`.
   A committed Action supplies the permit.
   A refusal publishes the public reason and skips issuance.

Check each field's `basis`, the outcomes on which it exists and any required `origins`.
A proposed value cannot establish a confirmed fact.
In a `v1alpha2` provider contract, an input with `basis: proposed` and no origin takes any answer from outside, such as a field of an HTTP reply.
For a project request, write `basis: proposed` in `flow.yaml` and in the provider contract.
A gateway can route on a proposed value, so an answer from outside can decide whether the flow changes a register.
Put a review before the Action where a person must decide.
To test this receipt rule, change only the `approval` input in `issue` to `from="read.application"`.
Run `flow check permits`. The `flow.mapping.origin` diagnostic points to the consuming input.
Restore `from="review.receipt"` and check again. When multiple verified sources remain, choose the correct record and version with the owner.
An incomplete search leaves that decision open.

## Check the result with the owner

```sh
flow check permits
flow test permits --format json
flow review permits
```

Compare `examples/approved.json` and `examples/refused.json`.
Check the expected calls, end and public output with the office.
Simulations exercise only those routes and create no task or permit.

Ask the owner to name the recipients, fields, authority for each action, maximum demand and possible endings.
A proposed value may still choose a route, so it can decide whether a later request runs.
`flow review` names each such value, the branch and whether the contract requires an office decision.
It follows default routes, tables, calculations and called procedures.
It does not name a value that only selects which record is read.
`flow check` accepts these routes. Ask the owner whether the value may decide this.
If you have an earlier copy called `previous`, run `flow review permits --against previous`.
Read the other changes as well, because a route without a condition can also lead around an office.
Compare the displayed baseline digest with the independently approved one. A local copy carries no proof of approval.
If it cannot be read, correct the path before comparing.

## Check an installation from source

This optional step is for the operator. From the repository root, use the
pinned Rust toolchain and a directory you own. The `flow` installer includes
`flow-host`. The smaller `flow-checker` installation supplies only `flow`.
If the matching host is already on your path, run just the last two commands.

```sh
export FLOW_BIN="$HOME/.local/registry-flow/bin"
scripts/install-local.sh --only flow --profile dev --install-dir "$FLOW_BIN"
export PATH="$FLOW_BIN:$PATH"
flow-host --posture development --installation "$PWD/products/flow/examples/installation/installation.yaml" check
flow-host --posture development --installation "$PWD/products/flow/examples/installation-v2/installation.yaml" check
```

Both examples should pass without a runtime, database or credentials. Use an
absolute path in a trusted directory with no symbolic links. The first example binds a register read.
The second binds a fixed HTTP lookup.

By default the check validates substitution syntax and defers checks that
need the substituted values. Use `check --environment` in the intended
process environment to evaluate those values as startup would. Keep
`apiVersion`, `kind` and secret references literal. The check verifies the
declared secret providers without fetching secrets. Startup still verifies
the installed exports, bindings and permissions.

That check reads the installation alone, and its last line says so. Before you
start the host, name the runtime file too:

```sh
flow-host --posture development --installation "$PWD/installation.yaml" \
  --runtime "$PWD/runtime.yaml" check
```

This also checks the runtime file, opens the package and the service file it
names, and compares the package with the installation. It needs no secret. It
finds, for example, a missing `workLimits` and states the numbers to write. Add
`--environment` when one of the files takes a value from the environment.
Otherwise the check warns that it did not compare the package.
A program that reads `--format json` finds the same answer in
`packageCompared`: rely on `ok` for the package only when it is `true`.
Startup still opens the provider contracts and the credentials, which this check
does not.

## Compare one installation

Ask the operator for a snapshot for this service.
For the local development host, the operator runs this with their own files and a fresh output path. Request a fresh snapshot after a change to grants, installed handlers or approved exports.

```sh
flow-host --posture development --installation "$PWD/installation.yaml" \
  catalogue --service "$PWD/service.yaml" --for-check "$PWD/target.json"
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

An invalid local project needs a source fix even when the target is missing.
Both text and JSON use exits `0` for success, `1` for a rejected input or mismatch,
`2` for command syntax and `3` for an operational error such as an unavailable export.

## Compare the values with a document or message template

A provider contract names the values of a document or message step. The
template that receives them belongs to another project, with its own data
schema. Export the templates of that project and compare:

```sh
registry-document-generation generate templates documents --output documents.json
notificationsctl generate templates notices --output notices.json
flow check permits --template-contracts documents.json --template-contracts notices.json
```

The check refuses an unknown template, version or locale, a required value
that the step does not send, a value that the template does not accept, and
a type, length, range or code list that the template would refuse. It leaves
out `issuedAt` and `application`, which the host adds to the request. Patterns,
formats and the length of a reference stay with the owner's own check.

A schema that takes its rules from others with `$ref`, `allOf`, `anyOf` or
`oneOf` is compared only in the part that it states itself. The report lists
such a step under `notCompared`. An export can be 32 MiB large.

An installation can connect a value to another name in the template. When only
such a connection could make the names fit, the check gives the warning
`flow.template.renamed`. Use the same names on both sides, and add
`--deny-warnings` to require it. The report also lists the steps that no export
covered under `notCompared`.

For a service that names these projects in `service.yaml`,
`rstack service check` exports the templates and makes this comparison itself.
There, a template or version that the service does not have is an advisory
warning, because another office can own it.
