# Configure a question for an office

A clerk files a renewal in Base Registry Engine (BReg).
The register sends a signed event and the office answers a question about the filing.
Flow needs a read profile on the register and a producer profile at the office.
It has no grant to approve or change the licence.

## Build the tools once

Use the [local prerequisites](integration/README.md) with PostgreSQL 17 and PostGIS.
Run as a regular user from the checkout root with PostgreSQL 17's `pg_config` on your path.
The offline checker alone cannot run the local services.
If you have already built the integration tools from this checkout, skip the build command.

```sh
export FLOW_PG_BIN="$(pg_config --bindir)"
export PATH="$FLOW_PG_BIN:$PATH"
products/flow/integration/build.sh
BIN="${CARGO_TARGET_DIR:-$PWD/target}/debug"
```

Use an absolute path if you set `CARGO_TARGET_DIR`.
Keep this shell open and use the same `BIN` for both services.
The build supplies `flow`, `flow-host`, `rstack`, `caseworkctl`, `casework`, `bregctl` and `breg`.

## Prepare a draft without an export

Create a private working directory. Pick a new name each time.

```sh
umask 077
D=$(mktemp -d)
mkdir -p "$D/project/contracts/providers"
cp -R products/flow/owners/licensing "$D/owners"
cp -R products/flow/mappings/enquiry "$D/mappings"
cp -R products/flow/examples/enquiry/flow.yaml products/flow/examples/enquiry/processes products/flow/examples/enquiry/examples "$D/project/"
```

The owners supply their native projects. The mapping files define permitted
purposes, recipients, outputs, sources and recovery budgets. Under
`operations`, each choice contains a Flow operation contract and two maps
from process-facing field names to public owner field names. The exporter
derives those fields from the native definitions. It takes the subject,
initiator, status and other protocol fields from the approved contract.
The contract of an action also says
[whether an office decides first](activities.md#say-whether-an-office-decides-first).
For example, the question shows `registrationNumber`. The office receives
the protected subject separately. A `no-visit` outcome discloses no finding.

For a flow without a filed record, leave `inputs`, `origins`, `requires` and
`initiator` empty or out of the office contract. The case is then
[the run itself](activities.md#ask-an-office-or-request-a-decision), and the
second map alone says what the office sees.

## Identify the mapping and its export

Use `id.registrystack.org/formats/flow/mapping/v1alpha2` as the mapping's
`apiVersion`. The [renewal mapping](mappings/renewal/casework.json) selects one
decision from the Casework explanation. `flow export` writes
`id.registrystack.org/formats/flow/provider/v1alpha2`.

Omit `settlement` and `reconciliationIntervalSeconds` for a read. For a
v1alpha2 office task, confirm that the owner can reconcile a request by
its key before choosing `"settlement": "by-key"`. Casework can. With this
settlement, an owner that keeps the key also gets
`"protection": "business-key"` and more than one attempt. Use `"protection": "none"` with one attempt only for an owner that
could act twice on the same request. Set
`reconciliationIntervalSeconds` to a positive interval within
`windowSeconds`. The renewal review example uses 5 seconds. The
offline export checks the mapping against the supplied definition.
The operator must still verify the installed owner's support and grants.

## Check the owners and make a comparison point

Keep owner reports with the operator and owners. Send only reviewed
provider documents to the process author.

```sh
"$BIN/bregctl" check "$D/owners/breg"
"$BIN/caseworkctl" check "$D/owners/casework"
"$BIN/bregctl" explain model "$D/owners/breg" --format json > "$D/register.json"
"$BIN/caseworkctl" explain "$D/owners/casework" --format json > "$D/office.json"
"$BIN/flow" export "$D/mappings/breg.json" --owner-report "$D/register.json" --output "$D/project/contracts/providers/breg.licensing.json"
"$BIN/flow" export "$D/mappings/casework.json" --owner-report "$D/office.json" --output "$D/first.json"
```

`bregctl check` warns about registry-wide access in the sample. The clerk,
inspector, read and write profiles have no row restrictions for some
operations. This enquiry grants Flow only `licensing_read` on the register.
The `licensing_write` profile belongs to a separate renewal example.
Review each profile with the register owner.
Limit it to the rows its callers may access unless the owner approves access to all rows.

Review the register fields and their classification with the owner.
Keep `proposedExpiry` on the proposed list.
It cannot prove the current expiry.
The officer should see only the registration number in this procedure.

## Change the native policy and the question

Work inside the copy at `$D` and keep the shell at the checkout root.
In `owners/casework/casework.yaml`, edit the `premises_inspection` entry
under `reviewPolicies`.
Set `version` to `'2'` and `label` to `Was the shop inspected?`.
Keep the existing two settlements and queue.
In `mappings/casework.json`, set `operations.ask[0].contract.settings.version` to `"2"`.
Keep the provider version at `"1"`.
In `project/processes/service.bpmn`, set `version="2"` on the
`flow:call` whose policy is `premises_inspection`.
Leave the event version alone.

```sh
"$BIN/caseworkctl" check "$D/owners/casework"
"$BIN/caseworkctl" explain "$D/owners/casework" --format json > "$D/updated.json"
"$BIN/flow" export "$D/mappings/casework.json" --owner-report "$D/updated.json" --against "$D/first.json" --output "$D/project/contracts/providers/casework.licensing.json" --format json
"$BIN/flow" export "$D/mappings/casework.json" --owner-report "$D/updated.json" --output "$D/repeat.json"
cmp "$D/repeat.json" "$D/project/contracts/providers/casework.licensing.json"
"$BIN/flow" inspect "$D/project"
"$BIN/flow" test "$D/project"
"$BIN/flow" build "$D/project" --output "$D/package"
```

The comparison should identify `ask` as changed.
In the test, expect `success.json` to end at `done` and `unavailable.json` at `inspect_unable`.
If the check fails after the edit, compare the policy version in all three files before building again.
Check the policy digest,
permitted input, result fields by status, required origins, recipient and
purpose in the new provider document. Review the projected calls shown by
`inspect` with both owners. A change to a field, outcome, decision table,
guard or effect needs a fresh review. The export command refuses an
existing output file. For a second edit, start with a fresh working directory and compare the results before replacing any approved file. Preserve exact bytes, including the final newline.

## Have the operator verify and run the reviewed package

Give the operator the candidate directory.
Send the two approved export digests and the approved package digest through your institution's review channel.
The operator independently checks the received files against the approved digests.
Stop if a digest differs and obtain the reviewed files again.
Set `APPROVED`
to the approved package digest including its `sha256:` prefix.

```sh
"$BIN/flow" verify "$D/package" --digest "$APPROVED"
python3 -u products/flow/integration/hosted.py enquiry --bin-dir "$BIN" --candidate "$D" --expected-digest "$APPROVED"
```

The published local runner takes the native projects, process and mappings
from that directory. It starts fresh loopback owners, reproduces both
exports, compares each with the supplied bytes and refuses a different
package digest. Only the operator's process handles disposable credentials,
the hook key and database settings. It runs the installed host through
capability checks, migration, plan, approval, activation and service.
Check that the procedure calls only `register.read` and `offices.ask`.
Both `inspected` and `no-visit` must show zero writes.
The exercise reads back each licence to check that the status is still `filed` and the expiry is unchanged.
A changed contract, plan or grant must stop activation.
Keep the previous package and installation available for in-flight work.

For a separate installation, use the [host and migration guide](README.md)
and the [installation schema](generated/installation/installation.v1alpha2.schema.json).
The operator binds the exact provider bytes and digest, endpoint, audience,
role, profile and credentials for each allowed selection. Credentials,
paths and raw owner reports stay out of BPMN and provider files.

## Check a decision that can change the register

Use the separate renewal example when the officer must authorise a change.
It uses the same executables and creates fresh local data.
Leave your inspection project in `$D` unchanged.

```sh
"$BIN/flow" test products/flow/examples/renewal
python3 -u products/flow/integration/hosted.py renewal --bin-dir "$BIN"
```

The approval should end at `done` and the refusal at `review_rejected`.
Check for one write on approval and zero on refusal.
The exercise reads back the expiry and status in both cases.
For the renewed licence it checks that the register stored the request and result identifiers from the officer's decision.
If either check fails, stop and compare the selected policy, the approval receipt and the register's write profile with their owners.

## Scope of the example and the exporter

The local `enquiry --candidate` exercise provisions the licensing
register, its filing event and the inspection queue. It expects one
`premises_inspection` question with the two illustrated settlements,
each routed directly to an end. The plan determines the task and end
names. Keep the fixture's owner IDs, provider paths, input names, queue
and staff roles when using this particular exercise. It verifies the
requested procedure and the resulting licence independently. A different
service can install its reviewed package directly with `flow-host`.
[Two independent directories](owners/directory-check/README.md)
illustrate a different setup with no licensing office.

`flow export` reads a native BReg model explanation or Casework report.
Use it for ordinary Record projections, immediate actions, proposal steps
and configured Casework forms. Declare every required public action input. Protected
approval evidence is populated separately. A string's minimum length is
part of its contract, including when it exceeds one character. Compare
the regenerated input bounds, projected result fields, action revision,
effect names and approval requirements with the receiving owner.
For each action, pin its guard at the same revision as its definition.

A whole-number input takes its range from the action's own schema and from
the `int-range` constraints of the fields it fills. `bregctl explain` states
the second as `storedRange`. Where the owner states no end, the contract
allows the numbers that JSON carries exactly, from -9007199254740991 to
9007199254740991. The register still checks each value. `flow check` compares
the contract with the form, so limit the question to the same range.
A whole number that Flow reads needs both ends. Add an `int-range`
constraint to the field before you select it.

The export checks the results a process can receive. An office contract
needs a status code for every decision of its policy. A decision that
returns a filing needs the code `changes-requested` and by-key settlement.
A code that promises a receipt or a required result cannot stand in for a
decision that gives none. When the policy gains a decision, the export
stops and names it until the mapping and the process handle it. The codes
`superseded` and `cancelled` report a review that ended without a decision.
An immediate action reports `committed`. It can also report `refused` and
`conflict` with by-key settlement. Then give every other output
`on: [committed]`, because a refused action saved nothing.
[Run a register action](activities.md#run-a-register-action) explains when
the host reports them.

### Export the steps of a proposal

A register action can work through a proposal: the process starts it,
submits it, waits for the review and, for a manual action, applies it. Use
a v1alpha2 mapping. In each step, name the action and the contract
version under `settings` and leave the contract's `inputs`, `outputs` and
`correlates` empty. The exporter writes the proposal handle, the results
and the types.

- `proposal-operation` takes `start`, `edit`, `submit`, `revise`, `rebase`,
  `retry`, `cancel` or `apply` under `proposal.command`. Select action
  inputs only for `start`, `edit`, `revise` and `rebase`.
- `await-proposal` takes a `wait` whose `applicationMode` matches the
  action. To [pass on the reason of a refusal](activities.md#wait-for-a-reviewed-change),
  write the output `publicReason`. It is the one output that the mapping may name.
- After `start`, state one origin for `proposalId`. The other two parts of
  the handle follow from the same step. Give all three yourself when that
  step uses other names.

`add`, `answer` and `message` carry a file or free text. Write those by
hand in a separate provider document and review them.

An exported `apply` gives no permission. The register accepts it only from a
caller with a separate Apply grant. A review policy can exclude the person
who asked. The office then refuses a proposal that a service account
submitted, and the register's report does not show this. The export repeats
the points that apply to it as notes.

### Contracts of other products

Other wire protocols still need a separately reviewed provider document.
For example, the [delivery exercises](integration/delivery.md) select
document policies and contact directories in the operator installation.
The register and office exporter does not issue Document Generation, Documents,
Notifications or receiver credentials or derive those contracts. Authored
examples of those protocols exercise the adapter but cannot establish
native export reproducibility for those products.
