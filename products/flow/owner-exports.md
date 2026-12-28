# Configure a question for an office

A clerk files a renewal. The register sends a signed event and the office
answers a question about the filing. Flow can ask this question with a read
profile and a producer profile. It has no grant to approve or change the licence.

Use a development checkout with the [local prerequisites](integration/README.md)
and one set of installed binaries. The commands below start in the checkout
root. Set `BIN` to an absolute directory containing `flow`, `flow-host`,
`rstack`, `caseworkctl`, `casework`, `bregctl` and `breg`. The development
operator also needs PostgreSQL 17 with PostGIS and `FLOW_PG_BIN` set to the
directory containing `initdb`. Keep that directory on your path.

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
For example, the question shows `registrationNumber`. The office receives
the protected subject separately. A `no-visit` outcome discloses no finding.

## Choose the mapping version

`flow export` uses the mapping's `apiVersion` for the provider document.
Keep `capabilityVersion: 2` in a `flow/mapping/v1alpha1` file. For a
[v1alpha2 mapping](mappings/renewal/casework.v1alpha2.json), use
`id.registrystack.org/formats/flow/mapping/v1alpha2` and omit
`capabilityVersion`. The output uses `flow/provider/v1alpha2`. Supply the
same native owner explanation for either version.

Omit `settlement` and `reconciliationIntervalSeconds` for a read. For a
v1alpha2 office task, confirm that the owner can reconcile a request by
its key before choosing `"settlement": "by-key"`. Set
`reconciliationIntervalSeconds` to a positive interval within
`windowSeconds`. The renewal review example uses 30 seconds. The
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
Before using real records, have the register owner restrict each profile
to the rows its callers may access or confirm that they may access all rows.

Review the register fields and their classification with the owner. This
read includes a proposed expiry. Keep `proposedExpiry` on the proposed
list. It must not be used as evidence of the current expiry. The officer
should see only the registration number in this procedure.

## Change the native policy and the question

In `owners/casework/casework.yaml`, edit the `premises_inspection` entry
under `reviewPolicies`. Give the policy a new version string, such as
`'2'`, and a label that describes the question. Keep the existing two
settlements and queue. In `mappings/casework.json`, change the value of
`operations.ask[0].contract.settings.version` to the same string.
In `project/processes/service.bpmn`, select that version on the
`flow:call` whose policy is `premises_inspection`. Leave the event version
alone. You can rename the `inspect` step if you update its BPMN references,
conditions and the corresponding step and response keys in every example.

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

The comparison should identify `ask` as changed. Check its policy digest,
permitted input, result fields by status, required origins, recipient and
purpose in the new provider document. Review the projected calls shown by
`inspect` with both owners. A change to a field, outcome, decision table,
guard or effect needs a fresh review. The export command refuses an
existing output file. Use a fresh path and compare before replacing an
approved file. Preserve exact bytes, including the final newline.

## Have the operator verify and run the reviewed package

Give the operator the candidate directory, the two approved export
digests and the approved package digest from the last command over
your institution's review channel. The operator should independently
check the received files against the approved digests. Set `APPROVED`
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
Check the two operation names, the two office outcomes and zero writes
on both filings. A changed contract, plan or grant must stop activation.
Keep the previous package and installation available for in-flight work.

For a separate installation, use the [host and migration guide](README.md)
and the [installation schema](generated/installation/installation.v1alpha1.schema.json).
The operator binds the exact provider bytes and digest, endpoint, audience,
role, profile and credentials for each allowed selection. Credentials,
paths and raw owner reports stay out of BPMN and provider files.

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
Use it for ordinary Record projections, immediate actions and configured
Casework forms. Declare every required public action input. Protected
approval evidence is populated separately. A string's minimum length is
part of its contract, including when it exceeds one character. Compare
the regenerated input bounds, projected result fields, action revision,
effect names and approval requirements with the receiving owner.
For each action, pin its guard at the same revision as its definition.

Other wire protocols still need a separately reviewed provider document.
For example, the [delivery exercises](integration/delivery.md) select
document policies and contact directories in the operator installation.
The register and office exporter does not issue Render, Documents,
Messaging or receiver credentials or derive those contracts. Authored
examples of those protocols exercise the adapter but cannot establish
native export reproducibility for those products.
