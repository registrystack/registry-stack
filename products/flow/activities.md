# Configuring installed activities

Use a version 2 project, provider files and installation together. Start
with [an office question](owner-exports.md) or [a comparison across two
registers](owners/directory-check/README.md). Both guides regenerate the
provider files from native owner reports. A service team supplies the
process, its examples and the mappings approved by each owner. A host
maintainer supplies the adapters compiled into the installed binary.

## Review a selection

1. Obtain the provider name, version and exact reviewed bytes. Compare a
   fresh export with the approved version using `flow export --against`.
   A provider document describes what can be requested. The owner still
   decides whether the requester may use it.
2. Select an operation by alias and name. Select one complete set of
   settings from that operation. Use a user task for an office activity
   and a service task for an automated call. Name the producing step and
   field for every input. Keep separate occurrences distinct even when
   they return identical values.
3. Inspect the checked project with `flow inspect`. Check the role of
   each input, including prerequisites retained by Flow. A value from
   an application may be proposed. It cannot establish the registered
   value, identity of an officer or authority for a write. Constants
   require an input that explicitly allows them.
4. The operator binds each operation to a service role and profile. Keep
   issuer, audience, fixed endpoint and credential settings in the installation.
   Give operations with different grants or recovery rules different names.
   Check the installation against its [v1alpha1](generated/installation/installation.v1alpha1.schema.json)
   or [v1alpha2](generated/installation/installation.v1alpha2.schema.json)
   schema. Keep the approved provider digest next to its reference.
5. Compare `flow-host catalogue` with `flow-host capabilities`. The
   catalogue lists the operator's offers. Capabilities reports the selected
   steps after installation checks. A step marked `installed` has a local
   adapter and binding. Run `plan` for current owner checks before
   approving a deployment. The plan includes the selected profile, producer
   fields, constant markers, status codes, publication flags, deadlines,
   operation identity and recovery limits. A missing grant, unknown variant
   or inconsistent source stops installation.
6. Recheck the plan after an owner update. Preserve approved runtimes for
   open work. See [upgrading an installation](../../crates/registry-flow/README.md#upgrading-an-installation).

## Read a register

`read-record` selects exactly one register operation. A reader configured
to return one fixed status must export only that status. The operator fixes
the source, registry revision, route, dataset, record type, permitted
fields and one of the following selections.

The registry revision is the one that the contract was exported from. A
later revision of the register is no obstacle, as long as the fields, the
rights and the action that the step uses stay what the contract states.

| Selection | Inputs and result | Owner check |
| --- | --- | --- |
| Record | Typed ID, optionally an exact revision. Return the declared fields and any requested identity and revision. | Use the current row, pin the current revision, or read the retained revision under an explicit history grant. |
| Batch | Named ID inputs. Return the complete ordered set. | Every requested ID must resolve exactly once in the authorized dataset. |
| Relationship | A source ID and the installed relationship. Return its projected rows. | The source, path and destination must match the installed metadata. |
| Query | Mapped equality operands and a fixed snapshot choice. Return the declared rows. | Keep one cursor chain and enforce the page, row and byte bounds. A retained snapshot must keep its identity. |
| Search | Mapped equality operands. Return `one`, `none` or `several`, and the identity, the revision and the declared fields only on `one`. | Ask for at most two rows. Compare only fields that the register lets this service filter. |
| Proposal | A Proposal ID, a retained submission version or the specified target. | Pin the action and its definition. Keep the submitted values separate from the target Record. |

The success code and fields come from the selected contract. A concealed
row, wrong revision, repeated item, incomplete page or unavailable owner
cannot prove an empty set. A completed read retains its selected facts.
A new attempt at an unfinished read uses the original selection within its
budget. A later write requiring current evidence also needs an owner
condition at commit. A frozen display alone cannot establish currency.

In [stocktaking](examples/stocktaking/) inspect the current and historical
labels and retained Proposal status. In [the Proposal enquiry](examples/proposal-enquiry/)
the signed submission, verified party and exact target select one question.
Another submission has independent work. The enquiry grants no permission
to apply a Proposal.

### Find one record

A search looks for the one record whose fields have the given values. Its
contract comes from [the export](owner-exports.md#find-one-record-by-a-field).
Give each result its own path:

- `one`: exactly one record matches. Its fields are confirmed by the
  register, as in a read by ID. A later register action can change this
  record, and an office can receive it.
- `none`: no record that this service may read matches. The register can
  hold one that it hides from this service. It does not say so, and neither
  does Flow. Do not tell a person that no such record exists. If the process
  then files a record, only a unique rule in the register itself keeps a
  second one out.
- `several`: more than one record matches. The run keeps nothing of them.
  Ask for another value or send the case to an office.

A person can type any number. The register confirms the record that it
found. It does not confirm that the number belongs to the person who gave
it. Compare another fact, or let an office decide, before you show or change
anything for that person.

The register compares text exactly. Capitals, spaces and accents count, so
`b-12` does not find `B-12`, and `B-12` with a space at the end does not
either. Flow changes nothing in the value. Say in the form how to write the
number. A text that the register cannot look for finds nothing: one with a
control character, one of more than 1024 bytes, one that is shorter or longer
than the field allows, or one shorter than the register's minimum for a
search. A value that is not a record ID finds
nothing in a reference field. Write an ID in lower case. A missing right, an unknown field or a field
that the register does not let this service search never gives `none`. The
step stops, and the run says why.

The answer holds for one moment. A repeat of the step after a stop returns
the kept answer. While the register is away, the step asks again within its
limits, as every read does. A later action changes the found record only if
nobody changed it since the search.

The operator selects `lookup` in the installation and names the record type,
the route, the dataset, the compared fields, the outputs for the ID and the
revision, and the returned fields. The access profile needs `list` on the
record type, the compared fields under `filterableFields` by their field ID,
the returned fields as readable fields, and pages of at least two records.
If a later step changes the found record, the profile also needs `get`,
because the action reads the record again by its ID. `flow export` notes
this need. The host names the grants when the register refuses them.

The value travels to the register in the address of the request, under
`$filter`. A proxy between Flow and the register can write addresses to its
access log. Turn that off, or treat the log as personal data.

### Wait for a reviewed change

In the [address example](integration/proposal_address/README.md), a signed
submission starts one run. Carry the Proposal ID, submission version and
revision from the same read. `await-proposal` checks settlement with BReg
even if the applied event never arrives. A wake alone proves no change.

For automatic application, wait for `applied`. For manual application, only
a caller with a separate Apply grant can act on `ready-to-apply`. Select
`proposal-operation` with `command: apply`. The host checks BReg's current
Apply link. Check settlement again. A read-only service keeps waiting while
an authorized clerk applies the change. Send the resident's notice only
after `applied`.

## Ask an office or request a decision

`ask-an-office` and `request-decision` select one installed Casework policy
by ID, version and digest. Map each permitted display field, outcome and
result field. Check requiredness, types, code sets, string and byte bounds
against the native form. A missing optional value stays absent. The
protected subject and initiator come from verified filing information.
The service principal opens work under the producer profile. Casework
controls queues, staffing, signer eligibility and the settlement time.

| Activity | Settlement and permitted successor | Evidence |
| --- | --- | --- |
| Question | An answer supplies the projected result. An unable outcome follows its own route without a finding. | Use the specific request, round, policy, submission and result under its named evidence role. An answer cannot approve a mutation. |
| Decision | Map the policy’s approval and rejection outcomes. Only the matching approval can support a guarded write. | All required signers must agree on the result and file versions. An intermediate signature leaves the request open. |

Use `shownFiles` for explicitly selected prior files. Check each field
and index against its answer role and frozen version. A write that relies
on a displayed file must bind that exact evidence in its BReg approval
guard. Private notes stay with the owner. An optional public reason may
be omitted. Only an authorized result with a guaranteed field may make
that field mandatory at an end event.

The approval reference must be the configured receipt field. When named
`receipt`, it remains reserved for that use. The installation checks its
projected codes against the policy’s actual approval outcomes. Withdrawal, replacement and expiry
cannot count as approvals. On a lost response, recover the original
Casework acceptance before polling the exact request. Only a verified
owner expiry can take a timer boundary. A contract or identity mismatch
blocks the run. See [the repeat visits](examples/renewal-visits/) and
[the inspection with attachments](examples/inspection/).

### Return a filing for correction

An open supplement keeps its assignment and deadline. A formal return
settles the review as `changes-requested` under an explicit Casework policy.
In the [licence example](integration/formal_return.py), Notifications sends the
public reason, approved instructions and any examples to the verified
initiator. Keep private notes with Casework. This route ends without a
licence write.

Set the v1alpha2 hook's `predecessorField` to the projected registry field ID
(`replaces-revision` here). The record API spells it `replacesRevision`.
The signed value is null for the first filing and the returned revision
number for a correction. An absent field cannot establish a first filing.
The corrected filing starts a new run and the next round of the same work,
preserving the initiator and first submission time. Casework enforces the
return limit and escalation queue. Only a fresh approval for the corrected
subject can support a write.

After cleanup, Flow uses the protected link to ask Casework for the original
signed result. Casework checks eligibility again. Repeating the same corrected
filing returns its admission receipt. If the plan lists the earlier run in
`unavailableReviewReturns` or a run reports `return-proof-unavailable`, ask
Casework to verify the original return and its availability. Do not file a
second application to replace missing evidence.

## Check evidence or request a credential

Bind the issuer, audience, purpose and filing to the verified applicant.
The [Evidence example](integration/evidence_journey/README.md) uses four
separately granted operations. Keep credentials and private proofs out of
process outputs.

| Operation | How to interpret the result |
| --- | --- |
| `check-evidence` | Only `verified` supplies a Boolean answer and its validity interval. A verified false answer differs from `not-established`. If the source stays unavailable, this example blocks after two attempts. |
| `request-presentation` | Wait for the holder. Handle `declined`, `not-verified` and `presentation-expired` separately from `verified`. |
| `offer-credential` | With `until: issued`, wait for `issued` or `offer-expired`. An `offered` result alone proves no issuance. After a lost reply, look up the original operation. |
| `check-credential-status` | Check the selected credential again after a wait. Branch on `current`, `suspended` or `revoked`. Missing evidence cannot establish that the credential is current. |

## Run a register action

`run-registry-action` selects an immediate BReg action by name and
definition revision. Bind each required public input and every declared
effect. Supply a business identity from the named producer. The operator
binds any target reads and conditions, the action profile and any approval
requirements. Protected request and result IDs come from checked evidence.
BReg verifies the conditions, approvals and affected rows in its own
transaction. The `committed` result requires the matching effect names,
IDs and revisions. A proposal acknowledgement has no such effect.

An action that changes a record needs its ID from a step of the same run
that read, created or changed the record. No read is needed after a step
that created it. Take the ID from the step that changed the record last.
BReg makes the change only if the record still has the revision of that step.
When the ID comes from an action, the access profile of the changing step
must be able to read the `field` of the target.
An action with an approval still needs a read of the record.

In [inventory](examples/inventory/), two steps open distinct slots. Flow
reserves known keys for consecutive unconditional uses of the same
action together before sending the first request. A duplicate anywhere in
that group blocks the group without spending its otherwise unused keys.
Each successful creation remains a separate BReg commit. The transfer
updates both balances in one BReg action. A stale second condition prevents
both changes. Do not rely on transactionality across separate actions.

`exclusiveKey` names the input that identifies the case. Flow reserves its
value for the first step that uses it, and no other step can use the same
action with that value, in another run or in the same one. Leave `exclusiveKey` out when a later run may change the register for
the same case again, such as a second report about one well. Each step still
sends its request under its own key, so a repeat after a lost reply changes the
register once. The contract keeps `protection: business-key`. An action that
rests on an office's decision needs `exclusiveKey`, and so does an action for
each item of a list.

If a response is lost, look up the original command. A repeat requires
confirmed absence, durable owner uniqueness and remaining time and
attempts. A refused identity stays spent. Never change the key to
escape an uncertain result. Verify the original receipt before resuming.

A refusal stops the run unless the contract gives it a path. To give it
one, add `refused`, `conflict` or both to the `status` codes and route
each code in the process:

- `refused` covers a business rule of the register, such as a failed
  action guard or field rule.
- `conflict` covers a change that no longer fits the current state of the
  register, such as a stale revision or a failed condition. A value that
  must be unique but is already registered, and a referenced record that
  does not exist, also give `conflict`. So does a business key that another
  step holds, in another run or in the same one. Flow then sends nothing to
  the register. The other step can still be waiting, its change can have been
  refused, or its run can be cancelled before it sends. Then nobody made the
  change. Tell the person to ask the office or to file again, and not that
  somebody else changed the record.

`flow check` warns for each of the two codes that a register action can report
and that has no path. Such a run stops and a person has to end it. Keep the
warning if a person shall decide each case.

Flow reads a record again before it sends the change. If somebody else changed
the record since the run read it, Flow sends nothing and takes the `conflict`
path. The business key is then free for another filing. Without that path the
run stops with `condition-refused`.

Two runs can each hold a key that the other one needs next. With a `conflict`
path both take it. Without one both stop, and a person has to cancel one of
them. A cancelled run frees only a key whose request was never sent.

A `conflict` path can tell the person who files that such a record exists.
Say only what that person may know. A refused filing also uses up its
business key. If the key holds only values that the person typed, such as a
licence number, one refused filing can block the rightful person. Put a
value that is new for each filing, such as a filing number, in the key.

The contract needs by-key settlement, and every other output has
`on: [committed]`. After a refusal by the register the host settles the original
command under its original key. Only the register's confirmation that
nothing was saved, and that nothing can be, becomes the result. A receipt
found there is a normal `committed` result. A timeout, a lost reply, a
refused login or any other answer follows ordinary recovery and never the
refusal path. The business key stays spent, so the refusal path cannot
repeat the action with that key. Correct the request under a new identity.

## Make a project-defined HTTP request

Define the request in `httpRequests` and select it with `http-request`.
The operator must enable the matching `directHttp` variant and review the
recipient, purpose, effect, methods, network and limits. An `unrestricted`
destination lets the project choose the URL within that policy. It cannot
use the host's bearer token. Bearer authentication requires a fixed
destination and verified TLS.

The [search](integration/http_requests/search/flow.yaml) example sends
multipart data and maps a bounded JSON response. Its read budget can end
in `not-checked`. The [submission](integration/http_requests/submit/flow.yaml)
example maps a URL, method and JSON fields. Its manual write gets one send.
Both examples return proposed values. A remote field called `approval`
cannot authorize a registry change. For an unresolved write, follow the
[officer procedure](README.md#close-an-unverified-write).

## Notify a system

`notify-a-system` has no settings. Bind `eventRef` and `record` directly
to the two distinct references in the signed start. The profile covers
one receiver. Use a numeric loopback address for the installed receiver.
This restriction keeps the local notification adapter within the operator's
deployment boundary. The only installed success is `acknowledged` with `ack`
equal to the original event reference. The receiver cannot accept
arbitrary process data or return a business rejection on this protocol.
A simulation that assumes such a rejection cannot be installed.

In [the two-receiver example](examples/notify-pair/) the library and
transit receiver each keep a separate receipt. A lost reply triggers a
lookup at that same receiver. With lookup-only recovery, a missing or
inconclusive receipt leaves the send unresolved. A repeat requires an
explicit duplicate protection contract at the receiver and a matching
negative lookup. A different event, acknowledgement or destination must
stop the normal route.

## Render, store, grant and send

These four activities can be selected independently. Start with the
[delivery configurations](integration/delivery.md). The operator compares
the owner settings, templates, policies and allowed recipients with the
installed choice before approving the plan.

The built-in v2 host supports settlement by key for eligible messages.
It cannot use that settlement method for rendering, storing a version or
granting document access. A successful offline simulation does not establish
an installed handler. Check the operator's target before using those steps.
The [reservation upload recovery procedure](../../crates/registry-flow-delivery/README.md#recover-a-reservation)
applies to the original worker.

### Render a document

For `render-document` select `documentType`, `template`, `version` and
`locale`. Document Generation selects a template by document type, so the two names
must agree. Pin the package digest. Authorize the renderer only for the
mapped template fields and the confirmed `issuedAt` instant. A render
cannot turn a proposed date into a confirmed fact.

A `rendered` PDF yields a content reference, digest, byte length and
`mediaType` code `pdf`. The process does not receive PDF bytes. Verify
the digest and type before accepting a result. A letter can finish here.
A later store can claim only the exact authorized bytes. An interrupted
run retains the original staging until the remaining authorized consumers
finish or the run terminates.

### Store a document

For `store-document` choose `policy` and `custodian`. Pin the custody
policy version and digest. Supply `application`, `content` and the
permitted label, if any. Select one `contentRole` for the originating
render or one confirmed Casework result with an authorized `fileField`.
A repeated field must identify a single retained file version. The
Casework producer needs current access to retrieve it.

The store reserves a version, receives the upload and checks the content.
For a Casework source, `fileField` must match the named result slot that
supplies `content`. A linked grant and its notice must use the exact
store policy, version, digest and custodian. Check these links before
activation and check the owner’s receipt again on use.

A pending check cannot support a grant. Only `ready` permits use of the
document and version. Route `rejected` separately. After a lost response,
lookup observes the original reservation or version. Upload needs its own
dispatch authorization. See [content lifetime and recovery](../../crates/registry-flow-delivery/README.md)
for multiple stores, denied access, partial uploads and migration.

### Grant access to one person

For `grant-document-access` choose the policy, `selector`, `granteeKind`
of `human` and `expiryHours` from 1 through 8760 in decimal whole hours.
Choose a duration within the policy’s `maximumGrantExpiryHours`. Both
`plan` and `apply` check this limit with Document Store for the proposed plan.
The operator pins the directory and custodian. Map the application and
the document and version from the same authorized ready result. An
existing version needs a directory entry explicitly covering both IDs.
No messaging operation or phone number is required.

The custodian establishes the actual reader, active grant and expiry.
Only `active` yields the grant reference and expiry instant. Compare
them with the permitted person, version and interval. A substituted
reader, expired grant or revoked access cannot qualify. Read back the
original receipt and current authorization after an interruption.
A retry cannot extend the approved access period. If the limit falls,
the worker can still check a saved grant on restart. Document Store
applies the current policy to every new grant and issuance receipt lookup.

### Send a message

For `send-message` choose `sender`, `template`, `version`, `locale`,
`selector` and `evidence`. Supply the application and approved template
fields. A protected directory resolves the address. It binds the
recipient to the authenticated caller or event scope. A document notice
also requires the exact document and grant roles, custodian, policy and
duration. The installed document notice requires delivery evidence
and a reporting SMS transport so the worker can verify access again
at delivery. A matching phone number cannot authorize another recipient.

For a document notice, set `access.expiryHours` to the grant duration,
at most 720 hours (30 days). Flow sends the original grant expiry as
the message deadline, including on retry. Notifications requires the time
remaining at acceptance to fit its configured `payloadRetentionDays`.
If that period is shorter, choose a grant duration that fits it.

Email, SMTP and SMS can report acceptance. A reporting SMS can instead
wait for delivery. The acceptance path returns `accepted` and the
message reference. Reporting routes distinguish `delivered`, `failed`,
`delivery-expired` and `cancelled`. An unknown submission is unresolved.
Look up the original message before taking any further action. A missing
report is never a successful delivery or an office deadline. When proof
of delivery arrives after access has ended, retain the delivery fact and
block normal success. The [issuance example](integration/issuance.md)
checks two documents with distinct custody policies and readers, and
sends only the applicant's notice.

## Prepare data, iterate and apply a rule

Local steps need no provider, credential or effect reservation. They
work on typed inputs already available on the selected route. Set the
installation's `workLimits` to cover the declared route, including the
largest permitted selection. A small example cannot make an excessive
declaration safe.

- In `flow:prepare` name inputs, then project a field, count rows, test
  `any` or filter and `keep` named fields. A predicate compares a required
  field with a typed literal or a compatible named input. Preserve the
  order and source identity of retained rows. A proposed predicate or
  source remains proposed through filtering and counting.
- In `flow:each` choose `items`, the item name, `output`, `maxItems`
  and `maxBytes`. Use a single local projection or decision. Map fields
  from the named item or explicit `outer` inputs. Remote calls, nested
  lists and partial results are unavailable. Empty input produces an
  empty result. Every successful iteration has one successor after all
  rows finish. The worker cannot publish an earlier prefix after a
  later item fails.
- In a v1alpha2 project an end can return a result that a step calculates.
  Mark each one: `flow:publish="true"` on the `output` column of a decision
  table, with `xmlns:flow="urn:registry:flow:1"` on `definitions`,
  `publish: true` on an output of a script, and `publish="true"` on a
  `flow:count` or `flow:any` in `flow:prepare`. Other DMN tools ignore the
  attribute. An end cannot return a list. A `UNIQUE` table with one code
  column needs no mark when all its inputs are confirmed or calculated from
  confirmed values. Such a code can tell the caller the value behind it.
  `flow review` names what each returned field rests on.
- A `businessRuleTask` evaluates the selected decision table once.
  Map fields of the required types. In a v1alpha2 project they can be
  proposed, and the result is then proposed too. In v1alpha1 they must be
  confirmed. A missing optional input
  is distinct from zero or false. Cover every allowed case exactly once.
  Review the rule selected and keep its identity on replay. A local
  classification supplies advice. It cannot confer approval.

## Start, route, wait and finish

An authenticated machine request supplies the declared inputs and a
stable request key. A signed event uses the approved source, schema,
object type and projection. An authorized duplicate with the same body
retrieves the existing admission. A changed body under that key is a
conflict. Activation must preserve admission history.

Configure BReg URL handlers with `POST /v1/triggers/{trigger}/hooks`.
Flow returns an empty 204 once it durably admits the signed event.
Clients that need the admission receipt can post the same signed event
to `/v1/triggers/{trigger}/events` for JSON and HTTP 202. Both endpoints
verify the original bytes and share one admission. A BReg handler expects
an empty answer or a canonical handler message and will retry if given
the JSON admission receipt.

An operator can select a single scalar in a signed BReg event with
`data.values.<field>`. For example, `data.values.first-submitted-at`
uses the filing time supplied by the approved producer. Require the
field in the owner's event projection. A missing value, null, object
or list fails admission. The selector has exactly one field name.
Wildcards and deeper paths are invalid. Keep the approved hook and
projection available for prior admissions.

A typed instant must use UTC with a trailing `Z`. The
[inspection letter](integration/letter_record.py) displays the exact
signed filing text, including its original UTC offset. It separately
binds the Document Generation clock to the confirmed instant on that same historical
filing revision. A business result called `completedAt` has no effect
on expiry. The installed office mapping selects the optional projection
of the owner's settlement time.

Branch on a present discriminator with complete, unambiguous coverage.
A default cannot supply missing evidence. A merge can carry forward
only facts and proof available on every incoming route. A timer belongs
to a specific timed request. Check the original acceptance and ask the
owner for settlement at the boundary. An on-time decision remains valid
when the worker wakes late.

A terminal event publishes only the declared fields permitted on its
route. Use a result credential to retrieve them. A status credential
cannot reveal them. Beside `output`, `proposed` names the returned fields
that rest on a value nobody confirmed, such as an answer in a form. Do not
read them as facts. The list is empty when there is none. It is missing on
a run that ended before Flow kept it. On restart compare both the original admission and
the terminal receipt. If a binding, authorization or witness cannot be
reproduced, preserve the unresolved work and investigate against the
original installation.

## Evidence for operators

Use the [hosted checks](integration/README.md#verify-one-installed-build)
for positive outcomes, incorrect selections, interrupted calls and replay.
Keep the executable and package digests, selected operations, counts and
redacted result with the deployment review. Protect raw task context,
file handles, tokens, contact data and request logs. When the original
authority is unavailable, restore that connection or reconcile through
the owner before authorizing a different action.
