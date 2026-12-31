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

| Selection | Inputs and result | Owner check |
| --- | --- | --- |
| Record | Typed ID, optionally an exact revision. Return the declared fields and any requested identity and revision. | Use the current row, pin the current revision, or read the retained revision under an explicit history grant. |
| Batch | Named ID inputs. Return the complete ordered set. | Every requested ID must resolve exactly once in the authorized dataset. |
| Relationship | A source ID and the installed relationship. Return its projected rows. | The source, path and destination must match the installed metadata. |
| Query | Mapped equality operands and a fixed snapshot choice. Return the declared rows. | Keep one cursor chain and enforce the page, row and byte bounds. A retained snapshot must keep its identity. |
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

To leave the wait when nobody has decided in time, attach a timer boundary to
the `await-proposal` task and draw its path. The timer can last at most the
contract's `maximumProposalWaitSeconds`. At the deadline Flow reads the change
once more. A decision found by that read takes its ordinary route. If the
register answers that the change is still open, the run takes the timer path.
While the register cannot be reached, the run keeps waiting. The timer does not
withdraw the change: it stays open in the register. An approval that expired
there before it was used gives `needs-resubmission`.

To pass on why a change was refused, list the output `publicReason` in the
contract of `await-proposal`:

```json
"publicReason": {"type": "string", "maximumLength": 2000, "maximumUtf8Bytes": 2000,
                 "optional": true, "on": ["rejected", "changes-requested"], "basis": "confirmed"}
```

It holds the text that the reviewer released for the person who asked, never the
private note. The register does not promise one, so the output is always
optional. A document or a message takes it through an optional input. Write the
template so that it also reads well without a reason, for example "Your change
was refused. Ask the office for the reason." An end gives the reason to the
caller when the output has `"publish": true`, and leaves it out when nobody gave
one. If every refusal must carry a reason, set `publicReason: required` for that
outcome in the review policy.

## Ask an office or request a decision

`ask-an-office` and `request-decision` select one installed Casework policy
by ID, version and digest. Map each permitted display field, outcome and
result field. Check requiredness, types, code sets, string and byte bounds
against the native form. A missing optional value stays absent.
The service principal opens work under the producer profile. Casework
controls queues, staffing, signer eligibility and the settlement time.

The step works after any start: a form, a schedule, another program or a
register event. Choose in the mapping what the case is about.

| Case | Mapping and installation | What Casework knows |
| --- | --- | --- |
| Filed record | The contract has one input for the record and an `initiator` from the same read. The installation sets `subject`, `subjectType`, `initiatorIssuer` and `initiatorClaim`. | The protected record, the person who filed it and the first filing time. Every stage has `excludeInitiator: true`, so this person cannot decide. |
| The run | The contract has no inputs of its own and no `initiator`. The installation omits these four settings. | The run, with type `flow-run`. No person and no filing time. Every step and round of the run is about the same case. |

Without a filed record, any earlier value can fill a display field. It has the
basis `proposed` unless the mapping names an origin. A name typed in a form is
such a value and never becomes the person who asked. `flow export` refuses a
policy that needs the filed record: a stage with `excludeInitiator: true`,
`answerRoles`, `requiredAnswers` or a display schema with `x-registry-office`.
It says which setting to change. A decision about the run cannot serve as the
approval of a guarded register action, because the register compares that
approval with the filed record.

| Activity | Settlement and permitted successor | Evidence |
| --- | --- | --- |
| Question | An answer supplies the projected result. An unable outcome follows its own route without a finding. | Use the specific request, round, policy, submission and result under its named evidence role. An answer cannot approve a mutation. |
| Decision | Map the policy’s approval and rejection outcomes. Only the matching approval can support a guarded write. | All required signers must agree on the result and file versions. An intermediate signature leaves the request open. |

Use `shownFiles` for explicitly selected prior files. Check each field
and index against its answer role and frozen version. A write that relies
on a displayed file must bind that exact evidence in its BReg approval
guard. Private notes stay with the owner. An optional public reason may
be omitted. An end event then leaves out that field. Only an authorized
result with a guaranteed field may make that field mandatory at an end event.

The approval reference must be the configured receipt field. When named
`receipt`, it remains reserved for that use. The installation checks its
projected codes against the policy’s actual approval outcomes. Withdrawal, replacement and expiry
cannot count as approvals. After a lost response, Flow first asks Casework
for the original acceptance. If Casework holds none, Flow sends the same
submission again under its key, up to `maximumAttempts` of the contract.
Casework returns the first case or refuses, so a request that arrives late
never makes a second one. This needs `"protection": "business-key"` and more
than one attempt, as in the
[renewal mapping](mappings/renewal/casework.v1alpha2.json). With one attempt
the run asks until `windowSeconds` ends and then needs a person. A run of a
v1alpha1 project always does that, because Casework does not keep the key of
such a request for good. For an office task, only a verified owner expiry can
take a timer boundary. A contract or identity mismatch blocks the run. See
[the repeat visits](examples/renewal-visits/) and
[the inspection with attachments](examples/inspection/).

### End the wait when the record changes

While an office decides, the record can be withdrawn or replaced. Attach a
condition event to the waiting step and draw its path. The condition has the
form of a gateway condition and names a code of an earlier read:

```xml
<boundaryEvent id="withdrawn" attachedToRef="review">
  <extensionElements><flow:recheck every="PT5M"/></extensionElements>
  <conditionalEventDefinition>
    <condition xsi:type="bpmn:tFormalExpression">filing.state = "withdrawn"</condition>
  </conditionalEventDefinition>
</boundaryEvent>
```

While `review` waits, Flow repeats the read `filing` with the same fields. It
uses the access and the connection that the installation has at that moment.
Omit `flow:recheck` for five minutes between two reads. A small random part is
added, so that many runs do not ask at once. A step can have several
events, one for each code of the same field. `flow check` names the codes that
have no event. The step stays open on them.

On a code with an event, Flow closes the open work at the office and takes the
path of the event. If the office had decided before the work was closed, the
decision counts. The audit of the run then has `event-answered` for the answer
and `event-taken` or `event-not-taken` for what counted.

Only an answer about this record can end the wait. While the register is away,
the access is refused or the record is hidden, the step stays open. The run
status shows the reason, for example `authority-denied`. For a register that is
away, an operator with `read-all` also sees the connection and since when in
`occurrences.unanswered`. The repeated read uses up no attempt and does not
extend the run. The check refuses a condition on a status that comes from a 404
or from an exhausted attempt budget.

To notice every later revision, pin the read to its revision and set `changed`
in the installation of the register read, for example
`"status": "current", "changed": "replaced"`. A later revision then gives only
that status. Every other output needs `on: [current]` in the contract.

The steps after the event see the values of the first read, so the revision that
the office was asked about. The answer that ended the wait gives them no value.
To use the later revision, read the record again on the path of the event.

The event also works on `await-proposal`. The change stays open in the register.

In Casework the closed task leaves the officer's lists. Its history shows the
cancellation with a fixed text and not the condition that ended it.

### Return a filing for correction

Keep a decision that can formally return a filing outside
[rounds](#ask-again-in-the-same-run), including in called procedures.
End the run on `changes-requested`. When the person files the correction,
a new run starts. Questions without a formal return can repeat in a round.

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
Casework to verify the original return and its availability. While the time for
the correction runs, the status can name `operator-reconcile`. A `reconcile`
then asks Casework for the proof once more. Do not file a second application to
replace missing evidence.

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

In [inventory](examples/inventory/), two steps open distinct slots. Flow
reserves known keys for consecutive unconditional uses of the same
action together before sending the first request. A duplicate anywhere in
that group blocks the group without spending its otherwise unused keys.
Each successful creation remains a separate BReg commit. The transfer
updates both balances in one BReg action. A stale second condition prevents
both changes. Do not rely on transactionality across separate actions.

If a response is lost, look up the original command. A repeat requires
confirmed absence, durable owner uniqueness and remaining time and
attempts. Never change the key to escape an uncertain result. Verify the
original receipt before resuming.

The business key keeps a change from being written twice. It stays used
while something was written or may have been written. Flow gives it back when
it sent nothing, or when the register confirms that nothing was saved and
that nothing can be. After a write the key is never free again. If the same
change may come again later, such as the next yearly renewal, choose as key a
value that is new then, such as the reference of that year's application, and
not the licence.

A refusal stops the run unless the contract gives it a path. To give it
one, add `refused`, `conflict` or both to the `status` codes and route
each code in the process:

- `refused` covers a business rule of the register, such as a failed
  action guard or field rule.
- `conflict` covers a change that no longer fits the current state of the
  register, such as a stale revision or a failed condition. A value that
  must be unique but is already registered, and a referenced record that
  does not exist, also give `conflict`. A message on this
  path that somebody else changed the record can be wrong.

A `conflict` path can tell the person who files that such a record exists.
Say only what that person may know.

The contract needs by-key settlement, and every other output has
`on: [committed]`. After such a refusal the host settles the original
command under its original key. Only the register's confirmation that
nothing was saved, and that nothing can be, becomes the result. A receipt
found there is a normal `committed` result. A timeout, a lost reply, a
refused login or any other answer follows ordinary recovery and never the
refusal path.

A record can also change after its approval and before Flow prepares the
action. Flow then sends nothing and takes the `conflict` path. The approval
of the earlier revision never reaches the register. Without a `conflict` path
the run stops with `record-changed`.

On both paths the process can read the record, ask for a new decision and do
the action in another round.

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
Any answer that the mapping does not know leaves it `unknown`, a `401` or `403`
too, because the request may have arrived before something refused it.
Both examples return proposed values. A remote field called `approval`
cannot authorize a registry change. For an unresolved write, follow the
[officer procedure](README.md#close-an-unverified-write).

A `directHttp` variant with a `protocol` lets Flow ask the partner about a
write whose answer was lost. Each answer of the partner, to the write, to the
question and to the settlement, must be JSON and repeat the `requestKey`. If
the partner does not know the key, it answers the question with `404` and
`{"requestKey":"<the key>"}`. Only that answer permits Flow to send the same
request again. An API gateway also answers an unknown route with `404`, so a
`404` that is empty or does not repeat the key decides nothing, and Flow
asks again later. The [test partner](integration/direct_booking.py) gives
these answers.

A `401` or `403` with the `requestKey` stops the run as `authority-denied`.
Repair the sign-in, then reconcile the run. Flow asks the partner about the
key first, so a write that arrived is not sent twice.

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

In a contract of format v1alpha2, these four activities need no `recovery`
and no `outputs`. The product fills in the safe choice: up to 10 tries, 2
minutes apart, within one hour. An office question, a decision and a register
action need no `recovery` either. For them it is up to 3 tries, 5 seconds
apart, within one hour, and Flow asks an office for the answer every 30
seconds. `flow summary` prints every value that was filled in.
Write `recovery` to choose other numbers.

After a lost answer, Flow asks the owner with the original key.
Within the send window, only an answer that there is no receipt permits
the same request again. Once that window ends, even if you set `recovery`,
Flow only looks for the receipt. It stops looking when the owner stops
keeping the receipt or the run reaches its deadline, whichever comes first.
Another send needs a person's approval.

`render-document` never has a `settlement`,
because a repeated render leaves nothing behind at another service.
`notify-a-system` is refused in this format for now. A scheduled flow can
store a PDF it rendered in the institution's custody. It cannot store a
Casework file or grant anyone access.

A clear refusal of the first request stops the run with the reason `not-sent`.
To give a document or a message a path instead, add only the status to the contract:
`"outputs": {"status": {"type": "code", "basis": "confirmed", "codes": ["accepted", "refused"]}}`,
with `rendered` and `failed` for a document. The product fills in the rest. An
unclear answer never takes this path.

A successful offline simulation does not establish
an installed handler. Check the operator's target before using those steps.
The [reservation upload recovery procedure](../../crates/registry-flow-delivery/README.md#recover-a-reservation)
applies to the original worker.

### Render a document

For `render-document` select `documentType`, `version` and `locale`. A
contract of format v1alpha1 also names `template`, which must equal
`documentType`. Pin the package digest that `registry-document-generation package`
prints. The host compares it with the served package before it plans or
starts, and names both digests if they differ. Authorize the renderer only for the
mapped template fields and the confirmed `issuedAt` instant. A render
cannot turn a proposed date into a confirmed fact.

A `rendered` PDF yields a content reference, digest, byte length and
`mediaType` code `pdf`. The process does not receive PDF bytes. Verify
the digest and type before accepting a result. A letter can finish here.
A later store can claim only the exact authorized bytes. If a later step
stores the PDF, Flow holds the bytes until the last such step has its answer,
or until the run ends. An absent Document Store does not shorten that time.
Without such a step Flow drops the bytes with the render step.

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

In format v1alpha2 Flow asks again a few seconds after an upload whose content
is still being checked. It never sends the file twice for that.
Installing the step needs a Document Store that can close a key for ever.
`plan` and `apply` refuse an older one and say so.

### Grant access to one person

In format v1alpha2 the `selector` says who gets the access. Map `application`,
and map `document` and `version` from the step that stored the document.
`flow check` refuses a document that no step of the flow stored.

- `selector="initiator"` is the person who applied. Flow takes that person from
  the verified sign-in that started the run, never from a field of the form. The
  operator allows a portal to name that person with `mayNamePerson`. The
  installation names no `directory` for it. A run that no person started is
  refused before it begins, and `flow check` refuses the step in a flow that a
  date or an event starts.
- Every other `selector` is a row in the protected list of the operator. In this
  format each row also has `recipientIssuer`, the issuer of the recipient's
  access token. `plan` and `apply` refuse a list without it.

A store that verifies call contexts also needs `recipientSignInIssuer`, the provider
where the person signed in. For the initiator, Session supplies both issuers.
Flow checks the subject and the issuers in the store's answer. The same `subject` at another issuer is another person. If the
Document Store accepts no token from that issuer, the step stops with
`recipient-issuer-unknown` and nobody gets access. The document is stored by then.
A cancel, or the end of the run, does not take back an access that was already
given. An access still on its way at that moment never comes into force.

Format v1alpha1 takes every recipient from the list of the operator, as follows.

For `grant-document-access` choose the policy, `selector`, `granteeKind`
of `human` and `expiryHours` from 1 through 8760 in decimal whole hours.
Choose a duration within the policy’s `maximumGrantExpiryHours`. Both
`plan` and `apply` check this limit with Document Store for the proposed plan.
The operator pins the directory and custodian. Map the application and
the document and version from the same authorized ready result. An
existing version needs a directory entry explicitly covering both IDs.
No messaging operation or phone number is required.

A person is a subject and the issuer they sign in with. Name the issuer
as `recipientSignInIssuer` in the directory entry, also for people of
your own issuer. A Document Store that verifies call contexts gives no
access without it. Flow never guesses the issuer: the run then stops with
`recipient-sign-in-issuer-missing`, and nothing is recorded. Name the
issuer in the active directory and reconcile. The same step goes on
within a recovery window of its own, and its audit entry says what it
corrects. Take the subject and the issuer of each person from the same
sign-in. Do not enter your own issuer for everybody.

If the answer to a request without the issuer was lost and the issuer is
named meanwhile, Flow sends nothing. The run stops with
`recipient-sign-in-issuer-changed`. Activate the earlier directory again
and reconcile: Flow looks for the grant of the first request. If there is
none, Flow asks again only within the recovery window of that request and
only if `maximumAttempts` allows it. Otherwise nobody has access and the
run stays open. The institution that holds the document can then issue the
grant itself. A cancel does not end such a run.
While the earlier directory is active, other runs lack the issuer too, so
activate the corrected one again afterwards.

The custodian establishes the actual reader, active grant and expiry.
Only `active` yields the grant reference and expiry instant. Compare
them with the permitted person, version and interval. A substituted
reader, expired grant or revoked access cannot qualify. Read back the
original receipt and current authorization after an interruption.
A retry cannot extend the approved access period. If the limit falls,
the worker can still check a saved grant on restart. Document Store
applies the current policy to every new grant and issuance receipt lookup.

### Send a message

In format v1alpha2 choose `sender`, `template`, `version` and `locale`. A
left-out `evidence` means `accepted`. Give the address as the input `to`:

- Take it from any earlier value of the flow, for example from a form or a
  record. Declare it as
  `{"type": "string", "maximumLength": 254, "optional": true, "basis": "confirmed"}`.
- Or write it in the step. Declare it with `"constant": true` and without an origin.
  Besides an email address or a telephone number like `+15555550100`, a step can
  write the name of an office. The operator keeps a protected file with the
  address of each name, `{"licensing-office": "office@example.test"}`, and pins it as the
  `directory` of the message.

Notifications limits the messages with one template to one address in 24 hours.
Give a public form a template of its own, so that its messages cannot hold up
those of another step or flow. Notifications counts each address from a value of
the run, and does not count one that is written in the step.

A message that meets this limit waits up to 24 hours, or longer if messages to
the address go on. The steps after it wait too. If the receipt stands before the
step of the office, the decision then waits with it. Put the receipt on a
parallel path, so that the office starts at once. An agent who files many cases
with one address needs a higher limit: the operator sets
`maximumMessagesPerRecipientPerDay` in the access profile of Notifications.

An address that is missing, or that is none for this channel, gives the status
`no-recipient`. Nothing is sent then. The `message` exists only in the other
outcomes. With `no-recipient` the step has the result `reason`: `no-address`, or
`invalid-address` for a typing mistake or the wrong kind of address. Flow
ignores spaces before and after the address. A telephone number needs its
country code and no spaces inside, like `+15555550100`. Say so in the form,
because a number like `555 0100` is invalid. An address with a double quote or a
backslash is invalid too. Show the reason to the office, or ask the person for
another address on that path. The flow check refuses an address that is written
in the step and cannot be one.

The run keeps the address with the values of the step, for as long as it keeps
those. Every repeat uses the same address. It never appears in the
status of a run, in the results of the step or in the audit. The review says
where each message takes its address from.

All other inputs of the step are values for the template. They can be fixed,
perhaps missing, lists, or texts that a person wrote.

In this format a notice about a stored document is an ordinary message after the
step that gives the access. It has no `access` clause.

A message of format v1alpha1, and the SMS with delivery reports about a formal
return or an applied change in v1alpha2, select `sender`, `template`, `version`,
`locale`, `selector` and `evidence`. That SMS can leave out `recovery` too, or
name `"protection": "business-key"` and more than one attempt, because
Notifications keeps the key. Supply the application and approved template
fields. A protected directory resolves the address. It binds the
recipient to the authenticated caller or event scope. A document notice
also requires the exact document and grant roles, custodian, policy and
duration. The installed document notice requires delivery evidence
and a reporting SMS transport so the worker can verify access again
at delivery. A matching phone number cannot authorize another recipient.
Name `recipientSignInIssuer` in the entry for a document notice too, with
the value of the grant's entry. If only this entry lacks it, the access is
given, no message is sent, and the run stops with
`recipient-sign-in-issuer-missing`. Correct both directories as new files
with their own `entriesRef`, because an open run still reads the old ones.
`plan` lists the entries without the value.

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
declaration safe. [Check the installation with its runtime file](authoring.md#check-an-installation-from-source)
to see the lowest limits the package needs.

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
- A `businessRuleTask` evaluates the selected decision table once.
  Map confirmed fields of the required types. A missing optional input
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

A typed instant uses UTC with a trailing `Z` and up to nine fractional
digits. It takes at most 32 bytes including quotes in a result row. The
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
cannot reveal them. On restart compare both the original admission and
the terminal receipt. If a binding, authorization or witness cannot be
reproduced, preserve the unresolved work and investigate against the
original installation.

### Ask again in the same run

In v1alpha2, draw a return arrow to an exclusive merge before the question.
Give it two unconditional exits. Name the arrow to take on a return in the
last round. The other arrow starts each round.

```xml
<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="last"/>
<sequenceFlow id="ask" sourceRef="again" targetRef="review"/>
<sequenceFlow id="last" sourceRef="again" targetRef="escalate"/>
```

The first visit counts. Every return to this merge shares the limit of 2 to
10,000 rounds, subject to the limits of the whole run. Draw an ordinary exit
too. Every way back must include a request, a question or a wait. Enter through
the merge and finish any parallel branches before returning.

On an ordinary exit you can use values available on every path to that exit
in the current round. For example, return on rejection and write once on
approval. Returning to the merge clears the round's values, including when
the run takes the last exit. Ask for approval again unless the approval
preceded the merge, the register confirmed that the write cannot take effect,
and the same filing, revision and values still apply. Flow looks up a missing
receipt before it proceeds.

An approval leaving a round can authorize one register change. Opening and
applying a proposal each count as a change. If the change requires proof
of a fresh decision or maps its receipt or code, earlier decisions that
only routed the work do not count as approvals for that change. Without
such a binding, a condition, rule table, script or called process that
uses a decision still depends on it.

Draw the question and the change in the same process as the return arrow,
or move the return arrow into the called process.

A question or message can display `again.previousReason` in an optional
string field. It is absent initially. On a return it carries the last refusal
code from that round, `refused` or `conflict`, if any. This also works on
the last exit, for example to explain why the office stopped trying.

### Repeat a called process

To revisit a called process after a delay, use `flow:repeat`, as in the
[site inspection](examples/renewal-sites/processes/inspect_site.bpmn). A repeat
has these limits:

- It repeats after one named outcome, `whileOutcome`, up to `loopMaximum`
  rounds. The first round counts.
- At least one day lies between two rounds. `delayDays` starts at 1.
- The called process may read, decide by a table and ask an office one question.
  That office must allow the outcome and the number of rounds in its contract.
- It may hold no register action and no message. Put them after the repeat.

When the register refuses a change and an officer must decide again at
once, draw the return to a merge.

## Evidence for operators

Use the [hosted checks](integration/README.md#verify-one-installed-build)
for positive outcomes, incorrect selections, interrupted calls and replay.
Keep the executable and package digests, selected operations, counts and
redacted result with the deployment review. Protect raw task context,
file handles, tokens, contact data and request logs. When the original
authority is unavailable, restore that connection or reconcile through
the owner before authorizing a different action.
