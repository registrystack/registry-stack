# Registry Flow changelog

## Unreleased

- `flow review` names each proposed value that can decide whether a request with
  an outside effect runs: the value, the branch and its route, also through a
  default route, a table or a called procedure. It says whether the contract
  requires an office decision. With `--against`, a new influence is listed with
  the safeguards to check. So is a changed influence, for example if the action
  no longer waits for an office, and a default route that moves. A value that
  only selects which record is read is not named.
- BREAKING. Each operation in a provider contract or mapping that changes
  something outside Flow needs the line `"decision": "required"` or
  `"decision": "none"`. With `required`, the contract must demand an office
  decision, and the office must have seen every value that is sent. Name other
  values in `notShown`. `flow check` says what is missing and where. Finish the
  open runs on the earlier version. Then add the lines, export again and pin
  the new digest. Read
  [Say whether an office decides first](activities.md#say-whether-an-office-decides-first).
- BREAKING. A contract with `"decision": "required"` names the code of the
  answer, or a field that the office gives only after one answer.
- `flow review` and `flow-host plan` name each action whose contract demands no
  office decision. `flow review` also names the values that the office need not
  see, and a request that the contract calls a read but that is no `GET`.
- Before each request, the host compares the saved decision again: the answer,
  the exact policy and the record with its version.

## 0.63.0

Registry Flow is new in this release, as a preview for one office. Its formats,
HTTP API and clients may change in any release. Entries marked BREAKING concern
people who built an earlier preview of Flow from source.

- In v1alpha2, [draw a return to a merge](activities.md#ask-again-in-the-same-run)
  to ask again in one run. The merge sets the limit and names the last exit.
  Owner review counts the possible questions, registry writes and messages.

- BREAKING. Use `v1alpha2` for Flow projects, mappings, providers, examples, reports and installations. Remove `capabilityVersion`, export and pin the contracts again, write example replies as ordered `events` and use `http-request` for system notifications.

- BREAKING for typed instants with more than nine fractional digits. Supply
  UTC times through nanoseconds. Flow can collect them in the rows of a
  result from `flow:items` or `flow:each`.
- BREAKING, only with a Document Store that has `authentication.callContext`:
  name where a recipient signs in, with `recipientSignInIssuer`. Add it to
  each row of a list of people, to each reader of `publication.readers`, and
  to the start input of the certificate procedure. For people of your own
  issuer, name that issuer. Without it the store gives no access, and the run
  shows `recipient-sign-in-issuer-missing`. [Name the issuer and reconcile](../../docs/site/src/content/docs/operate/flow.mdx):
  the same step goes on. If the issuer is named while the answer to a request
  without it is still open, the run waits with
  `recipient-sign-in-issuer-changed`. `plan` notes the rows, readers and
  start inputs that lack the value. The digest of a changed list or contract
  changes. Stop writers and run `migrate`, because the serving role may now
  update one more column of its delivery journal.
- Flow no longer adds two audit entries to a run each time it asks about an
  accepted task and learns nothing new. A server with many long reviews filled
  its disk with them. The entry in the audit file before each call stays.
- `flow-host check` and the start of the service say why this release refuses a
  package with the right digest, for example `config.retired-api-version`.
  Before, they said that the digest was wrong.
- `flow check` refuses a register action that two flows use, or that one flow uses
  under two operation names. It names both places and says what to do. Before,
  the check passed and the installation refused the package without a reason.
- All `flow init` starters use the current contract version and can be installed.
- The v1alpha2 installation schema no longer offers the fixed `permit`, `documents` and `publication` handlers.
- An officer can have more time for a review or an answer than the office keeps
  receipts. Flow asks until the answer comes or the run reaches its deadline.
- After a cancel Flow asks an office to close the task of its officer until it
  answers, also weeks after the task began.
- Flow waits for a delivery report, or another answer that follows a receipt,
  as long as `evidenceSeconds` says.
- When a record changes after its approval and before Flow prepares the register
  action, Flow sends nothing and takes the `conflict` path of the process.
  Without that path the run stops with `record-changed`.
- A business key stays used only while something was written or may have been
  written. When the register confirms that nothing was saved and nothing can be,
  the key is free for a corrected filing or another round.
- `flow-host` and `flow-runtime` say what is wrong in the service file: the file,
  the role and what to write. If they cannot use the file at all, they name
  `service` in the runtime file. Before, they printed only `flow.request.invalid`.
  `flow-host check` names the role too.
- When a secret, a key set, the database address or its certificate cannot be used,
  the start names the setting and says what to store, and repeats no value. It
  also names a client whose role may not call Flow, and in production a package or
  secret folder that others can write. `flow-host check` finds the wrong role too.
  It also says why it cannot use the database: no connection, a refused login, no
  such database, a certificate that does not fit, or no tables yet.
- A review of a filed record needs an entry in `contract.origins` for each input it shows.
- `flow check` names an arrow that leads back to an earlier step, and says to
  draw the next round as its own steps or to use a repeat.
- When a write may have arrived, Flow keeps looking for its receipt after the
  send window ends, even with an explicit `recovery`. It asks with the original
  key until the owner stops keeping the receipt or the run reaches its deadline.
  Only a person can authorise another send after the window ends.
- BREAKING: `callers` in `flow.yaml` names who or what may start a flow: people
  under `page`, other systems under `machine`, a date under `schedule`. People
  and systems can stand together and a schedule stands alone. A flow that an
  event starts has no `callers`, because its diagram names the event. Move
  `schedule` from the process to `callers.schedule`.
- A person can start a flow from a page and read their own cases, without a
  function in front. Session calls with its own client, which has `pageCalls` in
  the runtime file, and proves the person and their roles on every call. A flow
  that names roles under `page` refuses everybody else with
  `flow.start.role-required`. `GET /v1/runs` lists the cases of the person,
  newest first and with the name of each flow. Two people with the same
  Idempotency-Key get two cases.
- `plan` warns about a flow with `callers.page` while the runtime file has no
  client with `pageCalls` that may start it.
- Schema version 17 adds the index for that list.
- `flow check`, `flow summary` and `flow review` name everything that can start
  a flow in one sentence. `flow check` refuses a flow that nobody may start, an
  empty list of roles and callers that do not match the diagram.
- `flow check --service service.yaml` compares the role names with that file. A
  human role stands under `page` and a service role under `machine`. Without
  the option the command says that nobody compared the names.
- `flow review` reports a flow that more people or systems can start as a risk.
- The example `starts` shows a page, another system, a date and an event.
- `flow-host serve` starts while a connected product is away or does not fit its
  approved contract. Only the steps that need it wait, with `owner-unavailable`,
  `token-unavailable` or `owner-incompatible`, and they go on by themselves.
  Nothing new is sent to a product before its check was right once. A warning,
  the metric `flow_connection_not_serving` and `"connections":"incomplete"` in
  `/ready` show it. `plan` and `apply` need all of the products.
- `flow-host doctor` asks each connected product once, prints what does not fit
  and changes nothing. Exit code 1 means that something must be corrected, and 3
  that a product or a sign-in service gives no answer.
- An identical copy of the package or the service file in another folder is the
  same installation, and its open runs go on. The binding revision leaves out
  `package.root` and `service`. It covers the package digest, the roles of the
  service and every other member of the runtime and installation files. When
  `serve` refuses an installation that is not the applied one, it says what to do.
- A portal can start a flow for a signed-in person, with proof. Flow verifies
  Session's `Txn-Token` against `authentication.callContext` and keeps the
  person's issuer and subject with the run, beside the calling service. The
  operator allows it for each service with `mayNamePerson`, which is off by
  default. The person adds no permission. A context that does not belong to
  the call refuses the start with `call-context.invalid`. A flow that needs the
  person refuses a start without proof at once, and says why. Each context
  starts one run. Another start with it returns `flow.start.context-used`.
  A flow that needs nobody starts without an applicant when the service may not
  name one. The audit record of the start says so in `personNotKept`.
- Schema version 14 adds a table for that rule.
- The example runtime file uses the audience `urn:example:flow`. Session accepts
  only an absolute URI as the audience of a product.
- BREAKING: `flow check` refuses a document or message of format v1alpha2 that
  the host cannot install, and names the step and the remedy. This covers other
  settings, results or outcomes than the closed ones and a timer on the step,
  and fixed or optional values or a start by the clock for a step that stores a
  document or gives access to it. The setting `template` of `render-document` is gone, because
  `documentType` already names it. `notify-a-system` is refused in this format
  for now. The host refused all of these before, at installation and without a
  reason.
- A flow of format v1alpha2 can store its document in Registry Documents and
  give one person access to it. `selector="initiator"` is the person who
  applied, taken from the verified sign-in that started the run. Every other
  recipient stands in the list of the operator, now with `recipientIssuer`, the
  issuer of that person's access token. `plan` and `apply` refuse a row
  without `recipientIssuer`. A store that verifies call contexts also needs
  `recipientSignInIssuer`, the person's sign-in provider. Flow checks both
  issuers in the answer. Install the Document Store of the same release so
  it can close a key.
- After an upload whose content is still being checked, Flow asks again a few
  seconds later. Before, the run stopped with `invalid-evidence`.
- If Document Store accepts no access token from the recipient's issuer, the run
  stops with the reason `recipient-issuer-unknown`. The document is already
  stored then.
- The status of a v2 run names each document that the run stored, and the
  document, the grant and its end for each access that it gave. Only a caller
  with `read-all` sees them. A cancel removes no document and takes no access
  back.
- A v2 run whose document notice arrived after the access had ended stops with
  the reason `delivered-access-inactive`. The delivery stays as proof and a
  cancel ends the run. Before, it stopped with `invalid-evidence`, nothing
  could end it, and its content was never erased.
- A document and a message of format v1alpha2 need no `recovery` and no `outputs`.
  Flow tries up to 10 times, 2 minutes apart, within one hour, and prints the
  values in the review. After a lost answer Flow asks with the first key.
  Within that hour only an answer without a receipt permits the same
  request again. Cancelling closes
  the key, so a late request cannot arrive.
- An office question, a decision and a register action of format v1alpha2 need no
  `recovery` either. Flow tries them up to 3 times, 5 seconds apart, within one
  hour, asks an office for the answer every 30 seconds, and prints the values in
  the summary.
- `flow check` warns with `flow.operation.sent-once` when a step may leave only
  once, although its owner recognises a repeated request by its key. The sentence
  says what to change. A warning refuses nothing. With `--deny-warnings` it does,
  unless `check-acceptances.yaml` gives a reason for it.
- BREAKING: A message of format v1alpha2 takes its address from its input `to`,
  which can come from any earlier value of the flow or be written in the step:
  an email address, a telephone number in international form, or the name of an
  office from the operator's list. The setting `selector` and the input
  `application` are gone, except for the SMS about a formal return or an applied
  change. That SMS follows the same retries as every other message.
  The list of recipients in the installation is needed for office names only.
- A message whose address or office name is written in the step tells
  Notifications so with `fixedRecipient`. The daily limit of Notifications for one
  address does not count it. An address from a value of the run is counted.
- The host writes one log line when it holds a step for an operator, with the
  run, the step and the reason. It has no address and no value.
- Without an address, or with one that is none, a message ends with the status
  `no-recipient` and nothing is sent. Draw a path for it. Its result `reason` is
  `no-address` or `invalid-address`. Spaces before and after an address are
  ignored.
- `flow check` refuses an address in the step that is no address, and the host
  refuses one that its transport cannot reach.
- Every flow can make a document and send a message, whether a person, another
  system, an event or a date started it. The template takes up to 128 values:
  fixed, perhaps missing, lists, and texts that a person wrote.
- A contract can add the outcome `refused` to a message or `failed` to a
  document. A clear refusal of the first request then takes the path that the
  process draws for it. An unclear answer still waits.
- The host installs an email that Notifications can settle by its key, and a
  rendered document. `data` in the installation can be left out when the step and the
  template use the same names.
- `flow-host` says why it refuses an installation: which step or setting, what
  does not fit and what to do. `flow.deployment.incompatible` alone said none
  of this.
- The page of a proxy in front of a service decides nothing, whatever its status
  and also if the proxy adds a trace. A PDF and a read simply go again. After a
  write Flow first asks the service by the key of the request. Only a problem
  with a code of the service refuses for good. Before, such a page could stop a
  run with `invalid-evidence` or `authority-denied`. A `404` of a proxy in front
  of an adapter counted as an unknown key, and Flow sent the order again.
- An HTTP read of a partner believes an answer only in the approved form. An HTML
  page, a redirect, or a compressed or oversized body is read again. Before, it
  stopped the run with `invalid-evidence`, which `reconcile` cannot lift.
- A fixed read can compare a fact in the answer with `when`, like a direct read.
  It also accepts `application/problem+json`. `flow check` warns with
  `flow.external.unproven-refusal` about a mapped 4xx that nothing in the answer
  proves. The mapping stays allowed.
- `flow check` ends with 0 when it finds only warnings, and with 1 when
  `--deny-warnings` is given. Before, every finding ended it with 1.
- BREAKING: A partner of a direct HTTP write that Flow can look up must repeat
  the `requestKey` in a `401`, `403` or `451` too. Without the key, Flow asks
  again later. A `407` never refuses, because only a proxy answers it.
- A function is refused only by an answer of Session, with the call number or
  with the marker that Session puts on its own answers.
- BREAKING: A manual HTTP write that gets an answer outside its mapping is
  `unknown`. Before, a `401` or `403` said `authority-denied` and other answers
  said `invalid-evidence`, although the request may have arrived.
- A limit (`429`) in a permit or certificate step means later. Before, it stopped
  the run with `invalid-evidence`.
- A token issuer refuses only with an OAuth error code. While it restarts, the
  permit, certificate and partner steps wait too.
- The log of the host shows `foreign answer` with the HTTP status, the connection,
  the operation and the run when an answer did not have the form of the owner. A
  read that ends as `not-checked` after its attempts has a line of its own.
- BREAKING: A partner of a direct HTTP write that does not know a key must repeat the
  `requestKey` in its `404` answer. Any other `404` decides nothing, and Flow
  asks again.
- A run stops with the reason `not-sent` when the owner refused the first
  request before it took anything. Cancelling it asks nobody. A refusal of a
  later try stays `unknown`, because the first one may have arrived.
- BREAKING: A provider is held to the access profiles of its own project. With
  several BReg, Casework or Evidence projects, one of them with the product
  name as its ID, a role that said only `breg` also covered the other
  registers, and its profiles were used even when the role named the other
  register too. You notice this if the package or `flow-host` was accepted and
  is now refused, because the role of a provider names another project.

  Migration: in `service.yaml`, add the ID of each project the role needs. Use
  the same ID as the connection alias in `flow.yaml` and under `providers` in
  the installation:

  ```yaml
  # Before: land is a second register
  permit-worker: {actorKind: service, accessProfiles: {breg: [reader]}}
  ```

  ```yaml
  # After
  permit-worker: {actorKind: service, accessProfiles: {breg: [reader], land: [reader]}}
  ```

  A service with one project of a product keeps the product name and any alias.
  Confirm: `flow-host --installation installation.yaml --runtime runtime.yaml check`
  passes.
- BREAKING: `flow export` refuses an office mapping that cannot report a
  decision of the selected policy, or that declares a status code no decision
  can give. The finding names the decision and the member to change. Add the
  code, route it in the process and export again.
- BREAKING: An exported immediate register action must declare the status code
  `committed`, and can add only `refused` and `conflict`. `flow export` and
  `flow check` refuse any other code. The host refused such a contract before,
  at installation. Remove the code and its route.
- A process can give a refused register action its own path. Add `refused` or
  `conflict` to the status codes, use by-key settlement and give every other
  output `on: [committed]`. The host reports a refusal only after the register
  confirms that nothing was saved. Without the code, a refusal still stops the
  run.
- `flow export` accepts a whole-number input without a stated range. It uses
  the `storedRange` of the register's report and allows the numbers that JSON
  carries exactly where the owner states no end. A number that Flow reads
  still needs both ends. For a register field they can come from an `int-range`
  constraint, and a refusal names the field that has none.
- Fixed: a process or decision file with thousands of nested elements stopped
  `flow check` without a report. It is now refused with `flow.xml.invalid`.
- `flow check` states both ranges when a whole number from a form or a register
  can fall outside what the step accepts, and names the field to limit.
- `flow export` writes the contracts of proposal steps from the register's
  report: `await-proposal`, and `proposal-operation` with `start`, `edit`,
  `submit`, `revise`, `rebase`, `retry`, `cancel` or `apply`. The mapping names
  the action, the inputs and one source for the handle. An exported step is
  pinned to the revision of its action, and the host compares that pin at
  installation. An exported Apply still needs its own grant at the register.
- `flow check --template-contracts FILE` compares the values of document and
  message steps with the templates that receive them. Create the file with
  `registry-document-generation generate templates` or `notificationsctl
  generate templates`, and repeat the option for each owner. A missing value,
  an unknown value and a type or length that the template refuses are errors.
  The address in `to` is no value of the template and is not compared.
  Names that only an installation can connect are a warning. A step whose
  template schema uses `$ref`, `allOf`, `anyOf` or `oneOf` is listed under
  `notCompared`. An export can be 32 MiB large.
- `flow export` reports every operation it refuses in one run. Each finding
  names the member of the mapping, the reason and the change to make. The code
  is still `flow.export.incompatible`.
- BREAKING: For the delivery and issuance journeys, supply
  `registry-document-generation`, `notifications` and `notificationsctl`
  from the same release as Flow. Use `RSTACK_DOCUMENT_GENERATION_BIN`,
  `RSTACK_NOTIFICATIONS_BIN` and `RSTACK_NOTIFICATIONSCTL_BIN` for source
  overrides. Review scopes before issuing credentials. Keep existing
  provider IDs, verified contract digests, message IDs and retry keys.
  `bookingId` continues to identify a reservation. The office protocol at
  `/v1/notifications` remains separate from the sender's `/v1/messages`.
- BREAKING: Flow refuses a token that does not say what its caller is. Only a
  service may call: let the issuer add the claim `registry_actor_kind: service`,
  or declare it in the runtime file with `authentication.actorKind: service`
  for the whole issuer or `authentication.clientActorKinds` for single clients.
  Flow refuses any other kind there. The plan lists the clients that you have
  not declared under `undeclaredCallers`.
- `rstack install flow` installs `flow`, `flow-host` and `flow-runtime`
  together. The checker and both hosts report the same build identity.
- In a `v1alpha2` provider contract, an input with `basis: proposed` no longer
  needs an origin to take an answer from outside. A later request can use the
  reply of an earlier one. `flow check` names the files that must accept it.
- BREAKING: `flow export` and `flow check` refuse the settlement
  `after-cutoff`, and the schemas no longer offer it. No host could run such an
  operation. Use `by-key` settlement with `business-key` protection.
- `ask-an-office` and `request-decision` work after any start. Without a filed
  record the case is the run and names nobody who asked. See
  [what the case is about](activities.md#ask-an-office-or-request-a-decision).
  `flow export` refuses a policy that needs the person who asked, and names the
  setting to change. A filed record keeps its checks. `flow export` now also
  refuses its policy when a stage lacks `excludeInitiator: true`. Before, only
  the installed host refused it.
- An office can change its review policy while its questions are open. Flow asks
  for the answer and withdraws under the policy that the question was sent with.
  A new question still needs the policy that the installation pins. An earlier
  installation with a policy that the office has replaced no longer refuses
  `plan`, `apply` and the start. If the present installation pins such a policy,
  `flow.review.policy-replaced` names the operation.
- An `await-proposal` task can have a timer boundary. If the register answers
  at the deadline that the change is still open, the run takes that path. See
  [wait for a reviewed change](activities.md#wait-for-a-reviewed-change).
- `await-proposal` can pass on the public reason of a refusal or a return. List
  the optional output `publicReason` in its contract or mapping. The run stores
  the text only then.
- An end event can give an optional value to the caller. The result leaves out
  the field when there is no value. Before, `flow check` refused such an end.
- A condition event on an office step or an `await-proposal` task ends the wait
  when an earlier read gives another code, for example because the record was
  withdrawn. Flow repeats that read, closes the open work and takes the path of
  the event. A decision that came first counts. See
  [end the wait when the record changes](activities.md#end-the-wait-when-the-record-changes).
  A read of an exact revision can report a later one with the setting `changed`.
- A question or a decision of a v1alpha2 project whose answer was lost is sent
  again when Casework says that it holds no receipt for the key. `reconcile`
  leads to that send too, also for a register action. Before, the run waited
  until its recovery time ended, or stopped at the order to check, and nobody
  in the office saw a task. The contract needs `"protection": "business-key"`
  and more than one attempt, as the v1alpha2 mappings and examples have. See
  [what a lost answer does](activities.md#ask-an-office-or-request-a-decision).
- Flow keeps each request with the account that it signs in with at the owner.
  If that account changes while an answer is missing, the run waits with the
  reason `account-changed` and goes on by itself once the account is back. A
  new token or secret of the same account changes nothing. Let open requests
  finish [before you change an account](https://docs.registrystack.org/dev/operate/flow/#change-the-account-of-flow-at-an-owner).
  This covers registers, documents, messages and direct HTTP requests.
- A document or an access that never left for Document Store is sent under the
  account that Flow uses now. If a policy gives the document to another custodian
  than the installation names, Flow stores nothing and the run can be cancelled.
- An upgrade that still serves earlier runs says which token reference or client
  it has to keep.
- The host can fetch and renew its own tokens. Name a client as `privateKeyJwt`
  in an operation of the installation, in place of `tokenRef`. A token behind
  `tokenRef` still needs somebody to renew it. An operation with both is refused.
- An upgrade can move an operation from `tokenRef` to `privateKeyJwt`, or back,
  while its requests are open, if both are the same account and nothing else of
  the connection changes. `plan` and `apply` compare the two accounts. After
  `apply` nobody needs the earlier token file or client. The host reads it from
  the secret providers of the earlier installation.
- If an owner refuses the sign-in of Flow with its own 401, also with a fresh
  token, the run waits and goes on by itself when the owner accepts it. It takes
  no `refused` path and uses up no approved attempt. If a partner may have taken
  a write before it answered 401, the attempt counts and Flow asks by key first.
  One warning names the operation. Before, the run ended on the `refused` path
  or waited for `reconcile`.
- If the register of an office is away, Casework says so before it opens a case.
  The question waits and goes again without a command, and uses up no approved
  attempt. Before, a longer absence used them up and the run was held as
  `unknown`.
- In format v1alpha2, a write that its owner itself refuses with 403 took
  nothing. The run holds with the reason `not-sent`, and after the grants are
  corrected `reconcile` sends it. A 401 or 403 that does not come from the owner,
  for example from a proxy, leaves open what became of the write. This covers
  register actions, proposal commands, reviews, documents and messages.
- A run without a token for its owner waits with the reason `token-unavailable`,
  uses up no attempt and goes on by itself. A client that the sign-in service
  refuses is reported once as a warning. Before, a missing token had the reason
  `owner-unavailable`, or it held the run.
- If one owner refuses a shared token, the others keep using it until a fresh one
  is there.
- `plan`, `apply` and `serve` name the operation and the cause if they cannot use
  an owner: no token, a refused client, or an owner that is away or refuses the
  account.
- A call that certainly never left the host uses up no attempt. The next try
  follows after a pause. Before, such a call counted, so an operation with one
  attempt was never made. In format v1alpha2, an answer to a message or
  a document that asks to wait (429) costs no attempt either, and its wait is
  not taken from the recovery time. The same request follows under the same key
  after the wait it asked for, up to the deadline of the run. Meanwhile the
  reason is `owner-busy`, and `checkExpectedAt` says when it goes on. Stopping
  the run still asks the receiver. A 429 of Notifications without its typed
  problem can come from a gateway, so Flow looks before it sends again.
- A message that waits for a limit of Notifications says so. For a caller with
  `read-all` its occurrence has `limit` with a `name` (`recipient-limit`,
  `daily-limit` or `rate-limit`) and `until`, the time of the next try. When a
  wait is longer than an hour, the host writes one log line with the run, the
  step and the next check. It has no address and no value.
- An owner that gives no answer to the check before a call holds no run. The
  check is repeated after a pause, uses up no attempt and leaves other
  branches free. Meanwhile the status is `waiting` with the reason
  `owner-unavailable`. A caller with `read-all` also sees the connection and
  since when in `occurrences.unanswered`. A refusal still holds at once.
- The recovery time of a call begins with the first request that its owner may
  have taken. A call that never left, or that was only refused, goes on until
  the run ends, however long its owner is away, and needs no operator. The pause grows with the absence up to
  five minutes, and a random part keeps the runs apart. A wait for a proposal
  keeps the limit that its author set.
- `reconcile` no longer stops a retry that goes on by itself. If the owner does
  not know the key and every request was refused, `reconcile` sends the same
  request again. If one may have arrived, it only asks the owner. The status
  then offers `sendAgain` with the risk, the connection and the time of the
  first request. A second `reconcile` with `"sendAgain": true` asks the owner
  once more and sends the same request under the same key, with the approved
  attempts and recovery time. It never sends after a cancel or the deadline, or
  without a key that the owner protects. For a partner outside the products it
  is offered only within `evidenceSeconds` of the first request. The audit
  entry `send-again` names the person and the number of the order.
- Every blocked v1alpha2 run can be ended, and is then erased like any other. Only
  a run that an upgrade holds first needs its earlier installation back.
  A `cancel` asks each owner to close the open keys whatever held the step, also
  after the recovery time and while the owner is away for a time. A
  second `reconcile` is no longer needed, also after an interruption.
  `close-unverified` ends a step whose owner cannot settle it. `nextAction` of
  the run can now be `operator-cancel` or `operator-close-unverified`, and
  `actionFrom` says from when the command is accepted.
- A command of a person no longer fails because Flow asked an owner again after
  the status was read. An answer, a hold, another step, another command and the
  deadline still refuse it, now with `409 flow.run.changed`. Before, this was
  `flow.request.conflict`. A request that left in the meantime refuses
  `reconcile` and `close-unverified`, and does not refuse a stop. The answer
  to a command then has `mayHaveArrived` with the number of open requests, and
  with their steps for a caller with `read-all`.
- `cancel` and `withdraw` of a v1alpha2 run accept `"evenIfChanged": true`. They
  then count whatever has happened since `expectedRevision`, also while a list of
  many items gets its answers. `changedSince` in the answer says what has
  happened, in full only for a caller with `read-all`.
- A stop that comes after the run has reached its end is refused with
  `flow.run.end-reached`. Before, this was `flow.request.conflict`.
- The audit entry of every command has `expectedRevision`, the revision of the
  status that the person had read, and the number of requests that may have
  arrived.
- `reconcile` gives a read its attempts and its time again, and asks once more
  after an answer that Flow could not accept. Each command gives one more round,
  and none after the deadline of the run. The audit has an entry `read-again` for
  each such read. A status offers `reconcile` for a read whose attempts are used
  up.
- A `reconcile` that would do nothing is refused with
  `flow.reconcile.nothing-to-ask`. It changes nothing, and `notAsked` in the
  answer has the reasons. If it does something, `reconciled` in the answer has
  the number of requests that Flow asks for, and the reasons of the other steps.
  Its `note` says when the last approved try of a read is still on its way, so
  that one more order may be needed.
- `nextAction` names `operator-reconcile` only when a `reconcile` does something.
  Status and command follow the same rule for every reason that can hold a step.
- While the time for a correction runs, `reconcile` asks Casework once more for a
  return proof that was missing (`return-proof-unavailable`), and the status
  names `reconcile`. The question costs no attempt.
- `reconcile` with `sendAgain` is refused with `flow.reconcile.nothing-to-send`
  after a cancel and after the deadline of the run. The status stops offering
  it at the same time. Before, it was accepted and sent nothing.
- A refusal by a register is held as `owner-refused` with the public code of the
  register. An answer signed with a key that is not activated is held as
  `untrusted-key`. Both were `invalid-evidence` before.
- Two lost questions of one run no longer stop each other.
- An external contract can declare `keepsEveryKey`. Then the answer of the
  partner that it does not know a key counts for as long as the run lasts.
- The status of a run names an accepted `cancel` or `withdraw` in `stopping`,
  also while the run is still blocked.
- A document or a message that its owner refused because of the account, with a
  typed 403, was not sent. After the grants are repaired, `reconcile` sends the
  same request.
- Work that an owner accepted is asked for once more before it is held as
  `recovery-expired`. An answer given while the host was stopped is found.
- A token issuer that answers 408, 429 or 5xx counts as absent, like one that
  gives no answer. Its refusal holds at once, also for a proposal command.
- A function gateway without a connection, or without a token for it, uses up
  no attempt. A register action without a token is treated the same.

- A call that certainly never left the host uses up no attempt. The next try
  follows after the usual delay, until the recovery time of the operation ends.
  Before, such a call counted, so an operation with one attempt was never made.
  For a direct HTTP call this covers a refused connection, a partner that hangs
  up during the TLS start, a name without an address and Flow's own limit of
  requests per minute. A certificate that is not trusted blocks the run with
  `authority-denied`. An answer of the other system such as 429 or 503 still
  counts. So does every try of a read whose procedure has a route for the end of
  its attempts. A direct HTTP call that waits before the send until the whole
  time limit of the operation is over may count too.
- Flow stays up while its database is away. The log and `/ready` report the
  outage, `/health` answers, and work goes on when the database is back. The
  recovery sweep no longer delays requests. A stop signal ends the service
  within ten seconds.
- A v2 run goes on after a pause longer than `maximumDelaySeconds`. Before,
  each run whose next check fell into the pause was blocked and needed
  `reconcile`. A check that became due while the worker was stopped runs at
  the next start, and a later one keeps its time. Flow looks up a write whose
  reply was lost and does not send it again without an answer of the owner. A
  plain read may be repeated. If the owner no longer keeps the receipt for
  an unanswered write, an operator decides what to do. The log gives the
  number of late runs and the longest delay. The metric
  `flow_late_checks_total` counts late checks.
- A lost database connection no longer blocks a v2 run. A step repeats its
  work for up to a minute. If the engine ends an execution all the same, the
  recovery sweep starts a new one, which continues from the ledger. After
  three new executions without progress the run waits for `reconcile`. A write
  that only a person can settle is never repeated this way. A run that needs
  six new executions within an hour waits before it goes on, up to an hour. One
  that needs six within a day gives the reason `execution-restarted-often` in
  its status and counts in the metric `flow_often_restarted_runs`. A command
  ends the pause.
- The new execution of a v2 run goes on at once after a request that the
  replaced execution had reserved and did not send. A request that may have left
  keeps its reservation, and its answer wakes the new execution.
- A v2 run that stands still although the engine calls it running gets a new
  execution too. The metrics `flow_stalled_runs` and `flow_stalled_seconds`
  report the runs where this is not possible. `flow_sweep_age_seconds` and
  `flow_sweep_unavailable` show whether the recovery sweep does its work.
  `flow_unsettled_writes` counts the writes a person must check, and the log
  names each one.
- The history of a v2 run stays small however long it waits. Before, each
  check made the history longer until the run failed.
- An ended run whose history cannot be erased no longer keeps the history of
  other ended runs from erasure. The metric `flow_kept_histories` counts such
  runs, and the log names each one with the reason.
- Flow records the history of an ended run as erased only when the engine holds
  none.
- A hint that arrives while a check is running makes the next check due at
  once. Before, the run waited for its usual interval.
- BREAKING: The interpreter for v2 is now `2.1.0` and cannot continue a run of
  `2.0.0`. `migrate`, `plan`, `apply` and `serve` refuse a ledger that holds
  such a run, open or ended, with `flow.deployment.history-unsupported` and
  change nothing. Finish the open runs on the earlier version. Then start this
  version with a new database and keep the old one for its records.
- A direct HTTP receipt or an Evidence answer dated up to 60 seconds ahead of
  the Flow host is now accepted. A later date leaves the call unclear instead
  of ending the run. Flow asks again, never repeats a write because of it, and
  names the clock and the operation in its log. An expiry still ends at its
  exact time, and a date ahead does not make an answer usable for longer. The
  same rule holds when a later request uses a saved Evidence answer. If the
  dates of an Evidence answer do not fit each other or the approved
  lifetime, the log says so.
- An open run carried over an upgrade now reaches external services and direct
  HTTP partners under the rules of the active installation: allowed networks,
  answer and request size, time limits, trusted certificates and requests per
  minute. Different rules no longer stop the activation. The request itself
  must still match, and the approved binding of the run still caps an attempt.
  If the destination is no longer allowed, Flow sends nothing and holds the run
  with the reason `authority-denied`. Correct the rules and send `reconcile` to
  go on. For a fixed numeric address outside the allowed networks, the
  activation itself is refused. So is one that removes a connection an open run
  needs.
- An open run carried over an upgrade refuses an answer signed with an Evidence
  key that any loaded installation lists in `revokedKeyIds`. Flow holds the run
  and gives the reason in its log. An answer accepted before the revocation
  still counts until its `usableUntil`. Keep the ID listed as long as older runs
  are open.
- An open run carried over an upgrade goes on when an Evidence issuer changes
  its signing key. It also trusts the keys that the active installation pins for
  the same operation of the same service and issuer, except revoked ones.
  Activate an installation with the new key before the issuer signs with it.
- A size limit of the installation no longer blocks a direct HTTP write for
  good. A request over `maximumRequestBytes` stays on this host and uses up no
  attempt. An answer over `maximumResponseBytes` leaves the write unclear,
  because the partner may have done the work. Flow asks again and never repeats
  the write because of it. A read tries again within its approved attempts and
  then takes the route for an exhausted budget, if the process has one. The log
  names the limit, its value and the operation. After raising the limit, send
  `reconcile` if the run is held. A lookup or a cancellation no longer needs
  room for the files of the first request.
- A limit of the installation cannot be lower than what the active package asks
  for. The activation is still refused, and now names the operation, the limit
  and both values.
- A request over a size limit that the approved package itself sets is refused
  before the step is handed over. The run is held with the reason
  `binding-invalid` and can be cancelled.
- Flow defaults to production. [Prepare a fresh database](../../crates/registry-flow/README.md#prepare-a-production-database)
  with distinct migration and serving logins. Existing preview ledgers stay
  in development. Keep using `--posture development` for those ledgers.
  Use the private `/health` and `/ready` probes to check a running host.
- BREAKING: Stop writers, run `migrate` and check `plan` before serving.
  Review any listed prior bindings and unavailable returns. One `reconcile` checks
  each eligible held request. Verified late results can settle the original
  request. A message's send deadline no longer ends delivery tracking.
- For a [corrected filing](activities.md#return-a-filing-for-correction), review
  `reviewReturns` and any `unavailableReviewReturns` in the operator plan.
  Flow can verify a return after the original payload is erased if Casework
  still retains the result and the link remains eligible.
- Update both ends of the optional [Evidence operations binding](integration/evidence_journey/README.md)
  together. They now check the installed generation on every request and reply.
- Both installation formats use the same structural checks offline and at
  startup. A [date wait](procedures.md#wait-before-asking-an-office) can
  precede an office question. Check repeated questions for routes that reach
  the repeat outcome without an answer.
- BREAKING: `call lookup` and `POST /v1/runs/lookup` require `read-own` or `read-all`.
  Complete arrays are limited to 64 visible runs and 1,048,576 bytes. For
  `flow.lookup.page-required`, [request a page of status links](../../crates/registry-flow/README.md#list-runs-for-a-reference).
  The migration builds both lookup indexes. Confirm with `call lookup`
  using the same reference and `"page": {}` on standard input.
- `flow-runtime check` now refuses every runtime file setting that startup
  refuses without opening a secret, package or service file: an empty client
  or scope list, a secret reference that is malformed or names a provider the
  file does not enable, a key source other than `static`, a database transport
  Flow does not serve, a listener that is not on loopback, and a
  `maximumDelaySeconds` not above `sweepSeconds`. Each finding has a
  `flow.runtime.*` code and names its member. `capabilities` and `serve` now
  also refuse a wrong `database.migrationUrlRef`, which only `migrate` used
  to report.
- `flow-runtime` and `flow-host` print why they refuse a runtime file. The
  refusal keeps its `code` and gains a `diagnostic` with the setting, the file
  name and what to write, as `check` words it.
- `flow-host` also names the setting when an installation does not fit the
  package: a missing or too low `workLimits` with the numbers the package
  needs, another `capabilityVersion`, a provider that is missing, unused or
  different, and a hook that does not match its process. These findings have
  `flow.installation.*` codes. A package that is not the approved one is named
  with `flow.runtime.package-mismatch`.
- `flow-host --runtime FILE check` checks the runtime file as well and compares
  the installation with the package it names, without a secret. It reports a
  warning when a file takes a value from the environment and `--environment` is
  not given. Without `--runtime`, the text report ends by saying that the
  package was not compared.
- The JSON report of `flow-host check` has a member `packageCompared`. It is
  `false` when the check did not compare the package with the installation, so
  a report with `"ok": true` then covers only the files it read.
- The project schema states the form of a process `file`:
  `processes/<name>.bpmn`.
- `POST /v1/flows/{flow}/runs` now returns HTTP 400 with
  `idempotency.key-invalid` for a missing or invalid `Idempotency-Key`.
  Send the header once with 1 to 256 visible ASCII characters and no spaces.
  Malformed JSON still returns `flow.request.malformed`. The Rust client
  distinguishes invalid keys with `Error::IdempotencyKeyInvalid`.
- `flow-host plan`, `apply` and `serve` name the template package when a render
  operation does not fit the document service. `flow.document.other-package`
  gives the served digest and the one in the installation.
  `flow.document.not-offered` gives the document type, version and locale that
  the package lacks. Before, the host said only `flow.request.invalid`.
- `POST /v1/flows/{flow}/runs` names the input field when it refuses a start
  with HTTP 422. The problem has `fieldPath`, for example `/level`, when a
  declared field is missing or has a value outside its type. A field inside a
  list is named without its row. The answer repeats no value and no field name
  that the flow does not declare, and only a caller who may start the flow gets
  it. The code stays `flow.request.invalid`.
- BREAKING: Rebuild projects with a collection map and update the nested installation types before replacing an earlier Flow source preview.
  Work on a copy. In affected installation variants, rename `kind` to `type`
  inside `delivery`, `register.collection.request` and `register.proposal.request`.
  Keep the top-level `kind: FlowInstallation`. The installation digest changes.
  Check access durations against the owner's policy. Grants can last at most
  8760 hours, or 720 hours when linked to a notice. Check the [message retention requirements](activities.md).
  Run `flow-host --posture development --installation "$FLOW_INSTALLATION" check`.
  For a collection map, reports and compiled plans now use `maximumItems`,
  `maximumBytes` and the input key `$items`. Keep the original BPMN.
  Run `flow test "$PROJECT"`, then `flow build "$PROJECT" --output "$NEW_PACKAGE"`
  with a new directory. Review the package digest independently and run
  `flow verify "$NEW_PACKAGE" --digest "$APPROVED_DIGEST"`.
  Set `package.root` and `package.expectedDigest` in the runtime configuration
  to the new path and approved digest.
  Pause admissions, finish open runs and reconcile outstanding deliveries
  on the active version before stopping its workers if a prior package
  or binding is incompatible. Follow the [host upgrade steps](README.md#operate-a-development-host)
  to migrate, review and approve a fresh plan before applying it.
  Keep the old packages and receipts with their original digests.
- Capability version 2 binds provider operations by checked activity,
  complete settings, producer and installed grants. The checker accepts
  bounded collections, local preparation and iteration. The host supports
  independent office, register, notification, rendering, storage, access
  and message operations. See the [activity guide](activities.md).
- For new signed URL deliveries, bind BReg to
  `/v1/triggers/{trigger}/hooks` for an empty success answer. The
  `/events` endpoint still returns the JSON admission receipt. Reconcile
  older pending deliveries with the original Flow run and owner before
  rotating any destination. Keep the prior configuration and signing
  keys available through its replay window.
- Stop admissions and workers before upgrading an existing deployment.
  Pending work requires the original binding. Review fresh native exports
  after owner updates. See the [upgrade guide](../../crates/registry-flow/README.md#upgrading-an-installation).

- BREAKING: Upgrades with open runs or cancelled runs awaiting delivery
  reconciliation now require the same prior runtimes at `plan` and `apply`
  as at `serve`. Repeat `--prior` for each required runtime.
  Run `flow-host --posture development --runtime "$FLOW_RUNTIME" --installation "$FLOW_INSTALLATION" plan --prior "$PRIOR_RUNTIME"`
  and check that `inventory.incompatible` is empty before approving the new
  digest. If bindings have changed, finish open runs and reconcile unknown
  deliveries on the active version first. Embedded hosts pass verified plans
  to `Database::activate_with_priors`.

- Fixed: a schedule continues after a release with other time zone data. Before,
  Flow refused the schedule and its approved package as incompatible. The next
  start now follows the data of the release. A start that was already decided
  keeps its time and never runs again. A package keeps the version it was
  approved with. `capabilities` and `plan` show it as `approvedRulesRevision`,
  next to the `rulesRevision` that the host calculates with. Run one
  release on all replicas. A package with a schedule that was installed before this
  change is refused once: finish its open runs and apply it again, but not in
  the hour before a planned start. Export the procedures of a project with a
  schedule again.
- Fixed: schedules follow the current clocks. Flow contained the time zone data
  of March 2025 and now contains IANA 2026f. Starts were one hour wrong in
  Morocco and Western Sahara since 20 September 2026, in British Columbia,
  Alberta, the Northwest Territories, Manitoba and Cuba since 1 November 2026,
  and for one hour on each day that the clocks change in Moldova.
