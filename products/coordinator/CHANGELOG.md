# Registry Coordinator changelog

## Unreleased

- Fixed: `coordinatorctl check PROJECT --runtime-config` refuses what
  Coordinator refuses for that workflow at startup: a profile list, such as
  `recoveryProfiles`, that lets nobody do work the workflow leaves to a person,
  and a delivery key under `eventSources` for a trigger the workflow does not
  bind to that source.
- Fixed: `coordinatorctl check --runtime-config` accepts a file whose
  `actsAs` of an access profile is a `${...}` expression that the check does not
  fill. Before, it reported that the role is wrong.
- Fixed: the OpenAPI document gives the form of `workflowRevision`,
  `operationRevision`, `completionRevision` and `failurePath` in every answer,
  and says that a run that can be retried has no `nextAction`. The answers do
  not change.
- After a lost answer or a worker crash, Coordinator can repeat a BReg Action,
  the start, submission or cancellation of a BReg Proposal, or a Casework review
  request with the original content, caller and key. Without a recorded caller
  the command waits for a person. Automatic repeats stop after ten attempts
  in all or one hour from the first send, whichever comes first.
  An outage or rate limit during a repeat leaves the command in doubt and
  allows another attempt within those limits. A refusal, failed sign-in,
  changed caller, cancellation or the run deadline can stop repeats earlier.
  `inspect` shows `recovery.repeatableUntil`, `doctor` reports
  `automaticRepeatSeconds` and `coordinator_automatic_repeats_total` counts
  repeats by product.
  Stop Coordinator before restoring BReg or Casework. Start in recovery-only
  mode, place the restore hold and check commands in doubt before releasing
  the holds. A restored product may have lost the key for work it already did.

- BREAKING: the history of a run lists what happened as `items` instead of
  `entries`, like every other list. This covers `GET /v1/runs/{runId}/history`,
  the JSON output of `coordinatorctl history`, the OpenAPI document and the
  Rust, Node.js, Python and TypeScript clients.
  - What to change: read `items` in clients and in scripts over
    `coordinatorctl history`. Upgrade the clients and Coordinator together.
- TypeScript client now keeps `expected` in `keptBodyFields` on
  `POST /v1/runs/{runId}/cancel` (matching `retry-same`) so confirmation
  fields dropped by JSON serialization fail before sending.
- BREAKING: a wrong `reasonCode` on `resolve-follow-up`, `settle-reminder` and
  `accept-late-decision`, and an invalid `noticeReference` on
  `resolve-late-decision`, answer `400 request.reason-invalid` instead of
  `409 reconcile.refused`. The answer names the member in a JSON pointer and
  says what it must be, as it does for `outcomeReference`.
  - What to change: treat this `400` as a request to correct. A `409` from these
    routes now always speaks about the state of the case.
- BREAKING: protected state schema version 13 records the connection of each
  step, whether the step can wait while its service is down, when and as which
  caller a command first went out, and the reference of a case. There is no
  upgrade in place from v0.62.0 or any earlier version.
  - Migration: finish the open cases on the old version, then `apply` to a new
    namespace and database identity.
- BREAKING: `check` refuses a new version of a package that has a word whose
  check can be slow in one of its schemas, with
  `coordinator.definition.slow-check`. These are the input, the outcomes, the
  type of an event, every Transform, and the input and the output of every
  operation. The words are `unevaluatedProperties` with a value other than
  `true`, `format: regex`, and patterns
  with look-around, back references, atomic groups, possessive repeats, `\b` or
  `(?x)`. In the input, in the type of an event, and in a Transform that runs
  during the start, a `$ref` that can lead back to itself is refused too. An
  installed package and its open cases go on.
  - Migration: before you build a new version of such a package, replace the word
    that `check` names. The message says where it is and what to write instead.
    Replace the word in the next version of an installed package too.
- BREAKING: a package with a `$ref` that leads back to itself with the same value
  is refused with `coordinator.definition.circular-reference`, by `check`, by
  `apply` and when the service starts. So is a `$ref` that names no place in its
  own schema, a `$ref` in a schema that has an `$id` with a text anywhere, also in
  an example, and a tree in a schema that sets `unevaluatedProperties` to
  a value other than `true`.
  Any other tree, whose `$ref` is below a field or an entry of a list, is not
  meant. The `responseSchema` of a connection in `runtime.yaml` follows the same
  rule.
  - Migration: remove the `$ref` that the message names, write out the levels that
    you need, then package and apply the workflow again. The open cases of the old
    package stay held. Cancel them and start them again on the new package, or let
    their deadline end them.
- BREAKING: in the Rust client, `ExpectedRetry` has the new public member `code`,
  and `ExpectedCancel` has `checked` and `attempt`.
  - Migration: code that builds them with a literal has to add these members, with
    `None` for the request as it was before.
- BREAKING: a changed address, client, audience, scope, issuer or limit of a
  connection that a workflow uses needs `apply` before the restart. `apply`
  records these settings, and a process with other ones serves nothing and exits
  1 with `settings-not-applied`. Before, a restart was enough while no case was
  open.
  - Migration: after such a change run `plan` and `apply` with the changed
    runtime file, then start the service with it. A new signing key or an unused
    connection needs no `apply`.
- Added: the owner of a procedure can name one text field of the start as the
  reference of a case (`workflow.caseReference` with `path` and `label`), so that
  an operator sees which application a run is for. The operators of the workflow
  see it in `list`, `status` and `inspect`, and `coordinatorctl list
  --case-reference VALUE` or the header `Registry-Case-Reference` on
  `GET /v1/runs` finds the cases with exactly that value. Requesters always read
  `null`. The value is stored sealed, erased with the payload, and never written
  to the journal, which records each search of the right form. It is off unless it
  is written. The Rust, Node.js and Python clients have the member and the filter.
  In the Rust client, `RunStatus` has the new public member `case_reference`. Code
  that builds a `RunStatus` with a literal has to set it.
- A process that runs with settings that are no longer the applied ones stops
  before its next step and ends no case. Before, a second process with a wrong
  address could start while no case was open, and then ended the cases of the
  good one as `failed` with `binding-conflict`. A case that meets another
  binding all the same now waits in `attention`, and `retry-same` goes on.
- `plan` and `deployment-status` report `settingsChanged`, and so does the audit
  record of `apply`. No value of a setting is shown. A plan with a changed setting
  never applies unattended (`coordinator.unattended.settings-changed`). `install`
  of a reviewed bundle refuses such a plan before it stops a service.
- A command that the service refuses after an earlier attempt got no clear answer
  now waits with `refused-after-doubt`. Before, the code was `product-refused`, so
  alarms on that code need the new one too. The run still waits in `attention`
  with `uncertain: true` and does not take its refusal route. The operator page
  says how to look at the receiver and end the run. `coordinatorctl reconcile`
  no longer advises a retry for this code.
- The operator page says what `lease-lapsed` means, with and without a request in
  doubt, and how soon an early decision counts.
- The history names the next step: every entry whose `result` is the next step has
  `resultLabel` beside it. It is absent when the step has no label or the
  stored definition cannot be opened. The steps in `ranOut` of the run counts
  have `workflowLabel` and `stepLabel`, as the groups have. Rust callers that
  build `RanOutStep` or `HistoryEntry` themselves must set the new members.
- A case whose decision names another version of the office's policy than Casework
  has now waits in `attention` with `review-policy-differs`. `retry-same` goes on
  when the policy is back. Before, the case ended as `failed` with
  `product-refused`, so alarms on that code need the new one too. The operator
  page says how to find the difference, and it now explains
  `review-request-unknown` as well.
- `--recovery-only` and `deployment-status` warn when the connections are not the
  ones that were last applied, also beside `live-binding-conflict`.
- `doctor` (`state.processes`) and `deployment-status` (`processes`) list the
  processes that have a database session: version, mode, whether they have the
  applied settings, since when they are connected and when they were last seen.
  The sessions carry an `application_name` for it, which replaces one from the
  database address.
- The start of the `reviewed-notice` tutorial session downloads each missing
  container image before it starts anything, shows the progress, and has no time
  limit for it. A failed download names the image and leaves nothing to clean up.
  Before, a slow connection cut off a later Docker command, and `stop` could not
  confirm the cleanup.
- Documentation: run one Coordinator process for each database. A second one with
  the same settings is not refused, but it is not supported yet.
- Coordinator works on up to 8 steps at the same time, so one service that hangs
  holds up only the cases that need it. By default up to 4 steps call the same
  product and up to 2 the same outside service, all outside services together get
  at most 5 places, and one place stays for timers, choices and endings. Before,
  one step ran at a time. Set `maximumConcurrentCalls` on a connection for
  another number, for example `1` for a provider that takes one call at a time. It
  is not part of the live run binding. `evidence` connections do not have it.
- A service that fails three times in a row no longer uses up the attempts of all
  its cases. Coordinator holds its steps back and lets one step try after 30
  seconds, 1, 2 and 4 minutes, and then every 5 minutes. The first clear answer
  ends it. The other cases are not sent in the pause. One that was in doubt
  before stays so. Waits and steps with `onFailure` go on, and so do reads when
  only commands failed. A refusal is an answer, a doubt is a failure. The oldest
  and the newest step take turns, so a correct case does not wait behind many
  faulty ones. After an answer that cannot be used, the pause is 2 minutes at
  most. `doctor` reports `paused` for each connection, and the metric is
  `coordinator_connection_paused`.
- A command in doubt that has waited for ten minutes in such a pause is held
  before the limit of its case: in the last quarter of its time, at most one day
  before the end. The case waits in `attention` with `held-before-limit`, and a
  person who looked at the receiver can use `retry-same` until the limit. Before,
  only the end of the run was left. A case without a doubt, a step in a long
  queue and a review withdrawal are not held.
- A command to an `external-http` connection that a gateway answers with 502 or
  504 is held with the code `transport-uncertain`, before `external-uncertain`. It
  is in doubt as before.
- A call to an `external-http` or `service-function` connection may take 10
  seconds by default, before 2, and `attemptTimeoutMilliseconds` may be up to
  120,000, before 2,000. You can change it while cases are open, except from or
  to a value below 2,000.
- A reply of an `external-http` or `service-function` connection may have up to 1
  MB: `maximumResponseBytes` takes 1,048,576, before 65,536, which stays the
  default. You can change it while cases are open, except from or to a value
  below 65,536. A receipt of a function keeps the limit of 65,536 bytes. Above
  65,536 bytes the `responseSchema` of the connection can't have words whose
  check can be slow: a `$ref` back to itself, `uniqueItems`,
  `unevaluatedProperties`, `format: regex`, and patterns with look-around, back
  references or similar.
- An operation that calls an outside service accepts `keep: declared`. The case,
  the Transform and the log then get only the fields that `responseSchema`
  names. `check` refuses a schema that leaves a name open.
  `coordinatorctl test` lists the fields that it leaves out under `leftOut`, and
  the metric `coordinator_replies_missing_declared_field_total` counts replies
  that lack a declared field. Packages without the word keep their digest.
- A reply over `maximumResponseBytes`, or too large for a Transform together with
  its command, has the code `external-response-too-large`, before
  `external-invalid-response` or `external-interpretation-failed`. One with too
  many entries, values or levels has `external-response-too-complex`, before also
  `invalid-response`. A read fails and a command is in doubt, as before.
- A check of a wait that learned nothing no longer writes the state of the case
  again.
- A stop waits for the calls that are out. With the default time it can take 21
  seconds, before 15, and with the longest call 131. Set the stop timeout of your
  supervisor to 31 seconds or more, and to the longest call plus 21 seconds in
  the same change that raises the call. The Helm chart
  (`coordinator.terminationGracePeriodSeconds`) and the Compose files of the
  business registration example do. A slow HTTP client gets at most 15 seconds of
  a stop.
- An `external-http` connection with a `commandPath` and a `service-function`
  connection accept `repeatedCommand`. With it the operator states that the
  service does the work only once for one `Idempotency-Key`, also while the first
  request runs, and for how many hours it recognises a key. A command without a
  known result then goes again by itself with the same key and content, after a
  crash, no answer, a lost connection, a 502 or 504, or `uncertain` from the
  Transform. The next send comes at least 30 seconds after the last one, and after
  ten attempts or nine tenths of the hours a person decides. Without it nothing
  changes: such a command waits for a person at once. Coordinator cannot check the
  statement, so ask the provider first, and never set it on an outside connection
  that moves money: use a `payments` connection. `check` and the start of the
  service list it, `doctor` shows `keyRecognizedHours`, and `inspect` shows
  `recovery.repeatableUntil`.
- `coordinatorctl doctor` and `GET /v1/doctor` report `shutdownGraceSeconds`, and
  under `connections` the calls at the same time, the time of one call and the
  largest answer that are in use.
- The pause between two reads of a wait counts from the record of the answer, not
  from the start of the read.
- Documentation: Coordinator waits at most 5 minutes when a service asks for a
  longer pause with `Retry-After`. The page named 86,400 seconds, which is only
  the largest value that it accepts.
- `check` warns with `coordinator.runtime.lanes` when
  `database.pool.maximumConnections` is under 10, because fewer steps then run at
  the same time, and when `maximumConcurrentCalls` is above what they allow.
- The answer of a call that was out while `apply` ran is recorded. Before, the
  run was held for a person. When `apply`, a restore hold or a restore review
  comes just before a send, nothing is sent or recorded, and the step is taken
  again. Before, it could be recorded as `deadline-reached`.
- An outcome that could not be recorded because the database was away is recorded
  again each second until the lease is taken over. A crash inside one step no
  longer ends the service.
- Metrics: the gauges `coordinator_connection_oldest_due_age_seconds` and
  `coordinator_connection_running_steps` have a label `connection` with the names
  from the runtime file. `coordinator_step_attempts_total` has the outcome
  `crashed`, and `coordinator_metrics_sample_failures_total` the sample
  `connections`.
- After a crash or restart, a step whose worker stopped goes on by itself when no
  command of it is in doubt. Before, only reads did, and every wait, timer,
  choice, ending and unsent command stopped the run in `attention` with
  `lease-lapsed`. The run stays `running` with that code until the next attempt.
  A wait that ends meanwhile reads its result once more before its timeout route,
  except a poll of an outside service. A lapse in the tenth attempt still ends in
  `attention`: look for the cause of the restarts first, then use `retry-same`.
  When the limit of the case passed meanwhile, a call or a wait ends `expired`
  and the office gets its work, also after a lapsed read. A choice or an ending
  still goes on. A mutation or evaluation that may have been sent still holds for
  a person. Runs that are already in `attention` stay there and need `retry-same`.
- Coordinator signs in and checks the register before it marks a command as sent.
  A crash, an outage or a slow sign-in at that point leaves nothing in doubt, and
  the step goes on by itself. Before, such a step waited for a person. A command
  to an outside service or a function has the whole
  `attemptTimeoutMilliseconds` from the moment it is sent. Before that, the
  look-up of the name and the sign-in must end within 5 seconds from the start of
  the attempt. An attempt can therefore take longer than before. An evaluation and an Evidence request keep the old order.
- The history of a run can have an entry `call-not-sent`. It follows a
  `call-sent` whose call never left Coordinator, because saving the mark took too
  long. The next attempt sends the call. The entry is missing
  while an earlier attempt is in doubt.
- A command that may have arrived goes out again only under the same issuer and
  subject as the first time, and for the Registry Stack products only within one
  day. Before, a service with another identity could repeat it as a new command.
  Such a run now waits in `attention` with `caller-changed`, `repeat-too-late`,
  `send-record-missing` or `send-record-unreadable`. After a look at the
  receiver, `coordinatorctl retry-same --expected-step --expected-generation
  --expected-code` sends it once more, except with `send-record-unreadable`. The
  code counts only for that retry. The audit journal keeps it as `namedCode`, and
  the history as `cause` of the entry `retry-same`. In the API and in the Rust,
  Node.js and Python clients the code is `expected.code`. A `retry-same` without
  it gets `409 retry.refused` for such a run.
- A command that may have arrived also goes out again only from the database that
  marked it. After a switch to a standby or a loaded backup such a run waits with
  `database-changed`, which `retry-same` can name, but not under a restore hold
  or a restore review. A start writes a warning when the last command came from
  another database, and `coordinatorctl doctor` shows
  `state.lastSendFromAnotherDatabase`. This does not replace the restore hold: a
  snapshot or a plain copy of the files looks like the same database. `apply`,
  `deployment-status` and the start refuse a PostgreSQL whose runtime role cannot
  execute `pg_control_system()`, `pg_current_wal_lsn()` and `pg_walfile_name()`.
- Added: Coordinator can be started held after a restore. It then serves its
  recovery operations only, as with `--recovery-only`, and places the restore
  hold in its database before it listens. If it cannot place the hold, it does not
  start. A hold that stands stays as it is. No start releases the hold: a person
  does, with `coordinatorctl`. The option for operators is
  `registry-compact --restore-hold coordinator`.
  Rust callers use `StartupInputs::without_sending`. The audit journal records
  the hold with the action `restore-hold-at-start`, by a fixed system identity.
  The new gauge `coordinator_sending_held` is `1` for a process that was started
  this way or with `--recovery-only`.
- While the restore hold stands, the first warning of a start is about the hold. A
  last command from another database is then only noted as expected. A start also
  warns when only the hold on new cases stands.
- A person can end a run whose command stays in doubt. Before, a command without
  a receipt lookup could keep its run open, and a restored deployment closed.
  After a look at the receiver, `coordinatorctl cancel --expected-step
  --expected-generation --expected-attempt --operator-reference --checked
  receiver` ends the run as `cancelled-after-effect` with `receiver-checked`.
  Nothing is sent again, and the result stays `unknown`. Coordinator asks for a
  receipt first where the service has one. A payout needs `--checked
  payment-provider` and an Adapter that answers. In the API and in the Rust,
  Node.js and Python clients the value is `expected.checked`, always with
  `expected.attempt`. If the command went out again after the inspection, the
  cancel is refused. The audit journal keeps it as `checked`, with the step, the
  attempt, the operation and the connection, and the history as `cause` of the
  entry `cancel`. The run then no longer holds back the release of a restore
  hold, `apply`, the closing of office work or erasure.
- An attempt no longer depends on the difference between the clocks of the worker
  and the database. Before, a worker whose clock was ahead lost that time in
  every attempt.
- A command to an outside service or a function whose machine is off is tried
  again and no longer waits for a person. The connection now has half of the time
  of the call, and at most 5 seconds. A service that needs longer than that to
  take a connection is not reached any more.
- A switch to a database copy that may lack the last commits counts as a restore:
  stop Coordinator before the switch, and place the restore hold before an
  ordinary worker starts on the copy. A running service continues by itself, so
  with automatic switching only a copy that confirms each commit protects you.
- The service log has a line with `reminder-unconfirmed` when a worker stopped
  while it sent a reminder. The reminder is not sent again.
- The refusal `live-binding-conflict` now says that a lower
  `attemptTimeoutMilliseconds` or `maximumResponseBytes` of an `external-http` or
  `service-function` connection belongs to the connection of a live run.
- A saved draft can be opened after any change to `dependencies.yaml`, also after
  a new comment. `author --draft` and `--plan` work it out again from the choices
  of the owner and warn with `procedure.draft.installation-changed` until the
  draft is saved. A choice that no longer fits is refused at its place, and the
  refusal has `choices`. Trying a case, saving a version, and sharing or placing
  an activity are refused until the draft is saved again. A change by hand to a
  generated line of the draft is not kept in this case, and the warning says so.
  With the same installation such a change is still refused.
- `author --draft` and `--plan` also open a saved version after a service or an
  office that it uses changed, for example after one more fact for the office.
  They warn with `procedure.version.installation-changed` until the next version
  is saved, and name the examples that cannot be read any more. `--promote` warns
  too. `check`, `test`, `package`, and the other steps of `author` without a
  saved draft still refuse such a version. The tool cannot find every change by
  hand in such a version, and says so.
- `author --draft` and `--plan` open a version from v0.61.0 or earlier that asks
  the same question twice under one policy. v0.62.0 refused one with an example
  that takes both questions, if other routes do not, so its owner could not
  repair it. They leave out only the examples that ask twice, run all others,
  and name the ones left out in the warning
  `procedure.version.examples-not-played`. `--promote` repeats it. This also
  works after the installation changed, for example after the later question got
  a policy of its own. `check`, `test`, `package` and `author --export-activity`
  still refuse a version with such an example. `check`, `test` and `package` now
  name both requests and the office, and `check` says it once.
- `author --draft` and `--plan` now succeed with a warning in these cases, where
  they failed before. A script that used the failure as a check needs
  `--deny-warnings`.
- `author` warns with `procedure.version.timezone-changed` when the time zone is
  not the one of the saved version. An owner can repair the limits of a version
  after the time zone was removed.
- `author --plan` and `--draft` say in `points[].ask` whether the owner can write
  a question for an office at a result, and why not. Before, this was known only
  after the question was written.
- `author --plan` and `--draft` report `limitExamples`: the last day of each
  calendar limit for a start on 15 March and on 31 January 2027.
- `author --office-policies --casework` says in `policies[].state` `fits`,
  `differs` or `missing` for each office, also when one of them differs.
- `points[].ask`, `limitExamples` and `policies[].state` are new members of the
  `author` reports, whose capability names stay the same. A reader that refuses
  unknown members has to accept them.
- `author --plan` and `--draft` also warn with `coordinator.wait.longer-than-case`
  when the waits on one route can together take longer than the procedure, and
  name the steps.
- `author` says a time limit in days, hours or minutes and no longer in raw
  seconds, also when a wait or a notice comes too late for the whole procedure.
- `author --example` and `--promote` name the step of a notice that goes out
  without a `reminder` in the example. They pointed at the replies of the
  generated fixture before. The code of a missing reply to a notice is now
  `coordinator.scenario.reminder-reply`, also in `test`. It was
  `coordinator.scenario.reply`.
- `author --example` names the step of the owner, such as `work-1`, in `step` of
  `lastDays` and `reminders`. Before, it was the wait of the workflow, such as
  `wait-work-1`, which `test` still shows. The warning
  `procedure.ending.not-checked` has the ID of the ending in `related`.
- `check` and `package` accept a workflow with both `serviceDeadlineSeconds` and
  `eventTriggers`. They ended with `coordinatorctl.internal-error` before, and
  also when an event starts a procedure whose correction gateway has the ID
  `event-input`. The digest of a package that could be built before stays the
  same.
- A register change holds a run in place of failing it. With
  `action-contract-changed`, `action-unavailable` and
  `prepared-command-mismatch` the run is now in `attention`, where it was
  `failed`. A script that looks for `failed` with these codes has to look for
  `attention`. An alarm on `coordinator_runs_finished_total{state="failed"}` no
  longer sees these runs. They are in `coordinator_runs_attention{reason="other"}`,
  which shows how many wait now. Before `retry-same`, look for a newer case of
  the same matter: each run has its own key, so BReg can write a second time.
- `coordinatorctl check-actions` reports `stoppedRuns` and `oldestStoppedAt` for
  each Action: the runs that stand there because the register refused their
  saved command.
- A BReg refusal with a code that the saved contract does not know ends the run
  as `failed` with `product-refused`. It counted as an unclear result before,
  with `invalid-response`. The metrics change the other way round: such a run
  counts in `coordinator_runs_finished_total{state="failed"}` and is no longer in
  `coordinator_runs_attention{reason="other"}`. After an unclear attempt the run
  stays uncertain and in `attention`.
- `check --deny-warnings` refuses some saved versions that passed before, so a
  pipeline with it can stop after the upgrade. A version with an example that asks
  one office twice about the same version of a record is refused by `check` with
  or without the option, as in v0.62.0. A version in which this can happen but no
  example shows it still passes `check`, but now with the warning
  `procedure.decision.same-office-again`, and `check --deny-warnings` refuses it.
  Choose another office for the later request and save the next version.
  The warning also comes when the same office decides again on a later reading. If
  that reading always has a newer version, nothing is wrong: accept the warning in
  `check-acceptances.yaml`.
- An activity of `type: order` can say in `function.approval` whether an office has
  to decide first. `{decision: <activity>, onDecision: approved}` requires that
  result on every way to the order, about the same information. Only the last answer
  of that decision counts, so a later request for it takes the approval away. A
  draft without it can be saved and lists the reason `decision-missing` in
  `problems`. `--example` and `--promote` refuse it. The saved version holds the
  requirement in `requires`.
  `approval: not-required` says that the order needs no decision.
  - Without `approval`, `author` and `check` give the warning
    `procedure.order.approval-not-said` when a way reaches the order without an
    approval. Saved versions open and run as before, but
    `check --deny-warnings` refuses such a version. To keep the version, accept the
    warning in `check-acceptances.yaml` with `file: workflow.yaml` and the `path`
    of the step, such as `/authoring/placements/work-3`.
  - To set `approval` instead, change the service and run
    `coordinatorctl project lock`. The saved version then no longer fits the
    service, and `check`, `test` and `package` refuse it. The owner has to open the
    procedure, play the cases and save the next version. Package that one.
  - The warning `procedure.order.approval-used-again` names an order that can run
    twice after one approval.
- A decision can show what another office answered to a question of the owner.
  `review.resultsOf` in `service.yaml` lists the office and the part, `answer` or
  `reason`. The answer comes with its question in quotation marks, and also says that
  the office could not do the check or that the request was closed. If a procedure
  does not ask that office, a fixed text says so. The new warning
  `procedure.decision.answer-not-shown` names a decision that only some ways reach
  with an answer, and the question that is left out.
  `procedure.decision.answer-about-other-information` names a decision about other
  information than the question was. The approval policy has to list each name in its
  display schema, without requiring the one of a reason. Services without
  `resultsOf` and their versions stay as they are.
- The starter `event-permission` contains one Casework project with the policies
  of its three offices, and `service.yaml` pins the digest of its decision policy.
  It also has an activity that issues the permit after the approval, and its
  decision shows the answer of the fire safety office. Its README leads to a
  decision in a running Casework on one computer, with a local sign-in service, a
  person in the team of each office and the runtime files. (#3664)
- `author --office-policies --casework DIR` also compares the approval policy of
  each installed decision: its purpose, version, digest, outcomes and display schema.
  The report has them under `decisions`. The terminal says what was compared, also
  when the digest could not be computed.
  - A pipeline that passed before can now fail without a change to its files. An
    approval policy that differs is an error. A policy that is not in this Casework
    project, or whose digest could not be computed, is a warning, which
    `--deny-warnings` refuses. Before, Casework refused the first request instead.
- `author --promote` asks for an example of each answer to a question, also where
  several answers go the same way: each answer that the owner or the service lists,
  "Could not do it" for a question of the owner, "Closed without an answer" and,
  unless the question stays open, no answer in time. `requiredCases` lists them as
  entries with `kind: result`. Before, one of them could stay untried without a word.
  - A version that was saved without such an example still opens and passes `check`,
    `test` and `package`, also with `--deny-warnings`. Nothing in it changes.
    `requiredCases` shows the open case in its draft, and the next version cannot be
    saved without an example of it.
- `author --example` and `--promote` say in the owner's words when a case comes to a
  step that it has no entry for: which step it is, that nobody has given an example
  answer for it at this place yet, and that whoever tries the case writes it. The
  finding points to `reads`. Before, the text was about synthetic replies. `test`
  keeps its text for hand-written fixtures.
- The starters `event-permission` and `officer-decision` call the digest of a
  submitted version "Version seal" and no longer "Content fingerprint". In
  `officer-answer`, "Plan fingerprint" is now "Plan seal".
- The services of four starters have a new version and digest: `event-permission` and
  `laboratory-order` 1.1.0, `officer-answer` and `officer-decision` 1.0.1. A copy
  that you made before stays as it is.
- A run goes on after a harmless change of the register. If BReg lists the
  Action revision of the run's package in `continuesFrom`, Coordinator prepares
  and sends the call. It also sends a command that was prepared under a listed
  earlier register, with the same bytes and key. The run stopped before with
  `action-contract-changed` or `prepared-command-mismatch`, and still does
  after any other change. This needs BReg v0.63.0. Packages stay as they are.
  - The audit journal gets a new entry `register-change` before each call that
    is sent this way, with the attempt and the reviewed, prepared and current
    revisions. If the journal refuses it, the call is not sent, and the attempt
    is repeated with the code `audit-unavailable`.
  - `coordinatorctl check-actions` shows such an Action as `continues` and
    exits with 0. A contracts file cannot say this, so a difference from a file
    is still `different`.
  - A step that is guarded by an earlier read accepts a further field in
    `domainData` if it is `null`. Every other difference still holds the run.
  - A read under an imported record contract drops a field that the contract
    does not name while it is `null`, which means empty or withheld from
    Coordinator. It failed with `invalid-response` before, and still does once
    the answer shows a value.

## 0.62.0

- BREAKING: No two steps of a workflow can ask Casework under the same policy
  about the same version of a subject. To update a workflow, give the later
  question a review policy of its own, in Casework and in the step or office
  that asks it. Before, only a workflow with a correction refused
  this. In any other workflow the later step got the first request and its
  answer back, so the run went on with the old approval and no officer was asked.
  With another text, the run failed with `product-refused`.
  - This also holds after a cancelled request. A workflow that asks, cancels the
    request at the time limit and then asks the same office again got the
    cancelled request back. Now the later question is refused.
  - A workflow that asks, reaches the time limit without a cancellation and asks
    again only to wait longer is refused too. Use a second `wait-for` on the
    first request instead.
  - `check` refuses the later step with
    `coordinator.definition.repeated-question` when every route to it passes the
    first one and the mappings prove the repetition.
  - `author` lists such an activity in `problems`, with the new reason
    `same-office-again`. A saved draft or version that has one still opens, so
    that the owner can choose another office. `--example` and `--promote` refuse
    it until then. When only some routes pass both, `author` warns with
    `procedure.decision.same-office-again`. A version that v0.61.0 saved with
    an example on such a route does not open. Open it with `coordinatorctl`
    v0.61.0, choose another office or another route, and save it.
  - In all other cases `test` refuses the example, and the run fails with
    `review-already-requested` before the second request is sent. This holds for
    stored packages too. Their digests and definitions do not change. A request
    that was already sent is asked for again. If Casework returns the request of
    an earlier step, the run stops with `invalid-response`.
  - A hand-written example that uses one `requestId` for two review steps now
    fails in `test` with `scenario.reply`. Give each step its own `requestId`.
  - Ways that work: a question of the owner's own (`ownWork: true`), another
    policy, or a newer version of the subject. A question of the owner's own
    brings an answer and no approval, so no register change can follow it.
  - Two steps that use different connections are not compared before the request
    is sent. If Casework then returns a request that another step of the run
    already has, the run stops for an operator with `invalid-response`. This
    check now holds for every workflow, not only for one with a correction.
- A `wait-for-revision` binding can carry a `notice`: one message to the
  applicant for each request for a correction, sent before the first look at the
  register. It can read the public reason of the decision. `withoutReason` is
  the text for a decision without one, and `reasonRequired: true` says that the
  review policy always asks for a reason. A message that was not sent goes out
  later with the same key and text, in the new state `retry`. A refused message
  is `rejected`, and `coordinatorctl list --rejected-reminders`,
  `GET /v1/runs?reminder=rejected`, the clients and the service log
  (`notice-refused`, `notice-not-allowed`) show it. A message that never went
  out before the time for the correction ended is `rejected` too
  (`notice-not-sent`). `--retry-reminders` and `reminder=retry` show the
  messages that still go out later. A message whose receipt
  Messaging no longer holds stays `unknown` and is not sent again
  (`notice-unconfirmed`). A `5xx` answer or no answer from Messaging also leaves
  it `unknown`, until a later check of the same wait settles it. The service log
  names each code of a message once. The case goes on either way. Upgrade the
  clients before you use a `notice`: an older client cannot read an inspection
  with a message in `retry`.
  A procedure without a notice keeps its `workflowRevision`. An older release
  refuses a package that uses it.
- `coordinatorctl settle-reminder`, `POST /v1/runs/{runId}/settle-reminder` and
  `settle_reminder` or `settleReminder` in the clients close a message of an
  ended run that nobody can confirm. Messaging is asked first: with a receipt
  the message is `accepted`. Without one its state stays `unknown`, because nobody
  knows whether it arrived, with `resolvedBy: person` and `resolvedAt`. The case
  can then be closed and erased. Clients of v0.61.0 can still read such a run.
- `coordinatorctl check-actions` compares the BReg Action contracts that open
  runs and active workflows hold with the running register, or with the
  `action-contracts.json` of a changed BReg project (`--action-contracts
  CONNECTION=FILE`). It counts the open runs that could still reach each Action
  and changes nothing. If the runtime file names another package than the active
  one, both are compared: give the active one with `--active-package DIR`. The
  command exits with 0 only if everything is equal, every active package was
  compared and every open run could be counted.
- A run that this release holds because it cannot read its definition now has a
  way out. `cancel` ends it, and it ends at its deadline. It ends as `cancelled`
  only when no call that writes can have been sent, and otherwise as
  `cancelled-after-effect`. The new `failureCode` `review-left-open` says that a
  review of the run may still be open, after a cancel and at its deadline. Such a run counts as current until its
  office closes the work, or without an office until retention erases it. A run
  whose withdrawal Casework did not
  confirm ends with `withdrawal-unconfirmed`, as without a hold. The hold keeps
  the state of the run, and the start of a release that reads the definition
  lifts it, with the audit action `definition-hold-lifted`. `retry-same` and `reconcile` stay refused
  while the run is held. After the end, `reconcile` and `reconcile-reminder`
  settle an unknown result from the saved command, on the original connections.
  While the definition cannot be read, a person can close the office work of a
  cancelled, expired or failed run with a reference, also with `confirmation`.
- `coordinatorctl cancel --expected-step --expected-generation --expected-held`,
  `expected` in `POST /v1/runs/{runId}/cancel` and `cancel_if` or `cancelIf` in
  the clients cancel a run only while it is as the operator inspected it.
  Otherwise the answer is `run.cancel-refused`, and nothing changes. Each check
  of a wait raises the generation, so inspect directly before the cancel. A cancel
  without them works as before.
- One held run no longer stops `complete-execution-recovery`, and an ended run
  with an unknown result no longer stops `release-restore-hold`.
- One ending can let a person close its work with a reference, also in a
  workflow that can change records: `resolution: recorded-reference` on its
  `followUp`, in the finish binding or in `choices.json`. The choice is part of
  the version and of `workflowRevision`. The setting of a whole office is still
  refused there. It cannot stand beside `confirmation` or `lateDecision`, or on
  `deadlineFollowUp`. `author` names every ending that uses it and warns with
  `procedure.ending.refused-change-hidden` when a change was refused or failed
  on a way there, and with `procedure.ending.open-request-hidden` when a request
  got no answer in time. `coordinatorctl check` gives the warning
  `coordinator.follow-up.unsettled-work-hidden` for both, also for a payment, in
  every workflow. An older release refuses a package that uses it.
- A service function in `service.yaml` can declare `tellsApplicant: true`. The
  warning `procedure.ending.applicant-not-told` goes away for an ending when
  each way there passes such an activity with its accepted result after the last
  result that decided the ending, and
  `applicantToldBy` in the `author` report names it. The compiled workflow does
  not change.
- A `casework.submit-review-request/v1` operation accepts `ownWork: true` for a
  question that the owner of the procedure wrote. Coordinator then names the
  procedure and step in `work` and computes the subject digest over the subject,
  the title and the submitted values. A request that sets either itself is
  refused. Two such steps may ask under one general policy about one version of
  a record. A run holds with `office-policy-changed`, `question-changed`,
  `review-result-expired` or `casework-too-old` when a person has to act first,
  and `retry-same` then sends the same request. After `question-changed` a step
  is no longer uncertain, also when an earlier attempt got no reply, because the
  run then has no open request in Casework. No request can name `work` itself,
  with the mark or without.
- The files of a project stay the same. A package with a review request gets a
  new digest when you build it again.
- The owner of a procedure can write a question for an office, with `ask` in
  place of `offer` in `choices.json`: the question, the instructions, the facts
  and up to ten answers. Each answer, *could not do it* and a closed request
  take their own route. In `dependencies.yaml`, an office gains `connection`,
  `questions` and `facts`, and a start or record read in `service.yaml` gains
  `subject`. The question is about the record that the start names, in the
  version that a later step read, if one did. When only a record read names a
  record, every case about that version gets the same answer, and
  the report says so. A fact with `resultOf` shows the answer or the public reason of
  another office. The starter `event-permission` shows a complete procedure.
- `whenLate` on such a step says what happens when the office is late.
  `keep-waiting` leaves the step open until the case ends and can `tell` one
  office. `close-case` ends the case. When there is a time, the task says how
  long the office has. `close-case` also takes a calendar `limit` in place of
  `waitSeconds`. `keep-waiting` needs a whole procedure with `limitSeconds`, and
  is refused in one with a calendar limit.
- `author` adds three warnings: `procedure.late.nobody-told`,
  `procedure.late.closes-case` and `procedure.ending.not-checked`. They appear
  only for questions that the owner wrote. For the questions and decisions of
  installed services, `activities[].whenLate` in the report says that a late
  office closes the case. `check` is unchanged.
- `coordinatorctl author PROJECT --office-policies` writes the display schema
  that the general policy of each office needs in Casework, and `--casework DIR`
  compares the policies with a Casework project: purpose, outcomes, display
  schema, the field for the answer, the required result and the required public
  reason. Each difference is an error that says what to write. A result schema
  with a keyword that could refuse a later answer, such as `enum`, `format` or
  `allOf`, is refused at that keyword.
- The readable report of `author` names steps, results, offices and members by
  title, with the identifier in brackets behind it. The JSON report still says
  titles and lists the identifiers in `related`. Some sentences have simpler
  words, so do not compare them as text.
- `outputs.<name>.onExit` in `workflow.activities` also takes a list of cases.
- A Casework that cannot read a review request or its cancellation
  (`422 request.unprocessable`) now holds the run with
  `casework-contract-differs`. The two products are different versions, so the
  case waits for the upgrade, and `retry-same` then sends the same request.
  Before, a 422 that named no member ended the run as failed.
- Take a review request back when time is up, and still use an answer that came
  first. Add `resultOf: <wait>` to a `casework.cancel-review-request/v1` step.
  If the office answered before the withdrawal, its answer becomes the result
  of that wait and the run continues there. A later `wait-for` for the same
  request can carry `resultOf` too, and an `ask-for-decision` activity accepts
  both. A workflow without it keeps its digest. With `resultOf`, a decision
  after the time limit or the `cutoff` of the wait still counts if it came
  before the withdrawal. Leave it out where the limit must be strict.
- A procedure that sends a case back for correction can take its questions and
  its review back too. The withdrawal needs `resultOf` and is reached only from
  the time limit of its wait. A late "changes requested" that came before the
  withdrawal starts another correction. After a withdrawal that came first, no
  step can read the result of the wait, and a withdrawn review leaves the
  correction. A second wait with `resultOf` stays refused there. Existing
  workflows with a correction keep their digest and behaviour.
- `coordinatorctl test` now holds every reply to a review withdrawal to the
  request that the step withdraws, as a run does. An example fails if the
  reply names another request, subject, policy or submission digest, or if
  `outcome: cancelled` has a result with another status. It also fails if the
  result breaks a rule of the review protocol, for example an empty `resultId`
  or an `availableUntil` that is not after `completedAt`. This also applies to
  existing examples: copy those members from the accepted request.
- A lost reply to a review withdrawal no longer holds the run. This also
  applies to existing workflows. Coordinator sends the same withdrawal again
  with the same key, at most 15 minutes apart, until Casework confirms or the
  run deadline ends the run. Such a run stays `running`, so alert on the new
  gauge `coordinator_withdrawals_unconfirmed`. At the deadline the run ends as
  `expired` with `withdrawal-unconfirmed`, and the `deadlineFollowUp` office
  gets the duty to check the request. This also holds for a withdrawal whose
  `retry-same` did not start before the deadline: it does not go to
  `attention` with `deadline-reached`. While that duty is open,
  `followUp.requestMayBeOpen` is `true` in the inspection, the clients and the
  OpenAPI document. If Casework no longer keeps the result of a request that
  has ended, the run is held with `review-result-expired`.
- A cancel after the run deadline now ends every held withdrawal, also one that
  an `onCancel` route led to and one without a `deadlineFollowUp` office. The
  duty of the office can be closed, and retention can erase the case.
- A cancel is no longer refused because of a review whose withdrawal Casework
  has confirmed.
- `coordinatorctl check` can show a new warning for an existing workflow. The
  search for calls that act without a check of the person's mandate now also
  follows the route of a correction that is overdue. Check the named call: it
  could already run without that check. The workflow and its digest are
  unchanged.
- A whole case and a wait for a Casework decision can end with a calendar
  date. Write `limit: {after: {months: 1}, anchor: {type: wait-opened}}` on the
  wait in a procedure, `limit` with `type: case-started` under `workflow`, and
  the `workflow.timezone` of the institution. Units are `calendarDays`,
  `months` and `years`. The last day counts in full, until midnight. The
  checker refuses a wait that, opened when the case starts, could end on the
  same day as the case or later, on any date and in any time zone. For waits
  that follow each other, `check` warns and `author` refuses. A wait that opens
  late can still be cut short by the end of the case. The checker also refuses
  a calendar limit on a wait without `cutoff: completedAt`.
- The owner of a drawn procedure can set a limit in calendar days, months or
  years. IT adds `timezone` to `dependencies.yaml`. `choices.json` then takes
  `limit` instead of `limitSeconds` for the whole procedure, and instead of
  `waitSeconds` on a question or a decision. An example can say when it starts
  with `startedAt`, and `author --example` and `test` show the last day of each
  calendar limit in `lastDays`. Try it with the
  [permit installation](starters/officer-decision/README.md). Report checks,
  reminders and corrections still take seconds. Existing drafts, saved versions
  and their digests stay as they are.
- `author --plan` and `--draft` warn with `coordinator.case.long` when the whole
  procedure can stay open for more than 90 days.
- `workflow.deadlineSeconds` is no longer required in the project format: a
  workflow sets exactly one of `deadlineSeconds` and `limit`. Existing projects
  keep their digest and their behaviour. A Coordinator without this change
  refuses a package that uses `limit`, so upgrade every replica before you
  apply one. Before you go back, finish the cases it started and remove the
  package.
- `coordinatorctl check` warns with `coordinator.case.long` when a whole case
  can stay open for more than 90 days, and with
  `coordinator.wait.longer-than-case` when the waits on one route can together
  take longer than the case. Existing workflows with limits in seconds get both
  too, so a script that uses `--deny-warnings` can stop on them. `explain` shows
  the time zone.
- When live runs need their original connections, `coordinatorctl plan`, `apply`
  and `deployment-status` name them: `conflictingRuns` in the JSON report has
  the `total`, at most 20 `runIds`, and the number of runs and the connection
  names for each workflow. `plan` reports this before a restart, with the reason
  `coordinator.unattended.live-binding-conflict`. A plan that changes a workflow
  and cannot read the live runs says so with the reason
  `coordinator.unattended.live-runs-unread`. The service log and HTTP answers
  keep the code `live-binding-conflict` without run IDs.
- A run whose time limit passes after `retry-same` and before the retry starts no
  longer stops the worker for every other run. It goes to `attention` with
  `deadline-reached`, keeps its unknown result, and the retry is not sent. The
  step shows `expired`, and `uncertain: true` still means that the first call may
  have taken effect.
- The service writes a `WARN` line to its log when a run enters `attention` or
  `failed`, with the run, workflow, step, state and code, and no personal data.
  Each code writes at most five lines in a minute and then one with the number
  of the others. Before, only the audit journal, the metric and `doctor` showed
  such a run.
- BREAKING: Coordinator creates protected state schema 11 and does not take over
  the database of v0.61.0 or any earlier version. There is no upgrade in place,
  and running cases do not survive. Finish or settle every open case on the old
  version first, then apply this version in an unused namespace. This version
  cannot free an old Coordinator whose worker has stopped for every run: free it
  on the old version, as the operations guide shows, and then finish its cases.
  Keep the old database, keys and binaries to look up earlier cases. A project that `rstack dev` keeps needs one
  `rstack dev start . --clean`, which deletes its development data.
- The run status and list show `stoppedAt`: when the run entered `attention`,
  `failed` or its end state. A run that stops again after a retry has the time
  of the last stop. The Rust, Node.js and Python clients return it too.
- The answer of `reconcile` has `receiptCheck`, which says what the lookup of the
  original receipt found: `confirmed`, `not-confirmed`, `still-unknown` or
  `unavailable`. `lasting` is true when a later check meets the same cause. A
  payment service that has the request and does not know how it ended is
  `still-unknown`. Before, the answer was an unchanged inspection. It never
  permits a retry: only `recovery.retryAllowed` and `recovery.retryAuthorized`
  do.
- Inspection names the configured `connection` of each step and effect, and of
  the current step in `recovery`. For a wait it is the connection of the step it
  observes.
- The run status and list show `workflowLabel`, and for operators `officeLabel`
  and `followUpRecordedAt`, the time of the handover to the office. A package
  keeps its office names outside the workflow revision. Build a package again
  to add them. Coordinator v0.61.0 and earlier refuse a package that has them.
- `coordinatorctl list`, `GET /v1/runs` and the clients find runs by
  `workflow`, `workflowRevision`, `step`, `failureCode`, `uncertain`,
  `deadlineBefore` and, for operators, `current`, `waiting`, `waitEndsBefore`
  and `openWork`. All filters apply before the page is cut.
  `order=deadline` puts the nearest time limit first. A cursor of an earlier
  release is refused, so start such a list again.
- `coordinatorctl counts`, `GET /v1/run-counts` and `counts()` in the clients
  count current runs by workflow, revision, step, state, failure code and
  doubt, with the configured connection of the step, near time limits and
  waits that end soon. They also count open office work and runs with an
  unconfirmed reminder. Operators only, for their own workflows. Each number
  opens its own runs with the filters of the list. A run that ended with
  `withdrawal-unconfirmed` counts as current until its office closes the work,
  or without an office until retention erases the run.
- `coordinatorctl history`, `GET /v1/runs/{runId}/history` and `history()` in
  the clients read what happened to a run: its calls, waits, corrections, stops
  and what operators did, oldest first. An entry holds no input, answer or
  person. Operators only, for their own workflows. Retention erases the history
  with the case.
- Operators see which runs ran out of time, also those that went on by
  themselves. The counts have `ranOut` for the last seven days, with one number
  for the limit of a wait and one for the limit of the case at each step. The
  list opens them with `ranOut`, `ranOutStep`, `ranOutAfter` and
  `ranOutBefore`.

## 0.61.0

- BREAKING: Running cases do not survive this upgrade. This version refuses a
  Coordinator database of schema 8, the layout of v0.60.x, and there is no
  upgrade in place (#2498). Finish or settle every open case on the old version
  first. Then start a new installation in an unused namespace, where `apply`
  creates protected state schema 10. Confirm it with
  `coordinatorctl --runtime-config FILE deployment-status`. Keep the old
  database, keys and binaries to look up earlier cases and to go back. An
  earlier version cannot open the new database either. Coordinator also refuses
  missing activation history. The audit reader accepts
  `registry-coordinator/audit/v2`. Once a run is admitted on this version,
  changing a workflow preserves its rules and deadlines. A project that
  `rstack dev` keeps from an earlier version needs one
  `rstack dev start . --clean`, which deletes its development data. The refusal
  now says so.
- BREAKING: The Node client takes the filters of `list` as one object.
  Before: `client.list(token, limit, cursor, state, attention, proposal, turn, outcome)`.
  Now: `client.list(token, limit, { cursor, state, attention, proposal, turn, outcome })`.
  Leave out a filter that you do not use. The object also takes `office` and
  `unknownReminders`. In Rust, `RunListQuery` gains the same two filters, and
  code that starts from `RunListQuery::new` still compiles. `RunStatus`,
  `RecoveryStatus` and `RunInspection` gain public fields, so a test double that
  builds one itself must set them.
- HTTP run inspection reports the caller's workflow permission as
  `recovery.retryAuthorized` separately from the run's `recovery.retryAllowed`.
  To confirm the inspected job, send its `step` and `generation` together in
  `expected` on `retry-same`. A stale confirmation returns `409 retry.refused`.
  Rust and Python clients expose `retry_same_if` and the Node client exposes
  `retrySameIf`. Existing requests without `expected` still work. The
  TypeScript client refuses an `expected` that JSON would drop, such as
  `undefined`, instead of sending an unconditional retry.
- A retry that waits behind a cancellation that stops the run is now refused
  with `409 retry.refused`. Before, it could report `retry-scheduled` for a
  cancelled run, whose completion time and failure code could then change when
  its deadline passed.
- BREAKING: `Idempotency-Key` now accepts 1 to 256 visible ASCII bytes
  (`0x21..=0x7e`), rejecting space characters and control bytes with `400
  idempotency.key-invalid`. Settle runs started under a key with spaces before
  upgrading: retrying one with a new key can start a second run.

- Set `checkoutBaseUrl` on a payment connection to let the exact run owner
  reopen a pending simulator checkout through
  `POST /v1/runs/{runId}/collection-checkout`. The origin is pinned for the
  run. The destination stays out of workflow results and status reads.

- A submitted BReg Proposal with any `blockedReason` now holds the run, whoever
  acts next. `package-changed` keeps `proposal-package-changed`, and every other
  reason, including one a later BReg release adds, holds as
  `proposal-application-blocked`. Before, a reason without a blocked
  `applicationStatus` was refused as `invalid-response`. Stop the old
  Coordinator before you upgrade BReg: it refuses the reasons the new BReg
  serves. Start this one just before the new BReg if BReg hooks start its
  workflows, and otherwise after BReg and the other services it calls.

- BREAKING: `coordinatorctl check` and `package` refuse a `bounded-poll`
  completion with an `intervalSeconds` below 30, which could be 1 before, and a
  wait that does not directly follow the read it repeats. Raise the interval
  and place each wait directly after its read.
- BREAKING: In a fixture, the first successful answer of a polled read belongs
  in the first entry of `waits.<wait>.responses`, not in `replies.<call>`.
  `coordinatorctl check` reports the old place as
  `coordinator.scenario.wait-observation`, and `package` refuses it. Move the
  answer.

- The serving runtime pool now opens at most
  `database.pool.maximumConnections` PostgreSQL connections (`2` to `128`,
  default `10`, was a fixed `32`) and its sessions carry a 30-second `statement_timeout` and
  `idle_in_transaction_session_timeout`. To keep the earlier size set
  `database.pool.maximumConnections: 32`. The session settings are sent as
  startup options, and a value you set in the connection URL's options takes
  precedence. `coordinatorctl apply` and operator commands keep socket bounds
  only (`apply` uses a pool of `2`), and schema migration sets a 5-second
  transaction `lock_timeout`.
- The Coordinator worker loop now drains ready steps immediately instead of
  sleeping for `poll_interval` after every processed step, keeping the idle
  sleep on empty polls and exponential back-off on errors.
- Pure read paths (`is_ready`, `status`, `definition`, `list`, and `doctor`)
  open `BEGIN READ ONLY` transactions and commit explicitly; `retain_terminal`
  updates and deletes batches with set-based `ANY($1)` queries; and
  `deployment::check` classifies closed or terminated database connections as
  `store-unavailable` rather than `deployment.refused`.
- Calendar trigger admission and reschedule (`admit_calendar_due`) now release
  the probe lock before writing durable audit and acquire `admission_lock`
  before locking `calendar_cursors`, matching `retire_calendar_cursors` so the
  two paths cannot deadlock.
- Admission live-binding verification (`check_live_bindings`) now queries only
  distinct `(definition_digest, binding_digest)` pairs under `admission_lock
  FOR UPDATE` and reuses cached definitions in `DefinitionCache` by semantic
  revision instead of transferring and decrypting every live run's snapshot on
  every admission, while keeping active, restore-review, and recoverable
  `failed` runs in scope.
- Readiness checks (`/ready`) and `deployment-status` now scan live
  definitions in lock-free `REPEATABLE READ READ ONLY` transactions instead of
  taking `admission_lock`. Admission transactions (`POST /v1/runs`) set a
  bounded `SET LOCAL lock_timeout = '2s'` before taking `admission_lock` so
  lock saturation fails fast (`503 service.unavailable`) instead of piling up
  or exhausting the connection pool (#3252).
- Fresh `POST /v1/runs` admissions now build their initial `RunStatus` from
  the committed insert without a trailing read-only query or snapshot
  decryption while preserving idempotent replay reads and the `"status"`
  audit pair.
- BREAKING: Regenerate reviewed service bundles that activate Coordinator
  with the current chart and `--coordinator-runtime FILE`. Supply
  `--operator-reference` with your change or ticket ID on `install`.
  Confirm the active workflows with
  `coordinatorctl --runtime-config FILE deployment-status`.
  Direct `coordinatorctl apply` accepts the reference but keeps it optional.
  The activation ledger and `activation.apply` audit request record only
  a keyed hash scoped to that activation. The Helm `apply` and `apply-initial`
  Jobs pass `coordinator.operation.operatorReference` when set.
- For a statistical release event, the hook subject requires both
  `releaseReference` (`<datasetId>/<periodCode>`) and `releaseVersion`.
  Update closed decoders for this subject only. Coordinator refuses a
  statistical release as a trigger. It starts no Run.
- The operator refusals for a failed initial apply Job, a Coordinator served outside a reviewed bundle, and a bundle generated without `--coordinator-runtime` now name the remedy (#3220).
- `coordinatorctl plan` no longer says apply would register a state key version the database already registers with other key bytes or under another database identity. It says apply would refuse and names the custody to restore (#3303).
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup refusal now names the endpoint and the fix under `access.configuration` instead of the generic access configuration message. A `jwksSource.uri` on a cloud metadata or link-local address now stops startup instead of failing the first key fetch (#2138).

- See everything that a draft still needs in one report. `coordinatorctl author
  --plan` and `--draft` list each open point under `problems`, with its step,
  message and repair. `rehearsalBlocker` still names the first reason.
  `requiredCases` lists each case to try before saving, and which examples
  cover it. The reference links to sample reports for tools that read them.
  With `--format json`, messages and repairs call each step and ending by its
  title and use words for results, offices and members of the file. `related`
  lists the original values.
- Save the files of a guided step without copying them by hand. Add `--output
  DIR` to `coordinatorctl author` with `--plan`, `--draft`, `--promote`,
  `--export-activity` or `--place-activity`. It writes only inside `DIR`, puts
  every file back after an error, and refuses a file with other content unless
  you add `--force`. Only a reviewed version goes to the root of the project it
  reads. In any other directory, a promotion never replaces a working draft or
  the procedure beside one, and it also refuses an unused file in `generated` or `fixtures`. The run
  after an interruption names the working files that were left. Without
  `--output` these steps stay a preview.
- Read what each step does from its label in the starters. The reviewed copy
  starter now speaks of a document request, its release and the recipient's
  access. The ids are unchanged.
- Renew digests with one command after you review a change. `coordinatorctl
  project lock PROJECT` names each changed file with its old and new digest and
  renews `pack.yaml` and `dependencies.yaml` together. `--check` writes nothing
  and fails when a digest differs. The digest of an activity in `workflow.yaml`
  stays by hand, because its publisher supplies it and a digest calculated from
  the local file would prove nothing.
- See when a decision uses an older reading of a record. `coordinatorctl
  author` warns when a later activity read the same record again, or when a
  check before the decision used another reading.
  Another warning names a decision where the case would stop because two
  readings from different places turn out to hold the same record.
- Save a version into the project itself. `coordinatorctl author PROJECT
  --promote --output PROJECT --reviewed VALUE` replaces the checked files and
  uses up the draft. `VALUE` is `review` in the report of `--promote`, so only
  the version that a person looked at is saved. A save that was stopped leaves
  the version from before, the new one, or a project that `author`, `check`,
  `test` and `package` refuse until the same command finishes the save.
  `save.state` in the JSON report says whether the version is saved. The
  command keeps no copy of the version before.
- Show a draft without making words of its identifiers. The JSON report of
  `coordinatorctl author --plan` and `--draft` names what an activity lacks in
  `needs`, says in `unavailable` why a result cannot continue at an activity,
  and gives the name and limits of each field of a case in `about`. An input
  with more than one possible source is listed under `problems` as
  `source-choice`, before a case is tried. `coveredBy` now also counts the
  examples of the draft when the project has an `examples.json`, and
  `otherExamples` names those that only that file has.
- See what a step sends before you confirm it. `coordinatorctl author --example`
  accepts an entry in `reads` without `query`. It answers
  `case.status: not-confirmed` and lists each value in `case.sent`, with the
  step it comes from. The command never confirms a value itself, and
  `--promote` still needs every `query`. An example that ends elsewhere is now
  refused first, with the code `coordinator.example.ends-elsewhere` and the end
  it reached in `case.outcome`. An example that reaches no end has
  `case.status: not-playable`.
- Show each result by name. The JSON report of `coordinatorctl author` gives
  the names in `exitLabels`, and a superseded request is called "Replaced by a
  newer request", as in Casework.
- Keep an example of a lost reply with the procedure. Add `lostReply: true` to
  a request in `examples.json` to predict that the same request is sent again
  and the case continues.
- Find a mistake from its message. `coordinatorctl author` names the file, the
  line, the activity or example, the missing and unexpected fields and what to
  write instead. It says when an activity must choose between two reads. A
  digest that does not match is shown as it is now. `choices.json`,
  `example.json`, `examples.json`, `place.json` and `export.json` refuse
  repeated keys and environment expressions, like the YAML files.
- See which value at the start of an example is not allowed. `coordinatorctl
  author --example` and `--promote` name each such field with its label, its
  place and what is allowed. Before, they only said that the event does not
  match. Other messages of `author` now also say in words what to change.
- See a warning when silence could pass for an answer. `coordinatorctl author`
  points out a `pending-at-limit` or `correction-overdue` result that shares
  an ending with a given answer, or that leads to an ending with no office.
- Start a procedure from the identifier that BReg really sends. A record event
  carries it in `/data/recordId` and a keyed hash in its subject. The reviewed
  copy starter read the subject, so its procedure could not have read the
  record. `coordinatorctl author` now refuses that mapping, and
  `coordinatorctl check` refuses it in a workflow written by hand when the value
  reaches a BReg read or action. `author` also compares a
  start with the event contract exported by `bregctl generate schemas` when the
  service pack installs it.
- Start a project with `coordinatorctl init` and edit its routes in `procedure.bpmn`.
  The standalone review and reviewed notice examples now use the Casework
  `completedAt` cutoff. A decision exactly at the fourteen-day limit counts.
  A later approval sends no notice. At the thirty-day deadline the Review
  office takes responsibility for unfinished work.
- Keep an open review visible when a service deadline or cancellation ends
  the wait. If cancelling would abandon the review, `run.cancel-refused`
  tells the operator to check the review or follow its withdrawal route.
  After a correction, only the answer to the latest request of each question
  allows it. This also holds for a review whose wait has no `completedAt`
  cutoff.
- See which office must act on a stopped run. `deadlineFollowUp` now also owns
  a run that fails, waits for recovery or is cancelled, so `office` in the run
  status and `coordinatorctl list --office` include it. A cancelled run, or a
  failed run that cannot be recovered, is handed over at once and blocks
  erasure until the work is closed. Fixtures that stop report the same office
  in `followUp`. The checker warns with `coordinator.follow-up.stopped-unowned`
  if work can be left outstanding and no office is named. The warning stops a
  pipeline that uses `--deny-warnings`. A workflow with `deadlineFollowUp`,
  `followUp` or `reminders`
  needs at least one entry in both `operatorProfiles` and `recoveryProfiles` of
  its `deployment.workflows` entry. Coordinator refuses to deploy it without
  somebody who can see and close the work.
- Close the work of a stopped run with `resolve-follow-up`, a reason and a
  reference, also in a procedure that can change records. The case shows
  `resolvedBy: person`, or `service` when the owning service confirmed the
  work. The run status and list carry it as `followUpResolvedBy`. Coordinator
  refuses while a call or reminder is uncertain and says how to settle it.
  A finish that needs its source confirmed is unchanged. A cancelled run is
  no longer kept open by a step whose worker stopped before sending anything.
- Follow `followUp.requestLink` to the open Casework review of a cancelled or
  failed run too, not only after a timeout or the run limit.
- Find a stopped late-decision run in the work list of the office that
  authorised it. Its status now names that office.
- Allow the designated office to act on a late decision in a linked run
  when the procedure permits it. The original timeout stands. The office
  checks the reviewed record and records the register outcome and the
  applicant notice separately.
- Use your register's status codes in corrections and late decisions.
  Set `statuses` for a revision wait and `statusField` and `submittedStatus`
  for a late decision. An unknown code cannot authorise either action.
- Keep waiting for a correction when the newer revision was submitted before
  the officer's request, or when its status or submission time cannot be
  recognised. The run no longer stops in `attention` for these. At the limit
  the named office takes over. `revisionFinding` on the run status shows
  `revision-before-request` or `revision-unrecognized` while the run waits and
  after it ends. Failed and mismatched reads still need an operator.
- Repeat the checks before a review when the applicant sends a correction.
  Record reads, record lookups, in-force reads, report checks and questions
  between the record read and the review run again on the new revision. Their earlier results cannot be used.
  A question asked there must be about the corrected record, and each question
  about one version needs its own policy. The checker refuses any other call.
  An overdue correction can now lead to further work instead of an ending. In
  a fixture, list one reply per visit in `replies`, also after a visit that
  followed `onFailure`, and the responses of each visit to a repeated report
  in `visits`.
  In `coordinatorctl author`, a decision with `correctionWaitSeconds` can
  follow checks of the record. The draft report names the activities that run
  again under `repeats`, and examples can predict each visit. An overdue
  correction can lead to more work there too, never to the approved action
  without a new decision. An approval that another office gave before ends with
  it, on every reading of the same record. A second question to the same office about the same
  reading is refused, and a warning names a decision or question that would go
  to the same office again on a later reading. Each corrected version gets a new
  review at the first stage of its Casework policy. Another warning names a check that still
  asks about the first version. Saving asks for an example in which the office
  decides on a second version.
- Keep a refused opening read of a report in `attention`. An operator
  can retry the read without placing another order.

- Author a procedure in a supported subset of BPMN 2.0 XML with typed
  `workflow.bindings` in `workflow.yaml`. Inline workflows still use
  `start` and `steps`. Rename any unused `procedure.bpmn` beside an inline
  workflow to `procedure.draft.bpmn` to avoid conflicting routes.
- Match a BPMN message by its ID. A completion uses `step.completion`, a
  correction uses `read.revision` and cancellation uses `Cancel`. You can
  change or omit the caption without changing the result of the wait.
- Return a Casework request for changes to a fresh BReg read and review
  each new revision under the original run deadline. Set `statusField` and
  `submittedAtField` on `wait-for-revision` to the two fields the register
  uses for that revision's status and submission time. A Casework result
  wait can opt into a cutoff based on the recorded decision time.
  Offline fixtures can model repeated reviews and a delayed final read.
  Use `expect.messages` to check the recipient, template and complete input
  of each main-route message before any retry.
- Set `ifUnchanged` on a conditional BReg Action to require the exact
  record revision from an earlier read. Both writes in the permit decision
  example use it. The checker also verifies which record the receipt names.
- Reopen a saved draft after editing a service task name, timer or layout
  in a BPMN tool. The name applies to that use of the activity.
  Keep the original examples for comparison and repair any changed results
  before saving the next checked version.
- Group procedure steps into named activities. Use the checked local report
  pack to reuse a laboratory check with separate connections and clocks.
  The checker verifies the selected files and rejects a report that changes
  the assigned subject or bypasses a required outcome.
- Build a question for an officer or request a formal decision with
  `coordinatorctl author`. The chosen office uses its own pinned Casework
  policy. A question supplies information. A decision routes work by the
  recorded status and leaves any register change to a separate operation.
- Place a register read before an office decision or question. When the
  record supplies the subject, use `idFrom`, `versionFrom` and `digestFrom`
  to take all three values from that read. The example checker points to a
  prediction that needs correction.
- Order work from an installed service with `coordinatorctl author`. Set
  `function.type` to `order`, declare the fields to send in
  `function.request` and name the accepted receipt in
  `function.receipt`. The [laboratory starter](starters/laboratory-order/README.md)
  orders a test directly from a submission. The [laboratory service](examples/laboratory-order/README.md)
  records the order once and returns the original receipt on a retry.
  A separate check matches the report to that order. For a call that
  requires a reviewed register change, set `function.type` to
  `after-disposition` and name the earlier action in `function.after`.
- Set `followUp.confirmation` on an ending to keep work open until the
  issuing service confirms the final state. A recovery operator can run
  `coordinatorctl confirm-follow-up` to check the original receipt without
  repeating the command. The [reviewed copy starter](starters/reviewed-copy/README.md)
  uses this check to confirm withdrawal of access.
  `coordinatorctl check` refuses a confirmation that could never close: one
  on `deadlineFollowUp`, on an ending that a route reaches without the
  accepted receipt, or on a call that does not carry the receipt members. The
  service clock may be up to five minutes ahead.
- Try the document suggestions example to follow a job across a lost reply.
  The application keeps the file and suggested values outside Coordinator.
- Offline examples now check each successful review receipt against the
  submitted subject and selected policy, even if the wait expires. Give the
  receipt a nonzero request ID and keep decision routes tied to the status.
- Choose a prepared office reminder on a decision and predict its receipt
  in an example. The example can also end at the procedure deadline with
  a separate follow-up office. A result for another request fails even
  when the procedure expires first.
- Use `check --explain` to see the office that receives an authored request
  when its installation is verified. A portable procedure still names the
  office that takes over at the deadline.
- Schedule one conditional reminder for a pending review. Inspect its
  Messaging receipt independently and keep unresolved work with its office
  after the run ends. An administrative reference can close only a work
  list expressly configured for it.
  Rust, Node.js and Python clients can filter open handovers by office,
  inspect reminders and follow-up work, and ask the issuing service to confirm
  a handover.
- Try signed Evidence requests with the maintained client and a controlled
  loopback provider in development. The operation stays disabled for live
  deployments.
- An ending can say what it means for the applicant: `meaning` on a finish
  binding, or on an ending in the choices, is `granted`, `refused`,
  `closed-without-decision` or `other`. `author` suggests one from the results
  that lead there, in `proposedMeanings`, and never saves a suggestion. When an
  earlier decision and a later result differ, it suggests none and says why in
  `openMeanings`. It warns
  when a cancelled, replaced or late case ends as refused or granted, when nobody
  has the work of telling the applicant, and when a version is made with an
  ending that states no meaning. A script that uses `--deny-warnings` can stop on
  these. A version without a meaning keeps its revision. An earlier Coordinator
  refuses a version that has one.

## 0.60.0

- BREAKING: `coordinatorctl --format json` reports use the shared envelope.
  `status` is the exit class and the former status word is `outcome`.
  `version` is the `coordinatorctl` version and `workflowVersion` is the authored workflow version.
  `start`, `status` and `cancel` report the run under `run`.

- BREAKING: Pure Transforms can no longer use `**` or `**=`, and the pure Transform interpreter ABI is now `v4` (`coordinator/pure-rhai-1.27.0/v4` with `deterministic-math-pow-int-binary`) (#2499). Use `pow(base, exponent)` with a whole-number integer exponent (`x = pow(x, n)` for `**=`). Its float result uses the same IEEE 754 binary64 multiplications on every host, so a replayed wait gets the same value. `coordinatorctl check` refuses `**` and `**=` with `coordinator.transform.definition` and suggests `pow(base, exponent)`. Every package and run snapshot sealed by v0.59.0 records `v3` and is refused with `definition.abi`, whether or not it uses `**`: settle or cancel live runs on v0.59.0, then re-check, test, package, and apply on v0.60.0 following [Upgrade from v0.59.0 to v0.60.0](../../docs/site/src/content/docs/operate/coordinator.mdx#upgrade-from-v0590-to-v0600).

- BREAKING: A `wait-for` step declaring `onCancel` must directly follow the `call` step named in `completion.step` as its only incoming transition (#2570). `coordinatorctl check`, `coordinatorctl package`, and snapshot restore refuse an intermediate step, a second incoming route, `workflow.start`, or `workflow.onDeadline` targeting that wait with `coordinator.definition.wait` (restore finding `definition.wait`) at `workflow.steps.<wait>.onCancel` (diagnostic path `steps.<wait>.onCancel`, JSON Pointer `/workflow/steps/<wait>/onCancel`) and suggested action `"Place the wait directly after the call it observes, or remove onCancel."`. A `wait-for` without `onCancel` keeps its dominance rule, and shipped examples (`reviewed-notice`, `standalone-review`, `reservation-review/request-only`) already comply.
  - Migration and workflow owner decision: finish or cancel affected live runs on the previous release before upgrading (pinned packages failing this check stop startup, and retained live runs are held with `definition-refused`, where `retry-same`, `reconcile`, and `cancel` answer HTTP 409 `run.definition-incompatible`). The workflow owner decides whether to place the `wait-for` directly after its call (keeping `onCancel` with no intermediate step) or remove `onCancel` (keeping intermediate steps or extra routes under ordinary cancellation). Update `workflow.yaml`, verify with `coordinatorctl check <dir>` and `coordinatorctl test <dir>`, re-package, and apply.

  Before (non-adjacent `onCancel` wait under `workflow.steps`):

  ```yaml
  workflow:
    steps:
      submit-review:
        next: pause
      pause:
        type: wait-until
        next: await-review
      await-review:
        type: wait-for
        onCancel: withdraw
  ```

  After (wait placed directly after `submit-review`):

  ```yaml
  workflow:
    steps:
      submit-review:
        next: await-review
      await-review:
        type: wait-for
        onCancel: withdraw
  ```

- Authorised cancellation after dispatch intent is recorded on a live `call` whose direct `next` is an observing `wait-for` with `onCancel` now defers to that wait's authored `onCancel` route (#2570). Pending before dispatch ends `cancelled` (`cancelRequested: true`) and sends nothing. Leased before the dispatch fence first answers `attention` (`cancelRequested: true`), sends nothing, and ends `cancelled` after the attempt settles or the lease expires. Once dispatch intent is recorded (`uncertain`), `cancel` records `authoredCancelRequested: true` and `cancelRequested: false`, and repeating `cancel` preserves that intent. Accepted correlated settlement (worker attempt or supported `reconcile`) takes the author's `onCancel` target in the same transaction with no wait row or observation read, where current downstream authority, the run deadline, and competing decisions (such as `already-terminal` in Casework) still apply. A definite first refusal, a definite retryable failure without prior uncertainty, or a route completed without effect settles as ordinary `cancelled` with no cleanup. Any other non-wait or uncorrelatable settlement where an effect may have happened settles as `cancelled-after-effect`. Existing automatic retries for an uncertain busy answer continue unchanged (`running`), while an unknown outcome with no automatic retry stays held in `attention` for authorised `retry-same` with the original key (subject to receiver receipt expiry, and `retry-same` can create the request before `onCancel` runs if the first send never reached the receiver) or supported `reconcile`. Ordinary cancellation never implicitly reverses an accepted product effect. PostgreSQL tests exercise this path against simulated Casework and payment stubs rather than live services.

- Enforce the `LocalId` grammar (`^[a-z][a-z0-9_-]{0,63}$`) on compiled snapshot `workflow.id` during snapshot restore (#3232). Authored `project.id`, runtime workflow keys, and v0.59.0 package loading already required `LocalId`, so v0.59.0 did not serve non-`LocalId` workflow IDs. Pinned packages with a non-`LocalId` `workflow.id` now fail before PostgreSQL with `definition.shape` (`coordinator.definition.shape`) at `/deployment/workflows/<workflow>/package` instead of `coordinator.workflow.package-mismatch`, and retained live snapshots failing restore are held (`definition-refused`, HTTP 409 `run.definition-incompatible`). Never edit `definition.json`, `SHA256SUMS`, or stored snapshots in place: update `project.id` in `workflow.yaml`, run `coordinatorctl check PROJECT` and `coordinatorctl test PROJECT`, package into a fresh directory, and pin `root` and `expectedDigest` only under `deployment.workflows.<workflowId>.package`. If the workflow identifier changes, align the matching `eventSources.<alias>.triggers.<workflowId>` map key when used, with no package fields or new key material on triggers. See [Upgrade from v0.59.0 to v0.60.0](../../docs/site/src/content/docs/operate/coordinator.mdx#upgrade-from-v0590-to-v0600).

- Add optional strict boolean `dryRun` (default `false`) to `POST /v1/retention` (`retainTerminal`), updating the OpenAPI schema and generated TypeScript client (#1412). With `dryRun: true`, Coordinator returns a point-in-time `eligible` count in a read-only transaction with no write locks under the separate `retention-preview` audit action, requiring `deployment.recoveryProfiles` as erasure does.

- BREAKING: `coordinatorctl retain` now previews eligible terminal payloads by default instead of erasing immediately, and requires `--apply` to erase (#1412). Add `--apply` to every scheduled or scripted `coordinatorctl retain` command, because a successful preview against a v0.60.0 server exits `0` without erasing. Against a v0.59.0 server, a preview is refused without erasing, while `--apply` and the v0.59.0 CLI keep erasing. See [Erase ended payloads](../../docs/site/src/content/docs/operate/coordinator.mdx#erase-ended-payloads) and [Upgrade from v0.59.0 to v0.60.0](../../docs/site/src/content/docs/operate/coordinator.mdx#upgrade-from-v0590-to-v0600).

- BREAKING: `coordinatorctl init` now takes `DIRECTORY` positionally (removing `--directory`), and `coordinatorctl check`, `explain`, `types`, `test`, and `package` now take `PROJECT` positionally (removing `--project`) with no retired flag aliases (#1412). Passing `--directory` or `--project` exits `2` (`coordinator.cli.usage`). `coordinatorctl check --runtime-config FILE` (without a project) and `coordinatorctl explain transforms` are unchanged.
  - Migration: drop `--directory` from `init` and `--project` from `check`, `explain`, `types`, `test`, and `package`, keeping all other flags unchanged:
    - `coordinatorctl init --directory ./my-follow-up` -> `coordinatorctl init ./my-follow-up`
    - `coordinatorctl check --project ./my-follow-up --explain` -> `coordinatorctl check ./my-follow-up --explain`
    - `coordinatorctl explain --project ./my-follow-up` -> `coordinatorctl explain ./my-follow-up`
    - `coordinatorctl types --project ./my-follow-up --language typescript --output ./follow-up.ts` -> `coordinatorctl types ./my-follow-up --language typescript --output ./follow-up.ts`
    - `coordinatorctl test --project ./my-follow-up` -> `coordinatorctl test ./my-follow-up`
    - `coordinatorctl package --project ./my-follow-up --output ./my-follow-up-package` -> `coordinatorctl package ./my-follow-up --output ./my-follow-up-package`

- A workflow can use `workflow.actingFor` with `type: starter` or
  `type: context` and mark BReg steps `as: party` (#3278).
  These steps require BReg to check the stated actor's mandate on every
  attempt. Service calls remain the default. Only a context start uses
  the signed party, and all its party steps must target the selected register.
- On every bearer operation, including run start, Coordinator rejects
  `Registry-Acting-For` or `Registry-Acting-For-Actor` with
  `403 acting-for.unsupported` after authentication and call context checks.
  Omit both headers.
- A definite `mandate-not-held` refusal takes the party call's
  `onDeclaredRefusal` route or fails the run without one. A Proposal wait
  holds instead. Use `retry-same` after the mandate returns. A refusal
  cannot settle an earlier unknown effect.
- When BReg accepts a draft but refuses submission, inspection records an
  accepted effect for service and party calls. Cancelling the run then
  gives `cancelled-after-effect`. Coordinator does not clean up the draft
  or fall back to service authority. An uncertain submission stays unknown.

- **Breaking (#3002, #3030).** A flow step reads one complete function
  answer. Remove `limits.stream` from functions with `callers.coordinator`,
  or use a separate function for streaming. Hosts no longer decode answers.
  Honour Coordinator's `Accept-Encoding: identity` and return unencoded JSON
  within `maximumResponseBytes` (1 to 65,536 bytes, default 65,536).
  After checking the outcome marker and HTTP status, Coordinator holds the
  step as uncertain with `function-answer-encoded` if a body it needs to
  read has any coding other than `identity`. An oversized unencoded body
  still gives `external-invalid-response`. The function may have applied the
  command. Use `retry-same` only while it still deduplicates the original key.

## 0.59.0

- A Casework review producer connection can set `requestLink` with an
  exact `{requestId}` placeholder. Authorised run inspection can then
  link to the tasks for an active review wait (#3313).
- The Rust and browser clients agree on required terminal outcome and
  retry eligibility evidence in Coordinator responses (#3314).

- The generated `breg.invoke-action.v1` output schema gains an optional
  `actingFor` party UUID, the party a BReg Action receipt carries when the
  call named one with `Registry-Acting-For`. Coordinator does not send that
  header, so its receipts carry none.

- Coordinator also refuses an access token that carries `may_act` or `cnf`
  with HTTP 401 `authentication.refused`.

- `coordinatorctl plan` reports `appliesUnattended` and `unattendedReasons`.
  The answer is true only when a deployment is active, every workflow is
  unchanged, no schema version is pending, the runtime role and its grants
  are current, every configured state key version is already registered,
  the check `deployment-status` runs accepts the deployment and no live run
  keeps a definition this version refuses.
  Otherwise it names `coordinator.unattended.initial-activation`,
  `workflow-installed`, `workflow-replaced`, `workflow-removed`,
  `schema-migration-pending`, `runtime-role-change`, `runs-held`, or
  `deployment-unverified` when the check `deployment-status` runs refuses
  the deployment or does not complete. With every workflow unchanged and
  the schema current, `plan` runs that check, so a runtime URL that
  connects as another role, control grants wider than the recovery holds,
  or activation and migration ledgers that disagree with the protected
  state never answer true. It then scans live runs for held definitions,
  holding the admission lock (`deployment-status` reads live runs without it).
  `plan` waits at most two seconds for that lock and otherwise answers
  `deployment-unverified`. When the answer is true
  no workflow or schema change is pending, so a deploy job may skip apply.
  Apply would still record another activation and reissue the runtime
  role's grants, but it registers no state key version. `plan` names
  `coordinator.unattended.state-key-registration`, with path
  `deployment.stateKeys`, when the runtime file configures a state key
  version the database has not registered, active or not, because apply
  would register it permanently and every later runtime file must carry
  it. It names the same reason when it cannot read the registered
  versions. The message names version numbers only.
  `plan` also names `coordinator.unattended.default-trigger-grant` when a
  default privilege of the migration role grants the runtime role TRIGGER
  on the tables it creates, which apply refuses, with the statement that
  removes it.

## 0.50.0 to 0.58.0

- BREAKING: Replace Coordinator's per-profile `workflows`, `actions`, and `operator` keys with `actsAs` (`requester` or `operator`), replace `deployment.packages` with `deployment.workflows.<workflowId>` plus deployment-level profile lists, replace free-text recovery reasons and `recoveryReference` with structured `reasonCode` and `operatorReference`, move the audit journal to `registry-coordinator/audit/v2`, and bump the protected state schema to version 8 (#3226, #3224).
  - Access profiles under `deployment.authentication.accessProfiles` now declare `actsAs: requester` or `actsAs: operator` beside `requesterClients`, `subjects`, and `requiredScopes`. The removed `workflows`, `actions`, `operator`, and `deployment.packages` keys are refused with `config.removed-key` naming their replacements.
  - Served workflows are declared as an ID-keyed map under `deployment.workflows.<workflowId>` (using `LocalId` keys matching each package's workflow ID), with `package` (`root`, `expectedDigest`), `startingProfiles` (requesters that may start runs, discover the contract, and read or list their own runs), `operatorProfiles` (operators that may read, list, inspect, and check runs), and `recoveryProfiles` (operators that may retry, cancel, and reconcile runs, required to be a subset of `operatorProfiles`). Deployment-wide operations are governed by `deployment.operatorProfiles` (`doctor`) and `deployment.recoveryProfiles` (`restore-hold`, `release-restore-hold`, `release-admission-hold`, `complete-execution-recovery`, and `retain`, required to be a subset of `deployment.operatorProfiles`). All five lists are required, and `[]` grants nobody. A run's owner no longer inspects, cancels, retries, or reconciles its own run.
  - Recovery and hold endpoints (`cancel`, `reconcile`, `retry-same`, `restore-hold`, `release-restore-hold`, `release-admission-hold`, and `complete-execution-recovery`) and clients now take a closed `reasonCode` (`receiver-recovered`, `response-lost`, `settled-out-of-band`, `request-withdrawn`, `superseded`, `database-restore`, `incident`, or `other`) and an optional `operatorReference` (`^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$`, required with `other` and on `release-restore-hold`, `release-admission-hold`, and `complete-execution-recovery`). `coordinatorctl` replaces `--reason` and `--recovery-reference` with `--reason-code` and `--operator-reference`.
  - The audit journal moves to `registry-coordinator/audit/v2`, writing `reasonCode` and any supplied `operatorReference` in clear instead of keyed `reasonRef`. Existing `registry-coordinator/audit/v1` entries remain readable (tamper evidence for both schemas comes from the deployment's append-only journal shipping). Pass only the institution's change or incident tracker identifier in `operatorReference`, never personal data or free prose.
  - The protected state schema bumps from version 7 to version 8, dropping the unread `restore_evidence_hash` and `admission_recovery_hash` columns from `control`.
  - Migration: settle in-flight runs on the previous release before upgrading, because there is no in-place migration from schema version 7 to 8. Rewrite each `runtime.yaml` to replace `deployment.packages` with `deployment.workflows.<workflowId>.package`, add `actsAs: requester` or `actsAs: operator` on each access profile (removing `workflows`, `actions`, and `operator`), and populate `deployment.operatorProfiles`, `deployment.recoveryProfiles`, and each workflow's `startingProfiles`, `operatorProfiles`, and `recoveryProfiles`. Separate any backend client that both starts and recovers runs into two clients and two profiles. Note that recovery lists grant their actions together: a workflow's `recoveryProfiles` grants `retry-same`, `cancel`, and `reconcile` together, and `deployment.recoveryProfiles` grants `restore-hold`, `release-restore-hold`, `release-admission-hold`, `complete-execution-recovery`, and `retain` together. A scheduled retention client placed in `deployment.recoveryProfiles` therefore also holds hold-release and recovery-attestation authority, so keep automation credentials out of recovery lists where possible and assign named human operators instead. Update `coordinatorctl` scripts and client callers to pass `reasonCode` and `operatorReference` (or `--reason-code` and `--operator-reference`), then run `coordinatorctl check --runtime-config FILE` and apply to a fresh namespace and database identity.

- `coordinatorctl apply --initial-only` refuses a database that already has
  an activation, including one committed after planning, inside the same
  activation transaction as ordinary apply. It cannot be combined with
  `--remove-workflow`. The reviewed Helm service bundle uses it for the
  initial activation.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- Service function dispatch sends the run ID, step, attempt number and
  remaining attempt time to the machine door in `registry-run-*` headers.
  Bind the OAuth connection to the service's functions resource and the
  addressed function's scope.

- BREAKING: Coordinator authoring uses `id.registrystack.org/formats/coordinator/project/v1`
  in `workflow.yaml`, `id.registrystack.org/formats/coordinator/runtime/v1` in
  `runtime.yaml`, and `id.registrystack.org/formats/coordinator/fixture/v1` in each
  `fixtures/*.yaml`. Replace the `v1alpha1` suffix in those `apiVersion` values
  and change the matching editor modelines from `.v1alpha1.schema.json` to
  `.v1.schema.json`. Run `coordinatorctl check --project DIR` and
  `coordinatorctl test --project DIR` with the upgraded tools. Keep existing
  sealed packages and retained runs in place. For new package revisions, run
  `coordinatorctl package --project DIR --output NEW_DIR`, update the runtime
  package pin, and use the deployment's normal plan and apply steps.

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: Workflows that submit Casework reviews use a new retained
  execution binding for `casework.submit-review-request/v1`. Requests with
  an initiator now carry `initiator.principalClaim`. Let runs using the
  previous binding finish, or cancel them using the previous matching
  release. Recheck, package and apply the workflows with the new release.
  Coordinator holds older runs at definition restore before they can dispatch.

- BREAKING: Generated Coordinator clients use `workflowId`, `triggerId`, and `runId` in
  `path` arguments. Replace `workflow`, `trigger`, and `run` when calling the generated
  methods. Operation names and concrete HTTP URLs stay the same.
- BREAKING: Name the bounded Rhai computations in a Coordinator workflow Transforms. Rename `functions` to `transforms` and use `type: transform` with a `transform` member in mappings. Use `coordinatorctl explain transforms` for the interpreter helpers and update diagnostic consumers from `coordinator.function.*` to `coordinator.transform.*`. Retained definition snapshots keep their reader and revision format.
- Add `service.invoke-function/v1`, which calls one service function. The workflow names it with `serviceFunction`. A `type: service-function` runtime connection binds the function host, that one function and one credential for the host alone: an OAuth `authorization` or a `hostKeyRef` key. `check` refuses a missing name and a name the connection does not bind. The runtime refuses a function credential whose resource, client or key matches a product, external or task authority credential or the Coordinator's own audience, and compares resolved key material at startup. Calls follow external command recovery and require an `interpret` Transform.
- Publish the `ghcr.io/registrystack/coordinator` container image and its candidate-bound security evidence from v0.52.0.

## 0.49.0 - 2026-12-01

- BREAKING: BReg record operation outputs use `revisionId` and the updated Registry Record metadata names. Migration: update workflow mappings and fixture replies, then recompile against the regenerated operation contracts.

- BREAKING: Coordinator record operation outputs and hold details use `recordId` and `recordIds`. Migration: rename `recordIdentifier` and `recordIdentifiers` in workflows, fixtures, and consumers, and finish runs using the retired keys before upgrading.
- BREAKING: Use hyphens in Coordinator definition, function, and mapping diagnostics. `definition.operation_removed` → `definition.operation-removed`, `definition.snapshot_limit` → `definition.snapshot-limit`, `function.resource_limit` → `function.resource-limit`, `function.source_limit` → `function.source-limit`, `function.value_limit` → `function.value-limit`, `mapping.call_shape` → `mapping.call-shape`, `mapping.missing_output` → `mapping.missing-output`. Migration: match the new codes.

- BREAKING: Move Coordinator offline test cases from `scenarios.yaml` (`kind: CoordinatorScenarios`, `coordinator/scenarios`) to per-case files under `fixtures/*.yaml` (`kind: CoordinatorFixture`, `apiVersion: id.registrystack.org/formats/coordinator/fixture/v1alpha1`, format `coordinator/fixture`) with top-level `id`, rename `coordinatorctl test --scenarios` to `--fixtures`, and rename the `coordinatorctl --format json test` result array from `"scenarios"` to `"fixtures"`. Migration: split each item of `cases:` in `scenarios.yaml` into `fixtures/<id>.yaml` with `apiVersion: id.registrystack.org/formats/coordinator/fixture/v1alpha1`, `kind: CoordinatorFixture`, and top-level `id`, delete `scenarios.yaml`, pass `--fixtures` instead of `--scenarios`, and read `.fixtures` instead of `.scenarios` from JSON test reports.
- BREAKING: A valid token whose caller is not admitted (its actor kind or its client) answers HTTP 403 `operation.not-authorized` instead of HTTP 401 `authentication.refused`, a delegated token answers HTTP 401 `authentication.refused` with a `Bearer` challenge instead of HTTP 403 `operation.not-authorized`, and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `service.unavailable` alongside live key-source outages. Migration: Treat HTTP 403 on valid tokens as caller admission failure, HTTP 401 on delegated tokens as credential refusal, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: Production runtimes refuse bearer tokens carrying `registry_posture: development` on every route with HTTP 401 `authentication.refused`. Development runtimes accept them. Migration: Point production Coordinator deployments at production token issuers.

- The `reviewed-notice` tutorial session runs on released tools only using `rstack dev issuer` instead of building a Cargo issuer fixture.
- Verify BReg runtime issuer and audience against fixture tokens in the shared-issuer journeys.

- Clean up managed project data through `rstack dev` after fixture runs.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- `coordinatorctl serve` passes the resolved posture explicitly to the runtime.

- BREAKING: Rust client configurations take a peer policy in `CoordinatorClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- Coordinator accepts responses from development downstream product peers when the runtime declares development.

- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. Write `host=::1`. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works.
- The library's public `Store::open` runs the same `loopback-plaintext` check on a plaintext connection, after its local-host check, and dials only the loopback addresses it accepted. A `hostaddr` that is not loopback, `localhost` answering a non-loopback address, or a list whose dialled hosts are all bracketed keyword addresses is refused with the shared code.

- Signed deliveries have the same form in both postures.

- Typed remote `coordinatorctl` mutations probe the Coordinator API through an unauthenticated `GET /v1/doctor` before sending the mutation. The probe requires HTTP 401 or 200 and a valid `Registry-Posture` header if present. Production commands refuse a development Coordinator, and probe refusals point to `--url`, with `coordinator.command.probe-posture-invalid` for malformed or repeated posture headers.

- Start a local development run from the starter with `rstack dev start`.
- BREAKING: Configure OIDC issuer entries under `deployment.authentication.issuers` and replace `deployment.authentication.policies` with `accessProfiles`.
  Migration: Move `issuer`, `audience`, `jwksSource`, `allowInsecureHttp`, `assertionIssuers`, and `scopeClaim` to a named issuer entry. Set its `allowedClients` to `from-access-profiles` or list the clients explicitly. For each former client policy, choose a local profile ID, put the former key in `requesterClients` as the sole item, and copy `subjects`, `requiredScopes`, `workflows`, `actions`, and `operator` as authored.
- BREAKING: An issuer entry reads scopes from `scope` by default.
  Migration: Write `scopeClaim: registry_scopes` in an entry if its issuer uses that claim.
- BREAKING: An entry that states `accessTokenType: JWT` refuses tokens carrying ID-token markers.
  Migration: Present an access token addressed to the Coordinator.
- BREAKING: Tokens without a caller kind and without a scope beyond OpenID Connect identity scopes are refused.
  Migration: Have the issuer grant the scope the Coordinator access profile requires or declare the caller kind for the appropriate issuer or client.
- `coordinatorctl generate identity-facts` writes the clients and access profiles of one configured issuer.
- Development refusal bodies include `failedCheck`, the check that refused the request.

- BREAKING: An undeclared posture is production.
  Migration: Set REGISTRY_STACK_POSTURE=development for laptop and test runs; rstack dev sets it for you.

- BREAKING: `check` reports development settings as errors under the production default.
  Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.

- BREAKING: Use `loopback-plaintext` for loopback listener placement.
  Migration: Set `tlsTermination` to `loopback-plaintext` for a listener behind a TLS proxy on the same host.

- BREAKING: Issuer `allowInsecureHttp: true` requires development.
  Migration: Delete allowInsecureHttp where the issuer is on loopback: no setting is needed in any posture.

- Development deployments can now set `database.transport` to `private-network-plaintext` for PostgreSQL on the private network.

- Loopback HTTP issuer URLs are accepted in either posture. A non-loopback HTTP issuer requires an explicit development opt-in.

- Production responses keep HSTS behind a TLS proxy on the same host. Development responses omit HSTS when the listener uses a loopback mode.

- BREAKING: Activation records the declared posture. Startup, plan and apply refuse a different posture. Status reports a finding. Existing rows read production.
  Migration: Recreate development databases: a fresh apply is the way.

- BREAKING: `/ready` returns a JSON object with `posture` and `developmentSettings`.
  Migration: No change for probes that read the status code.

- BREAKING: Audit lines carry `posture`.
  Migration: Audit readers with a closed line parser accept the posture member.

- Development responses carry `Registry-Posture: development`. The Coordinator Rust client enforces its configured `PeerPolicy`, and every typed `coordinatorctl` command refuses a development peer when it runs as production. The refusal code is `coordinator.command.development-peer`. `coordinatorctl api` passes the response through unchecked.

- BREAKING: `/v1/doctor` carries a required `findings` member. It holds the `platform.activation.posture-mismatch` entry when the activation ledger records the other posture. Migration: Accept the new array in strict response readers.

- BREAKING: Local plaintext PostgreSQL needs `database.transport`. This replaces the local plaintext database behavior selected by the former listener mode.
  Migration: Set `database.transport: loopback-plaintext` for PostgreSQL on the same host, in either posture.

- BREAKING: The shared `platform.database.*` codes report transport configuration refusals.
  Migration: Update scripts that match the old codes.

- BREAKING: protected state schema version 7 records a posture with each
  activation. Version 6 namespaces are refused. Migration: Settle their Runs with the
  matching binary, then apply this version to a fresh namespace and database
  identity.

- Coordinator counts every refused caller by the check that refused it, in
  `coordinator_request_refusals_total{check}` on the metrics listener, and
  writes one `request refused` line with `failed_check` and the request's
  trace id, at most five lines per check per minute. An access-profile denial after
  authentication and a refused signed event delivery are now counted and
  logged too. A scope refusal's line also names the scope claim the
  deployment configured and the scope the caller's access profile requires, as
  `scope_claim` and `required_scope`, and nothing from the token. Refusal
  statuses and production bodies are unchanged, and
  `coordinator_authentication_refusals_total{reason}` stays.
- Wherever Coordinator and `coordinatorctl` allow plaintext to a loopback
  host, an IPv4-mapped loopback literal such as `[::ffff:127.0.0.1]` counts as
  loopback, the same as `127.0.0.1`. A database host of `localhost` is matched
  in any letter case. Host names other than `localhost` stay refused.
- BREAKING: Coordinator verifies event and review completion deliveries
  with Standard Webhooks. The signature is `v1,<base64>` over `webhook-id`,
  `webhook-timestamp` and the exact body bytes. A delivery must be within 300
  seconds of the Coordinator clock in either direction. A refused delivery
  answers 401 with
  `WWW-Authenticate: Registry-Signature scheme="standard-webhooks", version="v1"`.
  A completion also carries `Registry-Recipient-Binding`, which selects the
  connection's key. A completion no longer reads `Idempotency-Key` or
  `Authorization`, and its `eventId` must equal `webhook-id`. An event route
  no longer answers `503 event.source-unavailable`. Migration: Update senders
  to sign the exact body and send the Standard Webhooks headers. For a
  completion, send the recipient binding and set `eventId` to `webhook-id`.
- BREAKING: Configure one key per event trigger under
  `eventSources.<alias>.triggers.<workflow>.<trigger>.hmacSha256KeyRef`, in
  place of `eventSources.<alias>.signingKeyRef`. Configure
  `connections.<id>.completion.hmacSha256KeyRef` in place of
  `completion.bearerTokenRef`, with the same file in the Casework destination.
  Startup refuses the removed keys with the replacement. It also refuses a
  deployed trigger without a key entry, a key entry without a deployed
  trigger, and a key that is unavailable, shorter than 32 bytes, longer than
  64 bytes or starts with `whsec_`. It refuses the same key bytes in two
  triggers or completion connections, including previous keys, and names both
  paths. A refusal never names a key byte. Migration: Replace the old references
  with the new per-trigger and per-completion references, using distinct keys.
- To rotate, keep `hmacSha256KeyRef` fixed, put the new bytes behind it, and
  set `previousHmacSha256KeyRef` to the old bytes on the trigger or the
  completion. Coordinator accepts either key. Restart to load the new files.
- A static key set that startup refuses now names the rule it broke, and the
  key's position for a rule about one key, in the `access.configuration`
  message instead of pointing at the issuer and policy configuration.
- `coordinatorctl provision` creates the database, the migration and runtime
  roles and the grants `apply` expects, from the two database URLs in the
  runtime file, as a PostgreSQL administrator. `--print-sql` prints the plan
  and connects to nothing. When the runtime file has a `deployment` block, a
  runtime URL whose user is not `deployment.runtimeRole` is refused before any
  connection with `coordinator.runtime-config.runtime-role-mismatch`, and a
  runtime URL that names no user gets its own message under the same code.
  `coordinatorctl --runtime-config FILE provision` is accepted, as for every
  other `coordinatorctl` command. Provisioning accepts
  `database.transport: loopback-plaintext` under the runtime loopback host rule
  in both postures and refuses `private-network-plaintext` execution
  (`platform.provision.transport-unsupported`).

- `GET /health` and `GET /ready` carry the `status` member the other
  services answer (`"ok"` on `/health`, `"ready"` alongside `posture` and
  `developmentSettings` on `/ready`). The `live` and `ready` members stay, and
  the 503 body is unchanged.

- Add native Adapter payment collection operations: request a collection from
  an authoritative bill id and version, read its typed state, and record a
  verified receipt under a separate idempotent command. Collection requests
  support read-only original-key reconciliation. The host-owned `collection`
  completion keeps accepted, pending, and unknown states waiting, correlates
  every read to the accepted bill and binding, and settles the collection
  attempt only on confirmed or failed state. Only Adapter-verified confirmed
  state can produce a registry receipt.
- Add native G2P disbursement operations: submit one approved immutable
  instruction, observe its typed provider state, and report a verified
  provider confirmation under a separate same-command key. An uncertain
  submission stays held and permits only read-only original-command
  reconciliation, never a fresh provider send. The host-owned `disbursement`
  completion keeps accepted, pending, and unknown states waiting, correlates
  every read to the accepted instruction and binding, and settles only on
  provider-confirmed or failed state.

## 0.47.0 - 2026-11-21

- BREAKING: a `CoordinatorProject`'s human `label` and `description` move from
  the top level into the shared `project` block, as `project.label` and
  `project.description` (pre-1.0 cleanup, so every product accepts them in the
  same place). A top-level `label` or `description` is refused with
  `config.removed-key` and the fix "Move label to project.label." Neither
  changes the workflow's stable identity or behavior revision, and the
  compiled presentation is unchanged.

- BREAKING: in the runtime configuration, `database.trustedRootCertificateRef`
  -> `database.caBundleRef`, as a pre-1.0 cleanup, to match the `caBundleRef`
  the other TLS blocks use. The old key is refused as an unknown key. The value
  is unchanged: a secret reference to the PEM CA bundle the connection trusts.
- Report held and stuck work as metrics: `coordinator_runs_attention` by
  reason, `coordinator_runs_restore_review_required`, `coordinator_hold_active`
  for the restore and admissions holds, and `coordinator_oldest_due_age_seconds`
  for the oldest pending step a worker can claim. The counts cover every run,
  not the capped list in `coordinatorctl doctor`.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.
- Every database-sampled gauge is read under one 5 second scrape deadline,
  with a server-side statement timeout set to the time left, so the server
  cancels a slow read. Failed reads are logged by error class. A failed read
  is counted in `coordinator_metrics_sample_failures_total`, and its gauge is
  left out.
- Promise Registry Coordinator at Registry Stack 1.0, as the sixth promised product, instead of
  an experimental surface. The promise covers the `workflow.yaml`, `runtime.yaml` and
  `scenarios.yaml` formats, the HTTP API, and the `coordinator` client namespace. The operations
  that call Registry Scheduling or Registry Messaging stay experimental with those products. The
  state baseline and the `v1alpha1` version strings are unchanged.
- Add `stepLabel` to every run status: start, status, list, cancel and the
  `run` member of an inspection. It is the authored label of the current
  step, read from the workflow definition the run was admitted on, so a later
  package that only relabels the step does not change it. It is `null` when
  the step has no label, and after retention erases the run's stored payload.
  The protected state schema does not change.
- BREAKING: upgrade the Coordinator clients with the server, once. The Rust,
  Python and Node clients from before this release refuse response members
  they do not recognise, so they refuse every run status that carries
  `stepLabel`, even when it is `null`. From this release the clients ignore
  response members they do not recognise, as the API stability rules require,
  so a later minor release can add members without another client upgrade.
  They also accept a server that omits `stepLabel`. Rust callers that build
  the client `RunStatus` as a struct literal must set `step_label`.

- BREAKING: `coordinatorctl api --client` is removed. Pass `--url URL --header @FILE`
  with a bearer header file, or use a saved `--connection`.
- BREAKING: protected state schema version 6 adds the durable calendar cursor,
  which records each trigger's cron and timezone, and the optional
  service-deadline instant on each Run. Version 5 namespaces are refused;
  settle their Runs with the matching binary, then apply this version to a
  fresh namespace and database identity. The fresh namespace seeds each
  calendar cursor at the first check, so a calendar occurrence that falls due
  while Coordinator is drained for this reset is not run after it.
- Add reviewed monthly calendar starts using `MIN HOUR 1 * *` or
  `MIN HOUR L * *` in a named IANA timezone. Admission supplies only
  `scheduledAt`, catches up with the latest due occurrence, records the exact
  skipped count, and uses the ordinary fenced Run admission transaction. A new
  Workflow revision keeps an occurrence already due unless the trigger's cron
  or timezone changed; a changed schedule runs nothing the previous one left
  due, and logs and audits (`calendar-reschedule`) how many it skipped. Each
  admission is audited before it is written, and replicas skip a cursor
  another replica is checking. A trigger that leaves the served set loses
  its cursor, so adding it back starts from its first check.
- Add an optional service deadline, `workflow.serviceDeadlineSeconds`, with a
  disjoint `onDeadline` path. It counts from durable Run admission, caps wait
  wake-ups, and takes `onDeadline` once for a still-pending wait, including
  after restart. A shorter wait keeps its own timeout route, and an operator
  cancel ends the service deadline.
- Add optional `onFailure` to read and evaluation call steps. It routes only
  after the ordinary retry limit is exhausted by a definite availability
  category, or when the next retry would not fit before the run deadline,
  records that bounded category on the run, and provides no call output on
  the failure edge. Mutations, authorization and configuration refusals,
  preparation failures, invalid protocol answers and uncertain outcomes
  remain operational failures. In a scenario, one `retryable` reply with such
  a category takes the edge, as the runtime does once retries are exhausted.
- BREAKING: every connection `authorization` and `observationAuthorization`
  in `runtime.yaml` requires `clientAssertionAudience`, with no default. The
  client assertion carries it as its only audience and has the header
  `typ: client-authentication+jwt` (RFC 10070 section 4). A configuration
  without it fails to load with `config.missing-key` naming the member, and an
  `observationAuthorization` states the same audience as its primary
  `authorization`. The audience is part of each connection's binding, so a
  Run admitted without it no longer matches: finish live Runs on the earlier
  release before upgrading. `coordinatorctl deployment-status` with the
  upgraded configuration reports `live-binding-conflict` while one remains,
  and `coordinator --recovery-only` inspects it with admissions and dispatch
  disabled. Migration: set the audience member to the authorization server's
  issuer identifier, exactly as its metadata publishes it.

## 0.46.0 - 2026-11-08

- BREAKING: This release does not read workflow snapshots sealed by 0.45.0 or earlier: a snapshot whose project presentation, function or operation holds `title` is refused with `definition.snapshot`. A step `title` in the free-form `presentation.steps` map still restores and is shown as written. Finish open runs on the earlier release before upgrading.

- BREAKING: The authored `title` of a project, function, operation and step is
  renamed `label`, and `presentation.title` in `check --explain` is
  `presentation.label`, so one word names a display label across the products.
  The duplicate-title diagnostics are now
  `coordinator.project.duplicate-function-label`,
  `coordinator.project.duplicate-operation-label` and
  `coordinator.project.duplicate-step-label`. Migration: write `label: TEXT`
  where a file wrote `title: TEXT` at those four positions; the old key is
  refused with `config.removed-key` naming `label`. A script that reads
  `presentation.title` or matches a duplicate-title code reads the new name.
- Add optional `label` and `description` to `workflow.eventTriggers.<id>`. They are
  stored under `presentation.eventTriggers`, reported by `check --explain`, and
  never change the `workflowRevision`.
- Adopt the shared platform implementations for the access-token algorithm
  roster (still exactly RS256 and ES256), framework-rejection normalization
  (400, 413, 415 and 422 answer the same `request.*` problem codes), the stop
  signal and the Prometheus exposition. Startup still refuses with
  `signal-unavailable` when a stop-signal handler cannot be installed, and now
  installs the SIGINT handler at startup alongside SIGTERM. The `/metrics`
  scrape keeps its series, values and content type.
- BREAKING: `coordinatorctl check` refuses a
  `casework.cancel-review-request/v1` step unless its `request` maps the whole
  output, with no path, of a `casework.submit-review-request/v1` step in the
  same workflow (`definition.review-request-not-run-owned`), as
  `breg.cancel-proposal/v1` already requires of `proposalId`. Every workflow in
  a deployment shares one Casework producer, so this check keeps each run's
  cancel to the request it submitted. The rule also holds on restore: the
  service does not start on a pinned package that breaks it, and a run
  admitted under such a definition is held.
- BREAKING: a live run whose retained definition this version does not
  restore is held alone instead of stopping the deployment. It shows state
  `attention` with failure code `definition-refused`, audited once with the
  restore finding code. Nothing runs for it, and `retry-same`, `reconcile` and
  `cancel` refuse it with 409 `run.definition-incompatible`. Startup,
  readiness, admissions, apply and every other run continue; `attention=true`,
  doctor (`state.heldRunCount`, `state.heldRuns`) and `deployment-status`
  (`heldRuns`) list held runs. A pinned package this version does not restore
  still stops startup.
- Restore refusals give operator context instead of the authoring
  suggestion. A pinned package this version does not restore keeps the
  finding as its code and names its package digest and workflow; a held run
  names its run id and workflow and carries the finding as `findingCode`.
  Both point to "Apply and start" in `DEPLOYMENT.md`. `coordinatorctl check`
  output is unchanged.
- BREAKING: admission accepts a token only when its exact `sub` is listed in
  the caller policy's `subjects`, and refuses any token carrying an `act` claim;
  both answer 403 `operation.not-authorized`. Add `subjects` to every
  `deployment.authentication.policies` entry: the client's own service-account
  subject for a producer, and each operator's subject for an operator policy.
- BREAKING: Functions can no longer call `curry`, and the pure Function
  interpreter ABI is now `v3`. Check refuses a source that uses `curry` and
  suggests passing the value as an argument instead. Every definition frozen
  by 0.45.0 records `v2` and is refused with `definition.abi`, whether or not
  it uses `curry`: settle runs with the 0.45.0 binaries, then check and
  promote the project again.

- A Proposal wait whose read shows BReg applying the Proposal automatically
  (`submitted`, `turn: nobody`) schedules its next read at the read floor,
  `minimumObservationIntervalSeconds` (default 30 seconds), instead of after
  `resultCheckSeconds` (default 900), so a review-free Proposal settles within
  about the floor. The read floor and observation budget still apply.
- `GET /v1/runs` and `coordinatorctl list` take `outcome=<name>`
  (`--outcome`) for the runs that finished with that workflow outcome, matched
  exactly. List cursors carry it; a cursor from a list without it continues
  unchanged. The Rust client's `RunListQuery` gains `outcome`, and the Node.js
  and Python `list` take it as a last argument.
- BREAKING: The Rust client's `RunListQuery` is `#[non_exhaustive]`, so a
  struct literal no longer compiles. Construct it with
  `RunListQuery::new(limit)` and chain `with_cursor`, `with_state`,
  `with_attention`, `with_proposal`, `with_turn` and `with_outcome`, or set
  the public fields on the value `new` returns. A later filter is then added
  without breaking callers; this is the last break of its kind.

## 0.45.0 - 2026-11-03

- BREAKING: Registry Record v1 renames `entityTypeIdentifier` to
  `recordTypeIdentifier` before the 1.0 freeze. `breg.read-record` output
  follows the v1 contract, so a Service reads `meta.recordTypeIdentifier`.
- BREAKING: Generated `EventSubject` schemas are an `anyOf` of the Record and
  Proposal subject shapes, matching BReg event subjects.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.
- BREAKING: protected state schema version 5 adds the latest Proposal
  observation to each wait that follows a BReg Proposal. Version 4 namespaces
  from 0.44.0 are refused. Settle their runs with the 0.44.0 binaries, then
  apply to a fresh namespace and database identity.
- BREAKING: the pure Function interpreter ABI is now `v2` because the
  profile gained helpers. Every definition frozen by 0.44.0 records `v1` and
  is refused with `definition.abi`, whether or not it has a Function, so no
  0.44.0 run continues on this version. Settle runs with the 0.44.0
  binaries, then check and promote the project again. A 1.0 install starts
  on `v2`.
- BREAKING: upgrade the Coordinator clients with the server. The 0.44.0
  Rust, Python and Node clients refuse unknown fields, so they refuse an
  inspection that carries `holdDetail`, `lastObservation` or `requestLink`.
  Rust callers that build `RunListQuery`, `WaitStatus`, `StepStatus` or
  `BRegProposalSubmission` as struct literals must set the new fields.
- Add the BReg Proposal operations `breg.read-proposal/v1`,
  `breg.start-proposal/v1`, `breg.submit-proposal/v1` and
  `breg.cancel-proposal/v1`. Each names a Proposal of one pinned Proposal
  Action, and the host-owned Proposal completion follows it by Proposal Get
  until it is applied, rejected or cancelled, or returned to the party after
  this run submitted it. Start and submit replay as frozen commands under
  stable keys; check refuses a cancel that does not name a Proposal the run
  opened. No operation decides a Proposal.
- A `breg` connection takes `resultCheckSeconds` (60 to 86,400, default 900)
  for how often a Proposal wait reads, and a `requestLink` template: `https`,
  or `http` on a loopback IP address, as for connection endpoints.
  Neither enters the binding digest, so both can change while runs wait.
- `coordinatorctl check` warns `coordinator.follow.long` for a Proposal wait
  longer than 90 days and `coordinator.follow.timeout-unrouted` for one with
  no `onTimeout` route.
- Add `breg.read-in-force/v1`: one `:as-of` read for the record of a
  date-interval Record type in force for a structured `subject` on a `date`.
  It sends the date as a calendar date. No record is the declared refusal
  `none-in-force`, which needs an `onDeclaredRefusal` route; two records hold
  the run with `in-force-ambiguous`, and inspection names both record
  identifiers and the date. Check refuses a Record type without a date
  interval (`definition.read-in-force-entity`) and warns
  `coordinator.read-in-force.may-be-ambiguous` when no `temporal-non-overlap`
  constraint is scoped only by fields the subject names. It needs a BReg
  record schema that carries the `x-registry-temporal` marker.
- Add `breg.lookup-record/v1`: one BReg `:lookup` for the record that a
  structured set of `values` (one to sixteen text, number or flag fields)
  resolves to under a compiled `selector`, with the record's provenance and
  `observedAt`. BReg's single value-free `lookup.unresolved` is the declared
  refusal `unresolved`. Check refuses `unresolved` routed straight to a step
  that creates or changes a record (`definition.unresolved-route`), because no
  match, two matches and a hidden row look alike. A review request or a message
  may follow directly. The provenance of a lookup has no ETag, because BReg
  sends none on a lookup. Check refuses `breg.lookup-record/v1` and
  `breg.read-in-force/v1` on a connection that sets `taskAuthority`, because
  neither takes a grant.
- Add `breg.read-record/v2`: the input and record envelope of
  `breg.read-record/v1` plus a `provenance` member with the record and
  revision identifiers, the ETag and `observedAt`, the Coordinator's clock when
  the read returned. `breg.read-record/v1` is unchanged. Both new operations
  accept `record: {contract: <import>}`, which limits `domainData` to the
  record type's API names as it does for `breg.read-record/v1`.
- The BReg profile must grant `lookup` for `breg.lookup-record/v1` and `get`
  for `breg.read-record/v2`. Check does not read profiles, so a missing grant
  shows at run time as `product-forbidden`.
- `coordinatorctl check` now refuses a `fields` mapping that sets fewer or more members than the
  schema's `minProperties` or `maxProperties` allow, instead of leaving the
  mismatch to the run.
- Add Check now: `POST /v1/runs/{run}/check` and `coordinatorctl check-now`
  bring forward the next read of a step's open wait. It keeps the read floor,
  counts against the wait's read budget, needs only the inspect grant, is
  audited as `check-now`, and answers `409 check.not-waiting` when the step
  has no pending wait, including a wait held for recovery.
- A `fields` mapping member can be a nested `fields` mapping, up to 4 levels
  and 64 members across levels, so a Workflow builds a structured input
  without a Function. Check reports `mapping.fields-depth` and
  `mapping.fields-count`, and checks each nested member against the input
  schema at its path.
- A `choose` step can route on `type: compare`, with `all` or `any` over one
  to sixteen conditions (`equals`, `oneOf`, `less`, `greater`, `present`),
  to the cases `matched` and `unmatched`. Dates order as calendar dates. A
  missing or wrongly typed value fails the run with `choice-invalid` rather
  than routing to `unmatched`.
- Inspection shows each Proposal wait's `lastObservation` (state, turn,
  submission version, any hand-off refusal code, `observedAt` and
  `stateSince`) and, when the BReg connection sets `requestLink`, its
  `requestLink`.
- `GET /v1/runs` and `coordinatorctl list` take `proposal=<id>` (`--proposal`)
  for the runs waiting on one BReg Proposal and `turn=party|official|nobody`
  (`--turn`) for runs whose Proposal wait last read that turn. List cursors
  carry these filters; a cursor issued by 0.44.0 is refused, so start the
  list again.
- Doctor reports `state.proposalWaitsByTurn`, the Proposal waits counted by
  their last observed turn plus those not yet observed, from stored rows
  without calling BReg.
- The Rust, Python and Node Coordinator clients decode a wait's
  `lastObservation` and `requestLink` on inspection, a held step's
  `holdDetail`, and their run lists take the `proposal` and `turn` filters.
- Functions can call Rhai's string helpers (`trim`, `split`, `starts_with`, `index_of`,
  `sub_string`, `pad`, `replace`, and the rest of its string package) and these number helpers:
  `parse_int`, `parse_float`, `to_int`, `to_float`, `sqrt`, `floor`, `ceiling`, `round`, `int`,
  `fraction`, `is_nan`, `is_finite`, `is_infinite`, `to_degrees`, `to_radians`, `PI` and `E`, next to
  the arithmetic package's `abs`, `sign`, `min` and `max`. The trigonometric, hyperbolic,
  exponential and logarithmic functions (`sin`, `exp`, `ln`, `log`, `hypot` and the like) are not
  available, because their last digits depend on the host's math library and Function results are
  recomputed. `replace` and `pad` refuse a result over the string limit before building it, and
  `pad` refuses an empty padding string. A Function result that holds NaN or an infinite number is
  refused with `function.execution` instead of becoming JSON `null`.
- `coordinatorctl check` reports a call to a name the pure profile lacks as
  `coordinator.function.unknown-call`, with its line and column, before any Function runs. It also reads a string literal given to `Fn`, `is_def_fn` or an array
  method such as `map` as a function name. It is an authoring aid; the engine still refuses an
  unknown name when the Function runs.
- `coordinatorctl explain functions` lists the helpers a Function may call, the interpreter ABI
  and the limits.

## 0.44.0 - 2026-10-27

First release of Registry Coordinator.

- v0.44.0 ships the `coordinator` and `coordinatorctl` binaries, their
  installer, and the Coordinator namespace in the unified Node.js and Python
  clients. The Coordinator image remains held.
- `coordinatorctl check --project` reads an optional
  `check-acceptances.yaml`, keeps exactly matched warnings visible with their
  reasons, and excludes only those accepted warnings from `--deny-warnings`.
- Coordinator executes finite, acyclic Workflows across durable waits, outages, and restarts.
  Projects separate generated contracts, reusable types, named pure Functions, local exact
  Operation aliases, and one Workflow graph. Functions take one typed object of named inputs.
- Runtime bindings use one tagged `connections` map. Caller policies are keyed by exact verified
  client identity and scope run actions through `workflows`.
- Scheduling operations can read appointments, create and release holds, confirm holds, and
  reschedule or cancel appointments under task-bound authority. Each operation declares whether
  exact-command replay, original-result lookup, or a non-repeatable uncertainty hold is available.
- Starts require an expected computed `workflowRevision`. Workflow discovery and generated
  TypeScript/Python wrappers provide revision-pinned typed `start`, `get`, and `cancel` through
  the Coordinator client bindings. Unknown admission preserves its original revision and key.
- Named completions share `completion: {step, name}` across Casework results and bounded external
  job observation. Persistent read floors, retry ceilings, and
  observation budgets survive restarts and wake-ups. Blocked or uncertain evidence remains held.
- `external.command/v1` sends one bounded POST to the exact `commandPath` an operator configures
  on an `external-http` connection. The command and its request id are persisted before the first
  send and the id travels as `Idempotency-Key`; a required pure `interpret` Function maps the
  validated response to an accepted result, a declared refusal, or an uncertain hold. Before
  any uncertain attempt, a 429 is treated as not processed and retried only when another
  attempt fits the remaining attempt and deadline budgets; otherwise the run ends without
  `retry-same`. Once an attempt has an unknown effect, a later 429 or declared refusal holds
  the run. A 503 is retried with the effect held as unknown only when another attempt fits both
  budgets; otherwise it holds the run at once. Lost acknowledgements, timeouts, redirects,
  other server errors, and unusable responses hold the run, and `retry-same` resends the same
  command with the same id. Scenarios reply to it with `type: response`, never with a
  synthetic `success` or `declared-refusal`, and only with a status that reaches the
  interpretation Function; a
  redirect, 429 or 5xx takes an `uncertain` or `retryable` reply instead. Providers must
  deduplicate on the request id.
- Base Registry Engine (BReg) Action aliases import owner-generated exact contracts for immediate
  Actions, which can route declared no-effect refusals explicitly. The applicant drives a Proposal
  in BReg; a Workflow follows it by product event or record read.
- Workflows can request independently authorized Casework review. Signed product events can start
  typed workflows through explicit source bindings.
  Receiving products retain effect authority and recheck their conditions before committing.
- Inspection reports accepted or unknown effects and bounded wait state without protected inputs,
  raw product responses, prepared requests, or correlation values. Encrypted PostgreSQL custody,
  durable audit, retention tombstones, and explicit fenced restore recovery protect work.
- Protected state schema version 4 directly replaces earlier pilot layouts. Earlier schema
  versions are refused; there is no in-place conversion or legacy authoring syntax.
  Recreate an unreleased development database made before the leased-job CHECK required
  `lease_expires_at IS NOT NULL` to obtain that constraint. Such a database still reports
  version 4: startup does not detect or migrate its older CHECK.
- Maintained examples cover standalone Casework review, product events, and external job
  completion. Native service checks compose BReg, Casework, Scheduling, and Messaging; the
  deferred-appointment journey retains a real 961-second wait and original receipt recovery. Offline scenarios and message acceptance do not establish provider delivery.
- Signed event intake accepts deliveries up to the 1 MiB Version 1 signable bound, verifies them
  through the shared hooks receiver, and answers a larger one with `request.body-too-large`.
  Delivery counters are canonical positive decimals up to the signed 64-bit range. The admitted
  event value still fits the 128 KiB structured value profile; an event over that profile is
  refused with `event.too-large` (413), which names the bounds and asks the producer to project
  fewer or smaller fields into the event.

- BREAKING: a discovery `jwks_uri` on another origin than the
  `deployment.authentication` issuer must use HTTPS and is refused when it
  resolves to a private or loopback address, under `development-loopback` too.
  The issuer and a declared `jwksSource.uri` may resolve to a private or
  loopback address, and `deployment.authentication.allowInsecureHttp: true`
  permits plain HTTP beyond loopback to them. Migration: declare the key
  endpoint as `jwksSource: {type: uri, uri: ...}` or serve it from the
  issuer's origin.
