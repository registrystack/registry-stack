# Base Registry Engine changelog

## Unreleased

## 0.63.0

Install v0.63.0 from scratch in separate directories with a new database.
There is no supported upgrade from v0.62.0. Keep the original installation
and its data together.

- When the review authority answers `401` to BReg's own credential, review
  handoffs and answers to office questions wait and go through by themselves
  once it accepts the credential. The log names the authority, the status and
  the problem code at most once a minute.
- Open reviews, cancellations and answers to office questions outlast a review
  authority that is away. An attempt that gets no response, `401`, `408`, `429`
  or `5xx` does not count towards the limit of 1,000 attempts. An answer that
  BReg cannot use still counts.
- When an applicant withdraws, revises or rebases an application, BReg has the
  `recoveryDays` of the authority from that moment to cancel the open review,
  however long ago the application was submitted.
- BREAKING: `breg-review` is now Registry Confirmation, with the program
  `confirmation`. It is still the experimental page where a signed-in person
  checks and submits a draft, and it works with BReg only. In its runtime file,
  write `apiVersion: id.registrystack.org/formats/confirmation/runtime/v1alpha1`
  and `kind: ConfirmationRuntimeConfig`. Set `CONFIRMATION_LOG` instead of
  `BREG_REVIEW_LOG`. Audit entries use the schema
  `registry-confirmation-audit/v1`, the event `confirmation` and new
  pseudonyms. Problem and finding codes start with `confirmation.`, and
  everyone signs in once more. `bregctl confirmation` replaces
  `bregctl review`, with `--confirmation-bin` or `CONFIRMATION_BIN`.
- BREAKING: `bregctl mcp` now starts `registry-mcp`, found with
  `--registry-mcp-bin` or `REGISTRY_MCP_BIN`. The `breg-mcp` program is gone.
  The Platform changelog has the new runtime file. `rstack install breg`
  installs `registry-mcp` and `confirmation`.
- `bregctl explain actions` and `explain model` report `storedRange` on an
  Action input that fills a field with an `int-range` constraint. It holds
  the tightest `minimum` and `maximum` of every field the input fills. Only
  the author's reports state it. The metadata, the OpenAPI document and the
  input schemas that callers read are unchanged.
- BREAKING: `listener.tlsTermination` is now required in the BReg runtime file.
  BReg and `bregctl` refuse a `listener.bind` that it and
  `listener.networkExposure` do not allow, with `breg.runtime.public-bind`.
  The file now states where the unencrypted listener sits. v0.62.0 refuses the
  new members, so keep each runtime file with its matching binaries.

  1. For a loopback `bind`, add `tlsTermination: loopback-plaintext`.
  2. For a private address behind your TLS proxy, add
     `tlsTermination: operator-controlled-upstream`.
  3. For `0.0.0.0` or `[::]` in a private container network, as in the Helm
     chart, add `tlsTermination: operator-controlled-upstream` and
     `networkExposure: container-private`.
  4. Move a public address to one of these layouts.
  5. If you generate the chart's file with `deploy/one_host_config.py`, state
     both `tlsTermination` and `networkExposure` in the source file. The tool
     writes the values for the chart.
  6. For a package change within v0.63.0, the Helm plan and apply Jobs run
     the tools image with the active runtime file. To name that file, set
     `breg.operation.activeRuntimeConfig`. See `deploy/OPERATIONS.md`.
  7. The business-registration recipe adds the line in its developer rehearsal.

  Confirm with `bregctl check PROJECT --runtime-config FILE` of the new
  release.

  On one host, before:

  ```yaml
  listener:
    bind: 127.0.0.1:8080
  ```

  After:

  ```yaml
  listener:
    bind: 127.0.0.1:8080
    tlsTermination: loopback-plaintext
  ```

  In a container, before:

  ```yaml
  listener:
    bind: 0.0.0.0:8080
  ```

  After:

  ```yaml
  listener:
    bind: 0.0.0.0:8080
    tlsTermination: operator-controlled-upstream
    networkExposure: container-private
  ```

- BREAKING: `bregctl check` refuses three mistakes in a project that it let pass
  before. BReg did not start with the first one, and the other two granted or
  wrote something that did nothing or failed. Run `bregctl check PROJECT` on
  the source for the fresh installation and correct what it reports before
  you build it.

  - `breg.access.claim-shape-conflict`: two row boundaries or lookups compare
    one claim with fields whose type, limits or operator differ. Give both
    fields the same type and limits and use the same operator, or use a separate
    claim for each.
  - `breg.access-profile.revision-access-without-revisions`: a profile sets
    `revisionAccess: true` without the `revisions` operation, so it opens no
    history. Add the operation, or remove `revisionAccess` together with
    `provenanceFields`.
  - `breg.action.plan-literal-field-undeclared`: a script writes a field that no
    Action using the script names in the `fields` of that write in `plan.writes`,
    so the Action fails when it runs. Correct the name in the script, or add the
    field to that write. The check reads only effects that the entry function
    writes in a `return` or as its last expression, not a variable, a result of
    another function, or the branches of a final `if` or `switch`.
- Fixed: `bregctl check` reports every format mistake of a project in one run:
  unknown keys, wrong values, missing members, and refused shorthand. Before, it
  stopped at the first wrong value. A YAML syntax error, a wrong `apiVersion` or
  `kind`, a number too large to represent, a `${...}` expression where none is
  allowed, or a file above 1 MiB once `valueTypes` and `rowBoundarySets` are
  copied to every place that names them still stops the run, so correct it and
  check again. Some mistakes in a mapping or list are reported only after you
  correct another one there. After more than 100 mistakes in one file, the check
  stops and says that there may be more. Mistakes that depend on several files
  or Record types are still reported once every file has the right format.
- Fixed: `bregctl check PROJECT` reads `examples/scenarios.json`. It refuses a
  file that is not valid, and with `breg.examples.step-not-granted` a step whose
  access profile the project does not grant the operation or the captured result.
  A `history` step also needs `get`. A step that expects a refusal needs `get` on
  one Proposal Action only, and is not checked further.
- Fixed: more refusals of `bregctl check` say what is wrong and what to do. For a
  refused derived SQL file, the message names the rule that the file breaks and
  the columns it must return. For a derived field in `registry.yaml`, it says to
  move the field to a module. A `minimum` or `maximum` on an `int64` field points
  to an `int-range` constraint. Refused grants, effects and review-context fields
  name the Action and the Record types, fields or inputs concerned. A journey
  step that writes a field its access profile cannot write is still refused. If
  the step only shows that the write is refused, remove it.
- Added: `bregctl check` warns with `breg.proposal.initiator-not-excluded` when a
  Proposal has `review.type: none`, manual application and a profile that may
  apply it. BReg does not keep the person who submits and the person who applies
  apart. To have another person approve, require a Casework review whose policy
  sets `excludeInitiator: true` at each stage. The requester's sign-in must then
  state a person. That person can still apply the approved Proposal if their
  access profiles allow it. Or accept the warning in `check-acceptances.yaml`
  with a reason. A check with `--deny-warnings` fails until you do one of them.
- Added: `bregctl check` warns with
  `breg.access-profile.list-readable-fields-empty` when a profile grants `list`
  on a Record type and names no readable field. BReg refuses every list request
  under that grant, but callers still see the Record type in their metadata. Add
  `readableFields`, or remove `list`. If `list` is the only operation, remove the
  whole permission. If the grant serves another purpose, such as a read path or a
  derived field, accept the warning in `check-acceptances.yaml` with a reason.
  The check does not warn when the grant serves an external view, names the
  Record type in a Manifest, or counts what a hierarchy move touched.
- Added: `bregctl check` warns with
  `breg.proposal.submit-boundary-field-changed` when a grant with `submit` bounds
  a Record type by a field that the Proposal Action changes. Submit refuses each
  value outside the caller's claim, or other than a fixed value, with
  `412 precondition.failed`, so nobody can move a Record to another region
  through that grant. Bound the grant by another field, or accept the warning
  when a move between the caller's own values is what you mean. Another boundary
  can let these callers change more Records.
- Added: `bregctl check` warns with `breg.record-type.lookup-not-unique` when no
  unique constraint covers the fields of a lookup, together with the fields that
  each grant bounds with `equals`. A lookup that finds two Records answers no
  Record. A unique constraint cannot name an encrypted field: set
  `lookup.unique: true` on that field, before the field is first activated.
- Fixed: `bregctl check PROJECT --runtime-config` refuses a runtime file that
  does not fit the project, where only `breg` refused it before: a missing or
  unused `destinations.hooks` binding, a delivery or classification ceiling
  outside what the hook declares, an `evidenceProviders` entry no Action asks, a
  task grant issuer without a `taskGrantStatus` entry, a GIS collection without
  `listener.publicOrigin`, an indexed external projection with one database
  role, and an encrypted field without `fieldEncryption`.
- Fixed: `bregctl check --runtime-config` refuses invalid values of an
  `evidenceProviders` entry, a `reviewAuthorities` endpoint that is not https
  or loopback http, and two review authorities with one
  `completion.recipientBinding`. Before, only `breg` refused them, and it did
  not name the first two. It now names the member too.
- BREAKING: `bregctl check` refuses more settings that nothing reads or that can
  never work. If you bring a project file along, run `bregctl check PROJECT` and
  correct what it reports. A package that is already sealed is read as before.

  - `breg.title-field.unused`: `titleField` on the project, a dataset, a review
    authority, a stored or derived field, or an input of an Action or of an
    additional form. Nothing reads it there. Remove it.
  - `breg.action.title-field-invalid` and
    `breg.external-view.title-field-invalid`: the `titleField` of an Action names
    none of its inputs, or that of an external Record type none of its fields.
    Correct the ID, or remove it.
  - `breg.record-type.title-field-invalid` now holds for the Record types of a
    module too: `titleField` names no `string` or `text` field, stored or
    derived, of the Record type or of its extensions. Correct the ID, or remove
    it.
  - `breg.field.vocabulary-unknown` and `breg.action.input-vocabulary-unknown`:
    a `vocabulary-code` field or input that lists its own `values` names a
    vocabulary the project does not declare. Correct the name, or declare the
    vocabulary under `vocabularies`.
  - `breg.field.vocabulary-value-unknown` and
    `breg.action.input-vocabulary-value-unknown`: `values` lists a code that the
    vocabulary does not have. Before, BReg accepted a misspelt code and refused
    the right one. Correct the code, or add it to the vocabulary. You can still
    list fewer codes than the vocabulary has.
  - In `examples/scenarios.json`, a step that refers to a Record or Proposal no
    step captures, or to one of another Record type or Action
    (`breg.examples.capture-unknown`, `breg.examples.capture-mismatch`,
    `breg.examples.input-capture`). Also an input file that is no JSON object of
    payloads, or that writes a member the step cannot write
    (`breg.examples.input-unreadable`, `input-payload`, `input-field-unknown`).
    `bregctl examples run` failed on these with that file. Correct the step or
    the file. An input file that is absent, lacks a payload a step names, or has
    one no step names is a warning, because the scenario still runs with
    `--input`.
- Added: `bregctl check` warns with `breg.access.tombstone-grant-unusable` when a
  profile grants `tombstone` on a Record type whose
  `mutationPolicy.tombstone` is `proposal-required`. A Proposal cannot tombstone
  a Record, so nobody can use the grant. Remove `tombstone` from the grant to
  keep it so, and the whole grant if it holds nothing else, or remove it from
  `mutationPolicy` to allow it. A check with `--deny-warnings` fails until you
  do one of them.
- Fixed: more messages lead to the solution. A YAML anchor on `rowBoundaries` points
  to `rowBoundarySets`, an option on the wrong field type names the types that take
  it, a `commitGuards.evidence` entry without `when` names that key, and a test
  step with an unknown Record type or Action says that the sample tests from
  `bregctl init` are yours to rewrite. The editor schema requires `when` too, and
  offers `titleField` only where the project accepts it.
- Fixed: `bregctl plan` counts the stored Records that break a new or changed
  constraint (`unique`, `compare`, `int-range`, `vocabulary`,
  `temporal-non-overlap`) or a new field `pattern`, and `apply` refuses with
  `breg.activation.constraint-violations` before maintenance starts. Before,
  `plan` was silent, `apply` failed after maintenance had begun, and BReg
  answered `503` until `bregctl migration reconcile --apply`. The report names
  each constraint and its count, never a stored value. A new pattern that
  PostgreSQL cannot read is now refused before maintenance too. If another
  session holds the table and the count stops, `apply` answers
  `breg.activation.record-count-stopped` and changes no Record. If `plan`
  cannot count for a constraint, it says `not counted`.
- Fixed: `apply` also counts, and refuses, for a package whose reviewed
  migration has steps. PostgreSQL adds a new `requiredWhen`, `allowedWhen`,
  `pattern` or constraint before those steps run, so they never could correct a
  Record for it, and `apply` failed with BReg in maintenance. Correct the
  Records in an earlier package. A new `unique` constraint without `activeOnly`
  or `when`, and a constraint that the steps themselves change, are not refused.
- When a statement of `bregctl apply` runs past its time limit, the message now
  names `operationalTimeouts.migrationStatementMilliseconds`, says that BReg
  answers `503` until you finish, and gives both ways on: the same `apply` with
  a higher limit, or `bregctl migration reconcile`. A new
  `temporal-non-overlap` constraint on a very large Record type can need this.
- Fixed: `bregctl test`, and with it `rstack dev start`, runs the journeys of a
  project with encrypted fields. Before, each step on such a Record type got
  `503`. Each test run encrypts with a random key of its own that exists only
  in memory. It never reads the `fieldEncryption` key of the runtime file.
- Fixed: the language server finds the slot that `additions` of a Proposal
  Action declares. Before, it reported `readableAttachments` and
  `writableAttachments` that name it as unknown.
- Fixed: the Node.js client refuses a statistics release version or limit, a
  record revision, a Proposal submission version and a Proposal message limit
  that is not a whole number in range, as `invalid-request` before any request.
  Before, it truncated a fraction and wrapped a large limit or submission
  version, so `2 ** 32 + 2` read submission 2.

- An immediate Action can require one final answer for every member of an
  approved relationship. List all roles in `commitGuards.approval.requiredAnswers`
  and bind repeated roles to existing read paths under `answerGroups`.
  Changing the relationship or its limit changes the approval binding.
  BReg rechecks member IDs and revisions at commit. Omit `answerGroups`
  to keep the previous approval format and binding.
- For immediate Actions without attachments, `settleReceipt` recovers the
  original receipt or permanently prevents a first write under the caller's
  key. Check for `Registry-Action-Settlement: by-key-v1` on registry metadata
  before relying on it. Existing receipt lookups leave unspent keys open.

- A review submission can now use an RFC 3339 offset such as `+00:00` for
  `firstSubmittedAt`. The instant must match the original filing, to at
  most nanosecond precision. The signed review digest stays unchanged.

- A service can opt in to owner verification on a Proposal Get grant. The
  `verifyOwner` setting pins the issuer and principal claim. A matching
  direct human filing receives a declaration digest and the frozen target
  revision. The caller still needs separate Record access to read any fields.
  Enabling verification or changing its issuer or claim changes the Action
  revision. Review open Proposals before changing the declaration. An older
  submission cannot receive verification under a later declaration.
- The metadata for authorized reads and fixed immediate Actions can now
  include trusted filing and Action bindings. An approval guard can bind
  named result fields and the complete ordered set of file references.
  Use `contextFiles` with `requiredAnswers` for files shown from prior
  answers and `resultFiles` for files in the signed decision. Each file
  input holds canonical JSON in a required restricted string. The review
  must contain the matching object or ordered list. A displayed file input
  cannot also write a Record field. Existing approvals keep their digests.
- The `observeReceipt` request checks an immediate Action's exact key and
  prepared body without submitting a write. `409 action.receipt-absent`
  reports absence only at observation time. An in-flight write may still
  commit. Existing `lookupReceipt` requests keep their original response.
- The runtime schema no longer limits `package.root` to 512 characters. `breg`
  never had that limit.

- Refusals of the `audit` block of `breg-mcp` and `breg-review` use the same text as
  the other products: the rule, and what to write instead. Without
  `audit.retentionDays`, `breg-review` now names that setting to add.
  A missing `path` or `retentionDays` is reported at `/audit`, with its line. A
  `rotateBytes` out of range, or a file name that cannot be used, is reported at
  that member instead of `/audit`. The codes stay the same.
- Fixed: `breg` logs at every level when an event hook delivery is blocked or its
  payload is about to expire. `breg`, `breg-mcp` and `breg-review` log when a development
  posture loads a secret file that production refuses. Before, the log filter hid
  these warnings.
- Fixed: when a `temporal-non-overlap` constraint refuses a Proposal during its
  application, `breg` handles it as it does a `unique` constraint. Before, it
  logged a warning about an unmapped error. The answer still names no field,
  constraint or other Record.
- `bregctl status` answers when the directory of `package.root` is missing. It
  reads only the database, so an operator can see which package is active and
  put it back. Before, it refused with `breg.runtime.package-root-unavailable`.
- `migration.review.required` lists as changes to review only those that stop
  an automatic migration. The other changes that the reviewed migration must
  cover are named apart. Before, the list also held changes that need no review.
- Fixed: the module digest that `bregctl` adds to `registry.yaml` goes directly
  after the last line of its module entry. Before, it went after the blank
  lines and comments before the next entry.
- BREAKING: `bregctl test` reports a candidate that does not match its own sources or
  journeys as `test.candidate.refused` and says to correct the candidate.
  Before, it reported `test.database.unavailable` and said to create the
  database again. A test database that is not ready after the setup, or that
  changes during the journeys, is now `test.execution.refused`. It was
  `test.database.unavailable` too, and the next step is the same: create the
  database again.
  - Migration: a script that acts on `test.database.unavailable` also handles
    `test.candidate.refused`, by correcting the candidate, and
    `test.execution.refused`, by creating the database again.
  - Confirm: `bregctl test --format json` on a candidate that does not match its
    sources gives the code `test.candidate.refused`.
  - Before: `if [ "$code" = test.database.unavailable ]; then recreate; fi`
    After: `case "$code" in test.candidate.refused) correct ;; test.database.unavailable | test.execution.refused) recreate ;; esac`
- `bregctl statistics publish` and `statistics withdraw` check the dataset, the
  period, the version and the access profile before they read the token file.
- `bregctl plan` names the Record types whose rewrite may block open Proposals,
  with a count for each, also as `mayBeBlockedByRecordType` in the JSON report.
- `bregctl hook sample` lists the delivery ids to choose from when several
  statistical datasets use the same hook id.
- The OpenAPI document says that a batch Get answers at most 8 MiB, that a
  larger answer is refused as a whole, and that IDs are lowercase UUIDs with
  hyphens. It also says that the `id` filter of a Proposal List accepts any
  UUID spelling.
- The ODRL export names `mandate-checks` among the surfaces it leaves out.
- The Rust client answers an Action that needs target conditions, invoked
  without any, with `BRegActionError::TargetConditionsMissing`. Before, it said
  that the conditions did not match. The Node.js and Python clients show the
  new message under the same `invalid-request` kind.
- The Rust facade `registry-stack-client` exports `BRegBatchGetItem`,
  `BRegBatchGetProblem` and `BRegProposalTarget`.
- Fixed: the `correct-address` Action of the facility example writes the postal
  code without the spaces around it, as it checks it.
- Fixed: a registry restored with `pg_dump` and `pg_restore` can be adopted
  when the restore changed how PostgreSQL writes some of its definitions. The
  row policies of many Proposal Actions and of `disclosureConditions` with
  `withhold: record` are among them. Before, `bregctl instance-claim adopt`
  refused such a copy with `instance-claim.unavailable`, `breg` did not start,
  and `bregctl doctor` named `adopt` as the next step. `adopt` now writes the
  row policies, the views, the `requiredWhen` and `allowedWhen` constraints and
  the indexes of `unique` constraints with `when` again, as the active package
  defines them. It does so only when the schema fingerprint differs and nothing
  else. Then it compares the whole schema with the package as before, and
  refuses and changes nothing if it still differs. The report and the audit
  entry name each definition whose text differed in `rewrittenDefinitions`,
  with its kind.
- `bregctl instance-claim status` and `adopt` name what differs and the next
  step when objects are missing or added, when definitions or row policies
  differ, when an index cannot be used, when the runtime role lost a grant, or
  when an apply did not finish, as `instance-claim.database.refused`. Before,
  they answered `instance-claim.unavailable`. After `pg_restore --no-acl` or
  `--no-comments` the step is to restore again without that option.
- `bregctl doctor` reports a database that differs from the active package
  only in definitions or columns as `startup.database.definitions-changed`
  and names `bregctl instance-claim adopt`, and so do `plan` and `apply`.
  Before, `doctor` reported `startup.database.unready` without a next step.
  After an apply that did not finish, that code now names the next step.
- A Proposal attachment slot can now depend on the answers. `requiredWhen` and
  `allowedWhen` take the same conditions as an Action input, and `field` may
  name an input or another slot of the same Proposal. `documentTypes` lists the
  documents a slot accepts, such as a passport or a national ID card. A slot
  also takes a `label` and a `description`, and `required` may be left out for
  an optional slot. BReg checks the conditions at Submit. A missing file answers
  `attachment.required` as before, and a file the answers do not call for
  answers the new `attachment.not-allowed`. The Submit link reports the same
  through `attachment-not-allowed`. An Action that uses none of these keys keeps
  its revision, and its open work carries as before.
- An upload to a slot with `documentTypes` states one of them in the
  `Registry-Document-Type` header. BReg refuses any other upload to that slot
  with `attachment.document-type`, stores the type with the file, shows it to
  the reviewer as the applicant's statement and freezes it in the submission.
  The table `registry_internal.registry_proposal_attachments` now has a
  nullable `document_type` column.
  The Rust, Node.js, Python and TypeScript clients send and read the type.
  Use v0.63.0 clients for a project that declares `documentTypes`. An
  earlier client cannot state one, or open a file that carries one from a review.
- A Proposal Action's metadata now serves `submissionSchema`, a JSON Schema of
  what Submit requires of a complete submission. `bregctl explain` reports the
  served schema for a Record type (`inputSchema`), an immediate Action
  (`inputSchema`) and a Proposal Action (`submissionSchema`), with the authored
  conditions. Its text form now prints the conditions of fields, inputs and
  slots in words, where it printed none before.
- `bregctl explain` lists the Record rules an Action can break and its served
  schema leaves out, as `uncarriedRules` on the Action. A correction, a fixed
  value and a scripted plan have such rules. Each names the field, the input
  that sets it and the reason, so an exported form can say what BReg checks
  when the change is saved. A caller's metadata does not list them.
- `bregctl check` warns with `breg.field-rule.governed-field-not-clearable`
  when an Action can change a field so that another must be empty, and no
  Action empties that other field.
- BREAKING: `bregctl apply` with the package that is already active now exits
  `0` when the database is at the target. Releases before v0.63.0 exited `1`
  with `apply.package.already-active`. A pipeline that read that exit code as
  "nothing changed" must read `change` in the JSON report: `none` for an
  unchanged database, `activate` for a recorded activation. Running `apply`
  again after an interrupted update is therefore safe. An unchanged `apply`
  writes no activation. It reports `activeActivationId` and `activatedAt` from
  the ledger, and a `nextStep`: restart the service unless you know that it was
  restarted after that activation finished. It gives the same answer while
  `package.root` still names the package that the active one replaced, and then
  names the two settings to change first. `--initial` gives it too for the
  package it already activated. Its audit entry says `unchanged` and does not
  complete the entries of an earlier `apply`.
- When a row policy is outdated and this release built the active package,
  `bregctl apply` with that package installs the computed row policies in one
  activation. `bregctl plan` announces it, both reports name the policies in
  `repairedRowPolicies`, and `--unattended` accepts it. Restart `breg` after
  it: running servers answer `503` until then. An activation that gives back a
  runtime grant or changes the roles names the policies it installs too, and
  still needs a person. Proposals, hook
  deliveries and Record timers stay as they are, and open import runs that
  patch Records are blocked as by every activation.
- The request entry of `bregctl history erase --apply` names what to erase
  again after a restore: `recordType`, `recordReference`,
  `eraseThroughRevision` and the slots in `eraseFiles`. The reference is the
  keyed one that other entries of the same activation use for the Record. The
  schema stays `breg-history-erasure-audit/v4`.
- BReg can start without the work it does on its own, for use after a restore.
  No hook is delivered, no Record timer runs, no review is sent, collected or
  applied, no automatic Proposal is applied, no attachment is checked, no
  external source is refreshed, and nothing is erased except expired audit
  files until the next ordinary start. Requests run, with the calls
  that answer them. Deadlines keep running: the next ordinary start runs the
  timers and erases the data that are due by then. A hook whose payload expired
  meanwhile is never sent, and a review submission past the `recoveryDays` of
  its authority fails. The option for operators is
  `registry-compact --restore-hold breg`. Rust callers use
  `StartupInputs::without_sending` or `PreparedServer::without_sending`. The
  gauge `breg_sending_held` is `1` for a process started this way, and a
  warning at the start names the work that waits. The audit journal does not
  record it.
- BREAKING: `bregctl plan` reports `appliesUnattended: false` when the active
  package and the candidate come from different releases and a packaged file
  differs. Each such file is one `breg.unattended.package-file-changed` reason
  that names it. In a developer rehearsal, a rebuild of the same source with
  the same files still applies unattended. Changing the source and the release
  in one step needs a person. A pipeline can rehearse the rebuild and the
  change separately. A candidate built by a different release of `bregctl`
  needs a person too, as `breg.unattended.built-by-another-release`.
- `bregctl apply --unattended` is for a pipeline. It computes the answer of
  `plan` again, and refuses with every reason and changes nothing when the
  package needs a person. It requires `--operator-reference`, which names the
  job for the audit journal, and `--expected-digest`, which names the package
  that the pipeline means. Without one of them it exits `2` before it opens a
  file or the database. When the database changes between the answer and the
  activation, for example because a runtime grant is taken away, it refuses
  with `apply.plan.outdated` and starts no activation. A lost runtime grant, a
  changed catalog, or an instance claim that names another database is a reason
  for a person too when the package is a successor of the active one. After a
  lost grant, first run `bregctl apply` with the active package and the release
  that built it to restore the grant. When another release built the active
  package and this one the successor, `plan` and `apply` refuse the successor
  over a lost grant or a changed catalog before the activation begins, with
  `apply.database.catalog-refused`, or with
  `apply.package.fingerprint-mismatch` when only the schema fingerprint
  differs. Without the option, `apply` works as before. Add the three options
  to a pipeline that runs `apply` after it reads `appliesUnattended`, and give
  the job the digest by another way than the package folder.
- `bregctl plan` reports a system apply grant that changed while its Action
  did not, as `breg.unattended.system-grant-changed`, and names what a person
  does before the apply.
- When it starts, `breg` compares every installed Record table policy that the
  compiler generates with the one this release computes for the active package.
  If one differs, it does not start and names the policy. The check covers the
  Record table policies that the compiler generates, and no others.
  `bregctl plan` reports the same, and `bregctl doctor` reports it as
  `startup.database.row-policies-outdated`. The check writes nothing. If another
  release built the active package, that release still serves the database.
  A developer rehearsal across releases requires a successor package and its
  activation. If this release built the active package, apply it again.
- `bregctl` operator commands that cannot open the active package, such as
  `proposal-retention` and `instance-claim`, now direct to `bregctl doctor`.
- `bregctl apply` with the active package finishes an activation of that
  package that stopped part way, under its own activation id. When the runtime
  role held its grants again, v0.62.0 refused with
  `apply.package.already-active` and the database stayed in maintenance.
- `bregctl apply` with the active package checks that this release serves the
  package from the database. If it does not, `apply` refuses with
  `apply.package.not-servable`, names what differs and the next step, and
  changes nothing. `bregctl plan` reports the same finding. The check covers
  maintenance, the instance claim, the attributes of the runtime role, the
  managed catalog and the row policies. The refusal names everything it found.
- `bregctl apply` still gives a lost runtime grant back in a recorded
  activation. When the managed catalog differs too, it now refuses before that
  activation begins, so running servers keep answering. `plan` names what else
  keeps `breg` from starting, and `apply` reports what is left as `finding`.
  Other database roles start a recorded activation as before, which checks the
  catalog itself and stops in maintenance if the catalog differs. When a field
  encryption or history schemas table is missing, it refuses before it begins.
- Each activation records, per Action and access profile, the earlier register
  revisions under which a prepared call means the same as under the active
  one. The record is the table `registry_internal.registry_action_continuations`.
  The first activation of a package that this release built creates it. A role
  change and a repair of row policies activate the same package again and keep
  the record.
  - If a nightly build of v0.63.0 from before this change built a package, build
    it again too. The package names v0.63.0 but was sealed without the table, so
    its activation stops in maintenance.
  - If the table is lost, BReg does not start. `bregctl doctor` names it and
    says how to go on.
- `GET /v1/registry` lists these earlier revisions as `continuesFrom` of an
  Action, newest first, for the selected access profile. Each entry names the
  `registryRevision` and the `revision` the Action had there. A register
  without such revisions omits the member. While BReg cannot read the record it
  answers `503 service.unavailable`. The Rust client exposes the list on the
  selected Action. In the package compatibility test, the first v0.63.0
  package lists the revision that v0.62.0 served for each Action whose
  rules stay the same.
- An open submitted Proposal goes on when a package adds an optional field that
  has no condition, that BReg does not fill and that no rule of a Record type
  reads. Before, it was blocked as `shape-changed`, and the requester had to
  submit again. An approval already given stays valid, and the reviewer is not
  told about the field. The package must leave the grants on the Action as they
  are, and for the profiles that hold one the other rules around its Record
  types. Otherwise the Proposal is blocked as before.
  - `bregctl plan` counts these Proposals under `continues`, and these
    Proposals are no longer a reason for `apply --unattended` to ask for a
    person.
  - Fill the field after the waiting changes of a Record are applied. A value
    moves the Record, and its Proposal then has to be submitted again.
  - A Proposal that an earlier activation blocked stays blocked.
- The Rust client recovers a prepared command also under a register that lists
  the saved one, with the separate call `recover_continued_action`. Everything
  but the two revisions still has to match exactly. `recover_action` stays
  strict, and so do the Node and Python clients and the Adapter hosts.
  `lookup_action_receipt` sends no write and accepts a listed register too.
- `bregctl plan` names what a package changes for open work without stopping it.
  `newHookReceivers` lists each hook that sends a receiver something new, with
  the added fields and their classification, and for a hook on reads the access
  profiles whose reads it newly reports (`readBy`). `changedRulesAroundActions`
  lists the Actions that stay the same while their grant or a rule around them
  changes, such as the time zone or a row boundary. Both are left out when
  there is nothing to name, and neither changes `appliesUnattended`.
- A hook with `trigger: read` can have a receiver. `bregctl check` ended with
  `bregctl.internal-error` for such a hook with a handler in every release that
  has this trigger, and a production package refuses a hook without one, so
  nobody could use it. The alert names who read which Record, the purpose and
  the reason. It therefore always counts as `restricted`, and its destination
  needs `classificationCeiling: restricted`. Only `type: url` is allowed, and
  no `principal`.
- BReg names the destination, the hook and both levels when a hook sends data
  above the `classificationCeiling` of its destination.
- A repeated Action call or Proposal Start with the same `Idempotency-Key` gets
  its first answer also after an activation that only added an optional field
  nothing reads. The same holds for `lookupReceipt`. BReg answered
  `409 idempotency.key-reused` before, which left a caller whose answer was
  lost without a way to learn it. Every other difference still answers `409`,
  and a receipt past its horizon still answers `410 idempotency.expired`.
- Fixed: `bregctl apply` of a successor gives back `USAGE` on the schema
  `registry_internal`, and `SELECT` on its tables `registry_state`,
  `registry_field_encryption_keys`, `registry_field_encryption_flips` and
  `registry_history_schemas`, when the runtime role lost one of them. Since
  v0.42.0, such a loss stopped the activation in maintenance: an operator saw
  `apply.migration.failed`, running servers answered `503`, and the same
  `apply` failed again until somebody gave the grant back by hand. Run the same
  `apply` again to finish a database that is stopped this way. When this release
  built the successor and another one the active package, `apply` refuses before
  the activation begins instead, as described above. If this release refuses the
  package of a stopped activation, give the grant back by hand as the owner, and
  run the same `apply` with the release that built the package. When one of
  these four tables is missing, the activation still stops.
- Fixed: `bregctl plan` names one of these lost grants also for a successor that
  another release built, as a reason for a person. It does not compare any other
  grant for such a successor, and none when it resumes a stopped activation.
- Fixed: `bregctl plan` reports a missing `registry_field_encryption_keys`,
  `registry_field_encryption_flips` or `registry_history_schemas` table as a
  changed catalog, and `bregctl apply` with the active package refuses before
  the activation begins. Both took the missing table for a lost runtime grant.
  With separate database roles, startup and `bregctl doctor` did so too, and now
  report a changed catalog.
- BREAKING: BReg v0.63.0 does not start on a package that v0.62.0 or an earlier
  release built. `plan` and `apply` refuse such a package with
  `apply.package.build-mismatch` and change nothing, even for a package
  awaiting activation.
  - For a fresh installation, build the initial package from source with
    v0.63.0 `bregctl`. Do not use a previous installation's baseline or data.
  - In a developer rehearsal only, `bregctl test` and `bregctl package` take
    the test database's active package as `--baseline-package`. After
    `bregctl plan`, `bregctl apply` activates the rebuilt successor before
    `breg` starts. The test database, Records and open Proposals stay.
- BREAKING: a malformed or repeated `Idempotency-Key` header answers
  `400 idempotency.key-invalid` with `fieldPath: Idempotency-Key`, instead of
  `400 request.invalid`. A missing key still answers `400 request.invalid`.
  - What to change: callers that branch on the code of this refusal add
    `idempotency.key-invalid`.
- An `Idempotency-Key` may contain `,` and `;`. Every visible ASCII byte
  (`0x21` to `0x7E`) counts, up to 256 bytes. The Rust, Node.js and Python
  clients accept the same keys.
- The OpenAPI document also declares: the `include=actions` and `actions` query
  parameters with their `actions` and `actionsChecked` members, on Get and List
  routes whose access profiles can see an Action; the `Registry-Access-Reason`
  header on Action and Proposal routes that read it;
  `410 proposal.evaluation-contract-retired` on Proposal Apply;
  `403 write.outside-boundary` on an immediate Action that patches a field of a
  row boundary; and the format `int64` of `observedRevision` in every
  availability answer.
- The authoring schemas describe `commitGuards.targets[].when` without an internal
  reference.
- BREAKING: an immediate Action and the Apply of a Proposal check the row
  boundary, the memberships and the disclosure conditions of the rows they
  write before the guards, and answer `403 write.outside-boundary`. When both
  such a check and a guard refused, some of these answered for the guard before,
  with `412 action.guard-failed` or `412 precondition.failed`. A row that needs
  Evidence, the Record of another effect, or a value allocated at Apply, or that
  a concurrent change moves out of reach after this check, is checked after the
  guards and answers `412 precondition.failed`. A repeat after such a move
  answers `403`.
  - What to change: callers that treat a `412` as a reason to read again and
    repeat must treat this `403` as final for the values they sent.
- Fixed: a change that a hook proposes and that is outside what its principal may
  write is refused once with `hook.proposal.mutation-refused`. BReg delivered it
  again before.
- A usage error of `bregctl` about a number out of range gives the accepted
  range, for example `must be in 1..=1000`, without the number. An argument
  after `--` is not named, because it is a value.
- `bregctl init` also writes an `AGENTS.md`, for a plain project, a template and
  a derived one. It tells an AI coding tool how to find the documentation of the
  installed version. `check`, `package` and the registry revision do not read
  it, so you can edit or delete it. A project you already have gets no file.
- `bregctl init` links to the steps that add the new project to a service when a
  `service.yaml` already exists in the parent directory or in the directory
  given.
- Fixed: "today" follows the current clocks. BReg contained the time zone data
  of March 2025 and now contains IANA 2026f. The hour before or after midnight
  could give the wrong date in Morocco and Western Sahara since
  20 September 2026, in British Columbia, Alberta, the Northwest Territories,
  Manitoba and Cuba since 1 November 2026, and for one hour on each day that
  the clocks change in Moldova.
  Run one release on all replicas.

## 0.62.0

- When Casework refuses a review request because it does not know or cannot
  read one of its members, as an earlier Casework does, BReg names the cause.
  It records `remote-outdated` instead of `remote-uncertain`, and a warning
  tells the operator to check that Casework is not older than BReg. BReg keeps
  waiting as before: it sends the same request again every 5 seconds, until
  the `recoveryDays` of the review authority are over. The review goes through
  once Casework is upgraded, and nobody submits again.
- `POST /v1/actions/{action}/availability` and `GET
  /v1/records/{type}/{id}?include=actions` answer again for an access profile
  whose Action has other target `rowBoundaries` than its own Record read. They
  answered `503 source.unavailable` in v0.61.0. The check opens the Record with
  the boundaries of the Record read and tests the Action's target boundaries
  beside them, so a Record the profile may not read stays concealed as `404`
  even where the Action reaches it. For such a profile, a failed commit guard
  whose fields it can read answers `412 action.guard-failed` with its reason and
  label at Invoke and at Proposal Submit and Apply, where v0.61.0 gave the
  generic `412 precondition.failed`. A Record that the profile may not read keeps the
  generic answer.
- A Proposal Submit that a `requiredWhen` or `allowedWhen` rule refuses names
  the rule and its field only when the access profile reads every field that
  such a rule of the Record type uses. For an existing Record, the profile's own
  Record read must also return that Record, unchanged and with none of these
  fields withheld, and the profile must read the fields that the row boundaries
  of the Proposal target test. Otherwise the answer is the same
  `422 field.rule-failed` without `rule` and `constraint`, and with `fieldPath`
  only for an Action input that the plan writes to the field. `bregctl test`
  accepts both answers for a Proposal that changes an existing Record.

## 0.61.0

- BREAKING: PostgreSQL row policies on Record tables now name one derived
  `NOLOGIN` role per access profile and operation kind, and the runtime login
  alone reads no governed row. `bregctl plan`, `bregctl apply` and `breg`
  refuse a database that lacks those roles, and the migration role cannot
  create them. Follow
  [Create the policy roles](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#create-the-policy-roles)
  in this order:
  1. Provision. On the schema-test database run `bregctl provision PROJECT
     --baseline-package ACTIVE_PACKAGE` before `bregctl test`. On the live
     database run `bregctl provision --package SUCCESSOR_PACKAGE`. Both take
     `--runtime-config` and `--admin-url-file`. The running release keeps
     serving. If you skip this, `bregctl plan` and `bregctl apply` answer
     `apply.database.prerequisite-missing` and change nothing.
  2. Activate with downtime, not as a rolling update. Pause callers, stop every
     `breg` of the previous release, take a backup, then run `bregctl plan` and
     `bregctl apply` from this release with the runtime file still on the
     active package. If the plan blocks open work, use the `apply` command it
     prints, which ends in `--accept-blocked <count>`. Start only this release
     afterwards.
  3. Verify. Point the runtime file at the successor, run `bregctl verify`,
     start `breg`, then check `GET /ready`, `bregctl status`, a Record read and
     the open Proposals before reopening traffic. Review the SQL `provision`
     prints to drop the roles of retired profiles, and run it in the registry
     database only after that.
  4. Roll back only by restoring the backup from step 2 with the previous
     release's binary and package. Never start v0.60.x or earlier against the
     activated database: it does not read the recorded `policy_layout`.
- BREAKING: `bregctl provision` without `--package` or a project directory
  creates no policy roles. Add `--package PACKAGE` to scripts that provision a
  live database, and the project directory to scripts that provision a
  schema-test database.
- BREAKING: where `bregctl` may not create roles, such as a managed database
  under another team, a database administrator must create the policy roles
  before `bregctl plan`. Print their statements with `bregctl provision
  --package PACKAGE --print-sql --format json`, select the steps whose name
  starts with `role.policy`, and run them in the registry database.
- BREAKING: in a project that stores polygons or grants `bbox`, each policy
  role needs `USAGE` on the schema `registry_spatial_ext`. The
  `role.policy-postgis` step grants it and needs the owner of that schema,
  normally the superuser who installed PostGIS. `bregctl plan`,
  `bregctl apply` and `breg` refuse a role without the grant.
- `bregctl plan` and `bregctl apply` name the policy role they refuse and what
  is wrong with it: missing, not granted to the runtime login, another
  membership, other attributes, a session default, or no `USAGE` on
  `registry_spatial_ext`.
- BREAKING: an upgrade from v0.60.x rebuilds the read views in
  `registry_source` and `registry_derived`. PostgreSQL refuses that while your
  own view, function or rule in another schema depends on them. `bregctl plan`
  and `bregctl apply` name such objects with `apply.database.dependent-objects`
  before anything changes, for every object an activation drops. Drop them,
  apply, then create them again. BReg never drops them. A registry that an
  earlier apply left in maintenance stays there until an apply succeeds.
  With a reviewed migration, `apply` commits each new table, column or index
  in a step of its own, and at the latest drops the read views in one. If it
  stops after it has committed its first step, v0.60.x cannot start again.
  Correct the data with SQL and run the same `apply` again, or restore the
  backup. Statistics alone need no reviewed migration. `bregctl test` answers
  `migration.review.required` when a package needs one. Don't add one
  otherwise, because it can cost the way back. The
  [upgrade guide](https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#stop-services-and-activate-the-successor)
  says how to find such data first. `bregctl migration reconcile` now names
  both ways when it answers `unresolvable` for this reason.
- Changed: BReg checks row boundaries and `withhold: record` disclosure
  conditions again before a stored write answer is returned, for a direct
  Record write and for `:batch`. It answers `412 precondition.failed` for a
  Record that is no longer inside them or that a condition now hides, as it
  already did for a membership that ended.
- Changed: `breg` and `bregctl doctor` name the PostGIS or `bbox` role
  prerequisite that keeps a registry from starting. They answered only that
  the database is not ready for the package.
- BREAKING: `deploy/prepare_local.py`, the reference single-server setup, now
  requires `policy-roles.json` beside the package, for an install, an upgrade
  and a restore. [`deploy/README.md`](../../deploy/README.md#prepare-and-start-breg)
  has the command that makes it.
- Added: `bregctl provision PROJECT --baseline-package PACKAGE` plans the
  policy roles, and PostGIS when needed, of the baseline as well as the
  project, so a new test server can rehearse a successor that removes a
  profile. `bregctl test` names a missing baseline role as
  `migration.rehearsal.baseline-roles-missing`.
- Action for every registry with hook destinations: your runtime file states
  `deliveryCeilings.maximumAttempts` from 1 to 5 and keeps it, so the longer
  retries below start only when you remove it:
  1. Pause callers. Let the events of every hook that answers with a change
     finish, and repair its receiver first if it is down. BReg refuses an
     answer that arrives after the activation, also after a replay, and
     somebody must then make that change again.
  2. Take a backup and activate the package built with this release. Leave the
     runtime file as it is, because the earlier release needs the number if
     you have to go back.
  3. In one edit, name the new package and remove the number. Restart BReg.
  4. Run `bregctl doctor`, then let callers return. It warns with
     `hooks.retries.earlier-limit` as long as a destination keeps its number.

  A receiver of events can then be away for a long weekend. BReg tries an event
  for a hook destination up to 100 times over 88 hours, with waits that double
  from 1 second to 1 hour. It stopped after 5 attempts and 15 seconds.
  `maximumAttempts` is optional, accepts 1 to 100 instead of 1 to 5, and
  defaults to 100. Hooks that run inside the registry keep 5 attempts.
  Deliveries that already wait keep their old limit and schedule, also after a
  replay. Replay the dead letters of a receiver that only receives events once
  it is repaired.
  Alert on deliveries that stay `pending`, since a dead letter now comes after
  88 hours. `bregctl hook list` shows why the last attempt of a waiting
  or expired delivery failed (`lastFailureReason`), also for a refusal that no
  retry can repair. `bregctl doctor` warns with
  `hooks.retention.shorter-than-retries` when an event body would expire before
  the last attempt. Keep `retention.hookPayloadRetentionDays` at 7: 4 days
  cover the retries only and leave no time for a replay.
  A receiver must recognise a repeated `webhook-id` for as long as that
  retention, not for 88 hours, because a replay keeps the ID. An event that
  waits longer than its body is kept becomes `expired`, not dead-lettered, and
  cannot be replayed. Many events behind a receiver that does not answer get
  fewer attempts, so alert on new `expired` deliveries too.
- A receiver that does not answer no longer delays events for other
  receivers, nor hooks that run inside the registry. BReg sends to each hook
  destination from its own loop, so a receiver behind two destinations can get
  events from both at the same time. Hooks inside the registry have one loop,
  and events of hooks the package no longer declares have another. All loops
  together use at most two database connections. The start log states the
  number of loops.
- Fixed: `bregctl test` answered `service.unavailable` to every journey step
  that saves a Record of a type with a timer. A running registry was never
  affected.
- Changed: `GET /v1/registry` serves each operation's `fields` in the order
  the project declares them, with derived fields after them by id. They were
  sorted by id, so an application that follows the served order put fields in
  alphabetical order. `readableFields`, `createWritableFields` and
  `patchWritableFields` are sets and stay sorted by id. The MCP gateway's
  `get_my_details` tool follows the same order.
- `bregctl check`, `bregctl test` and `bregctl package` now state the cause of
  each refused step in `tests/journeys.yaml`, point at the member to edit and
  say how to correct it. They answered `the fixture logical reference was
  refused` or `the fixture authority reference was refused` before. The
  diagnostic code names the mistake, such as
  `breg.journeys.operation-not-granted` or `breg.journeys.input-unknown`, and
  the message lists the names the project declares. A member that belongs to
  the `dev-journeys.yaml` format of `rstack dev` gets a sentence saying where
  this format holds it. `bregctl test` and `bregctl package` report these
  mistakes under the same codes as `bregctl check`, where they answered
  `test.journeys.refused` and `package.test-receipt.refused`. The accepted
  journeys do not change.

- A Proposal resubmitted for review now names, in its review request, the
  inputs whose values changed since the latest version the same review
  authority accepted for the same policy (`changedInputs`, names only). It
  also sends the submission digest that version was accepted under
  (`comparedSubmissionDigest`), so the authority can check that it holds the
  same version. Casework can then keep earlier stages' approvals when only
  inputs in the policy's `correctable` list changed. List the Action's input IDs there.
  BReg names changed inputs only when the plan is declarative and nothing else
  in the reviewed effect moved: the targets and their base revisions, the
  values each change replaces, attachments, the Action's contract, bindings
  and policies. Otherwise the request leaves both members out and the
  review starts again at its first stage. A Rhai planner, which may read the
  date or other Records, never names changes. Nor does a resubmission when the
  authority accepted no earlier version, a version's detail was erased or can
  no longer be read, more than 32 versions followed the one it accepted, or
  more than 256 names changed. A changed reference input is named like any
  other, unless it selects the Record the Action updates or checks. An Action
  that creates a Record names changes too: the new Record identifier each
  Submit reserves does not count as a change. Identifiers BReg generates at Submit do count, so set
  `execution.proposal.allocateIdentifiers: apply` on an Action whose
  corrections should keep earlier approvals. Upgrade Casework first and start
  it while BReg is stopped: an earlier Casework refuses a review request that
  names changed inputs or the compared submission.

- `bregctl plan` and `bregctl apply` report `apply.hooks.retained-bindings`
  when a package or its runtime configuration changes or removes a hook or
  destination that retained deliveries still need. Before, they reported
  `apply.migration.failed`. BReg refuses the same packages as before, and
  nothing is changed.
- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted). Startup and `bregctl doctor` name
  the setting to add. A value below the former default of `90` deletes older
  sealed files at the first start.

- BREAKING: Omitting `authentication.oidc.issuers.<id>.assertionIssuers` now
  refuses exchanged access tokens carrying `registry_assertion_issuer` instead
  of accepting any authority. List each exchange client and its permitted
  assertion authorities under `assertionIssuers`. `bregctl generate
  identity-facts` now accepts runtime files that declare `assertionIssuers`.

- BREAKING: `breg-mcp` now refuses access tokens carrying
  `registry_assertion_issuer`. It has no `assertionIssuers` setting, so a chat
  host must present a token the issuer grants directly, without a token
  exchange. Tokens without the claim are unaffected.

- Set `execution.proposal.allocateIdentifiers: apply` to issue generated
  identifiers when a Proposal creates its Records. The default remains
  `submit`. Changing the timing requires resubmission and any required
  review for all open submissions on the Action.

- A hook delivery captured for a destination this deployment no longer has is
  blocked instead of spending its attempts and becoming a dead letter. It stays
  pending and is sent nowhere. Activation still refuses while such a delivery
  is retained.

- BREAKING: `blockedReason` names every block of an open Proposal, not only
  `package-changed`, and its schema accepts any kebab-case code of at most 64
  characters. Treat a reason you do not know as blocked, never as a decision.
  `turn` still says who acts next. Stop Coordinator and pause the callers, then
  upgrade the BReg clients together with BReg. Earlier clients refuse a
  Proposal whose reason they do not know, and the new ones refuse the Action
  availability answers of an earlier BReg.
- A review authority that closes a Review BReg did not withdraw, as
  `cancelled` or `superseded`, now blocks the Proposal with `review-ended` and
  sends one `proposal.blocked` event with authority kind `review`. The
  requester Revises and Submits again, or Cancels. Before, the Proposal kept
  waiting and nobody was told.
- A Proposal keeps the time of its first Submit through Revise and Rebase. Get
  and List serve it as `firstSubmittedAt`, and the review request carries it,
  so a corrected application can keep its place in the review queue. The
  upgrade fills it for Proposals submitted before. Upgrade
  Casework, or your own review provider, before BReg: an earlier one refuses a
  request with a member it does not know.
- An activation that changes no rule leaves open work alone:
  - An exact retry returns the held answer. BReg compares the contract of the
    Record type or Action, not the package. Today's grants, fields,
    memberships and party still decide whether the caller may see it. A
    changed contract still answers `409 idempotency.key-reused`. A receipt
    from an earlier release is refused after the upgrade, as v0.60.0 refused
    receipts of Record writes and Actions after any activation. Settle
    requests with an unknown answer before the upgrade, or look up the Record
    before you use a new key. A field rule on an Action input that reads
    today's date refuses new requests only, not the retry of an Action that took
    effect. Another body under a used key
    answers `409 idempotency.key-reused` also where a field rule refuses it,
    which could answer `422 field.rule-failed`. An Action request that a
    field rule or a pattern refuses now leaves an attempt and its refusal in
    the audit journal.
  - An import run and an import authority go on when no rule they use changed.
    When one did, the activation blocks the run and records it in the audit
    trail at once, and `ingestion.run-blocked` names the reason. Every
    activation blocks an open run that patches Records, because each `ETag` in
    its file belongs to the activation that returned it. Runs and
    authorities opened with an earlier release stop at the first activation of
    another package. A restored copy still admits no import until an operator
    opens one.
  - An unfinished `local` hook delivery goes on when the new package keeps its
    program and principal, and gives that principal no new or changed
    permission or Action. Otherwise activation waits for it, as before.
- BREAKING: `bregctl apply` blocks open work only when you accept it. `plan`
  counts the Proposals and import runs the package blocks and prints the
  command, which ends in `--accept-blocked <count>`. The default is 0. An apply
  that finds more refuses with `apply.open-work.blocked` and changes nothing.
  In the reports, `openProposals` gives `continues`, `oldestBlockedAt`,
  `additionalFormsChanged` and `mayBeBlocked`, the Proposals on Records a
  migration of the package can move. The count to accept
  includes those, so it is an upper bound. `openImportRuns` is new.
  A plan that blocks an import run no longer applies unattended
  (`breg.unattended.open-import-runs-affected`). An edit of the target Record
  since Submit is never part of the count. The apply report adds
  `blockedOpenWork`, what the activation did block by reason, and the audit
  entry of the activation records it with the accepted count. `rstack dev start`
  accepts the blocks of your development data and prints how many and why.
- When no access profile can start an Action, a blocked Proposal on it no longer
  names Rebase. Its recovery is `cancel`, or `revise` where Revise still lifts
  the block. Update BReg clients together with BReg: earlier clients refuse
  `package-changed` with `cancel`. In the reports, `openProposals` adds
  `closedToNewWork`, which says that a blocked Proposal on the Action can only be
  cancelled until you grant Start again.
- The metric `breg_ingestion_runs` counts an open run from an earlier package
  as open, because it goes on.
- BReg starts while deliveries wait for a changed or removed hook destination.
  It holds them, logs `hook.deliveries.destination_blocked`, and serves
  everything else. `bregctl doctor` names the destination
  (`hook-delivery.blocked`) and `hook list` serves `blockedReason`. A new
  `deliveryCeilings` value alone holds nothing. The refusal
  `apply.hooks.retained-bindings` of `plan` and `apply` names the destination
  and counts its deliveries. Retained `local` work without its program still refuses startup.
- When Evidence moves to another configuration revision, an approved Proposal
  waits as `evidence-not-accepted`, staff act next, and one `proposal.blocked`
  event is sent. This now covers manual Apply too. The approval stands.
  Activate a package that names the new revision with `openWork: continue`, and
  BReg applies the Proposal under it, or your official applies it again.
  A package that no longer names the capability, asks something else, or no
  longer answers an output the rule reads, blocks the submission instead.
  `bregctl proposal-retention list` shows it as
  `blockedDetail: evidence-changed`.
- Activation blocks a submission whose guards this release no longer checks as
  they were checked at Submit. That is every submission from v0.60.x or
  earlier. `bregctl proposal-retention list` shows it as
  `blockedDetail: evaluation-contract-retired`.
- `bregctl review-recovery cancel-proposal` also cancels a draft or an
  unblocked submission once no access profile can start its Action, so an
  abandoned draft no longer keeps you from removing the Action. It needs an
  operator reference, is audited, and never applies or approves anything.
- A Proposal Action without a Start grant compiles, so you can close it to new
  work while its open Proposals go on. `bregctl check` reports the finding
  `breg.proposal.start-grant-missing`. An immediate Action still needs an
  Invoke grant.

- BREAKING: configuration conditions share one predicate grammar. Rewrite each
  old form, then run `bregctl check <project>` and `bregctl test <project>
  --runtime-config <file> --credentials <file> --output <file>`.
  - In Action `requires` and `commitGuards.targets`, move `equals`, `isNull`,
    `atLeast` and `atMost` with their `field` under `when`. Write
    `equalsFromInput`, `atLeastFromInput` and `atMostFromInput` as
    `equals`, `atLeast` and `atMost` with `{input: <id>}`. Write
    `currentDate: on-or-after` as `atLeast: {today: {}}` and `on-or-before` as
    `atMost: {today: {}}`, with `currentDateOffsetDays` or
    `currentDateOffsetMonths` as `offsetDays` or `offsetMonths` inside `today`.
    Combine several conditions under `allOf`.
  - In Evidence commit guards, replace `requires` with `when` over `output`.
  - In timers, drop `type: fields` and write the `equals` map as a predicate.
  - In unique constraints, write the `when` list as one predicate and replace
    `active-lifecycle` with `activeOnly: true`.
  - In disclosure conditions, write the `when` list as one predicate.
  - In Record hooks, drop `type: fields` and write `beforeEquals`,
    `beforeIsNull`, `afterEquals` and `afterIsNull` as `before` and `after`
    predicates.
  - In statistical datasets, write the `population` filter string as a
    predicate. A predicate has no `startswith` or `contains`: list the codes
    with `in`.

  ```yaml
  # Before
  requires:
    - input: operator
      field: status
      equals: active
    - input: operator
      field: jurisdiction
      equalsFromInput: jurisdiction
  ```

  ```yaml
  # After
  requires:
    - input: operator
      when:
        allOf:
          - field: status
            equals: active
          - field: jurisdiction
            equals: { input: jurisdiction }
  ```

  Leave the active v0.60.x package as it is: `bregctl` reads the old forms
  in it. A rewritten condition with the same meaning is not a change in
  `bregctl diff`, and a unique constraint without an `id` keeps its index.

- BREAKING: API answers changed. Update callers, then repeat your `bregctl
  test` journeys, expecting the new answers.
  - A `compare`, `int-range`, `vocabulary` or stored `pattern` violation
    answers `422 field.rule-failed` with `rule` and a nested `constraint`, not
    `409 mutation.conflict` with flat members. Read `rule` instead of
    `constraintKind`. Read `recordType`, `constraintId`, `field`, `left` and
    `right` inside `constraint`, and `constraint.field` instead of `fieldId`.
    An Action or a Proposal Apply
    answers a stored `compare`, `int-range` or `vocabulary` violation with the
    code alone. A timer Action refused this way records `declared-refusal`,
    not `effect-conflict`.
  - Action availability answers require `checked` and `notChecked`, add
    reasons, and drop `guardReason`, `guardLabel` and `recovery`. Read `code`
    and `label` instead. `available` is `null` with `dry-run`, not `true`,
    when the Action also guards a value of a Record in another input.
  - `$filter` `ne` and `not (...)` also match Records where the field is
    empty. Add `and <field> ne null` for each field they name to keep the old
    result.
  - A statistical `population` rewritten from `ne` or `not` counts those
    Records too. Combine it with `{field: <field>, isNull: false}` under
    `allOf` to keep the old counts.
- BREAKING: a Proposal submitted before the upgrade cannot be applied and
  answers `410 proposal.evaluation-contract-retired`. Apply or cancel every
  submitted Proposal before you upgrade. After you pause callers, confirm
  with the v0.60.x `bregctl proposal-retention list` that no entry has
  `current: true` and `proposalState: submitted`. Activation blocks one that
  is left, once you accept the count. It stays readable, and its owner can
  rebase or cancel it.
- BREAKING: `commitGuards` in `bregctl explain actions` and `explain
  proposals` carries the condition on each target as one `when` predicate,
  with the types of its fields in `fieldTypes`. The members `field`, `equals`,
  `equalsInput`, `atLeast`, `atMost`, `atLeastInput`, `atMostInput`,
  `currentDate`, `currentDateOffsetDays` and `currentDateOffsetMonths` are
  gone. The report `apiVersion` stays the same, so update strict readers.
- `bregctl test` accepts a correct `422 field.rule-failed` answer from a
  `requiredWhen` or `allowedWhen` rule, on a Record write, an Action input
  and a Proposal Submit, and from a stored `pattern` on every write. A journey
  can also expect `409 hierarchy.too-deep` on a Create.
- `bregctl migration draft` covers a changed membership boundary and an added,
  changed or removed `hierarchy`. A reviewed migration of these needs no
  authored SQL, because BReg generates it. Before, a package that changed
  such a boundary and an Action together had no draft.
- `bregctl apply` refuses a new or changed `hierarchy` whose stored Records
  form a cycle or a tree that is too deep before maintenance starts, also when
  the package carries a review without steps. The active package keeps serving.
- A List with `include=actions` and `Registry-Acting-For` answers
  `outside-boundary` for an Action that cannot be narrowed to that party, as
  reading one Record already does.
- The generated OpenAPI document lists `422 field.rule-failed` and the
  `hierarchy.*` conflicts on every write that can answer them, including
  Actions with a handler and Proposal Submit and Apply.
- Fixed: the published schema of `bregctl explain access` accepts
  `hierarchies`, and `withinHierarchy` and `fields` on a membership boundary.

- BREAKING: BReg no longer accepts WebAssembly Action Plans, Record or
  Proposal hooks, `.wasm` assets or `wasmExecution`. The handler SDK and the
  proposed 1.0 WASM compatibility guarantee are retired. Before upgrading,
  [replace WASM handlers](../../docs/site/src/content/docs/configure/breg-wasm-action-handlers.mdx)
  and activate a successor without WASM using the previous release's tools.

- Proposal retention lists, erasure previews and external attachment cleanup
  share the registry lock with Record requests. An upload of the same file
  still waits for deletion. Erasing Proposal detail still requires the
  exclusive lock.
- The review worker returns its database connection before fetching a token
  or calling a review authority. Record reads can use the connection while
  the worker waits. A late result cannot replace another worker's claim.
- BREAKING: a project no longer compiles when a consent-gated and an ungated
  reading profile of one Record type admit the same client
  (`breg.consent.require-shared-client`), because that client chooses whether
  consent applies. It was a `breg.access.consent-ungated-client` warning. Such
  a project cannot be checked, packaged or activated, and a v0.61.0 runtime
  refuses to load a package built from it, so give the ungated profile its own
  client in `requesterClients` before you build the v0.61.0 successor. An
  ungated reader that admits any client stays a
  `breg.access.consent-ungated-client` warning, and `reference`-only grants
  stay excluded. Fixes #3425.
- Fixed: a list or count by a caller held to a row boundary scanned the whole
  Record type table, so its time grew with the table rather than with the
  caller's rows. The compiler indexes the boundary fields of each profile that
  lists, followed by the record id, and the policies' own boundary comparisons
  read the caller's rows through that index. A page still reads and sorts
  every row the caller may see, so a caller bounded to a large share of the
  table gains less. Row-level security still decides which rows a caller
  reads. An already activated package gets the index when a successor package
  is activated, which `bregctl plan` lists as an `index-added` change with
  lock-or-rewrite risk. A Record type can need several indexes or none.
  Listing profiles share an index for each distinct ordered set of boundary
  fields. The compiler skips an identical authored index and boundaries
  served by the primary key. `bregctl apply` builds the indexes before
  activation, while the registry keeps serving. Fixes #3423.
- Added: a dataset entry of `GET /v1/registry` carries `codeLabels` for each
  vocabulary dimension, so a reader who holds only `read-releases` can read the
  label of each code without access to Records. Labels are current
  configuration: they are not part of a stored release and do not change the
  definition digest. Refs #3374.

- Added (`registry-breg-client`, Node.js and Python clients): the statistical
  dimension descriptor carries the code labels. Refs #3374.

- Changed: at most half of `database.pool.maximumConnections` (at least one)
  statistics computations run at once, so live reads, exact reads, publications
  and dry runs cannot take the connections record reads need. A computation over
  the limit answers `503 source.unavailable` with `Retry-After: 1` at once. A
  computation its caller abandons stops its statement and keeps its place until
  the statement has stopped, or for at most four seconds.
  Stored releases and release lists are not limited. Refs #3359.

- Changed: `breg.statistical-dataset.cells-exceeded` now states the cell-count
  arithmetic (measures, up to the five largest dimensions with their code, `_U`,
  and absent-table counts, the product, and the 10,000-cell limit), explains
  that the bound protects both stored document size and small cells, and lists
  the remedies available today. Refs #3359.

- BREAKING: In `registry-breg-client`, `BRegStatisticalDatasetDescriptor` renames
  `unit` to `unit_type`, adds `disclosure`, drops `_T` validation, and adds the
  `list-release-definitions` operation. `BRegStatisticsRead` adds `table`,
  `total_table` (`STATISTICS_TOTAL_TABLE = "_total"`), and `definition_digest`,
  `statistics_releases` accepts optional `definition_digest`,
  `statistics_release_definitions` reads stored release definitions, shorthand
  reads refuse `Csv`, and `statistics.table-not-published` plus the `table` and
  `definitionDigest` locations and new refusal codes are registered. The
  clients require the new metadata members: an earlier client cannot read
  `GET /v1/registry` from this release when it shows the caller a statistical
  dataset, and this client cannot read it from an earlier server, so upgrade
  both together. Refs #3372, #3373, #3374.
- Added (`@registrystack/client`): the TypeScript generator accepts
  `GET /v1/statistics/{dataset}/releases:definitions`. Refs #3373.
- Added: `bregctl statistics publish` names the refusals
  `code-removed-from-list`, `period-served-by-earlier-series`, and
  `code-outside-period-list`, each with its next step, instead of the generic
  release refusal. Refs #3372, #3374.

- BREAKING: In `registry-breg-client-node`, `statisticalDatasetDescriptors`
  exposes `unitType`, `disclosure`, and `list-release-definitions`,
  `StatisticsRead` adds `table` and `definitionDigest`, `STATISTICS_TOTAL_TABLE`
  names `_total`, `statisticsReleases` accepts optional `definitionDigest`,
  `statisticsReleaseDefinitions` lists stored release definitions, and shorthand
  reads refuse `csv`. Refs #3372, #3373, #3374.
- BREAKING: In `registry-breg-client-py`, `statistical_dataset_descriptors`
  exposes `unitType`, `disclosure`, and `list-release-definitions`,
  `StatisticsRead` adds `table` and `definitionDigest`, `STATISTICS_TOTAL_TABLE`
  names `_total`, `statistics_releases` accepts optional `definition_digest`,
  `statistics_release_definitions` lists stored release definitions, and
  shorthand reads refuse `"csv"`. Refs #3372, #3373, #3374.

- BREAKING: Review earlier statistical releases before reopening reads.
  Readers with `read-releases` can list up to 100 dataset definitions
  that have stored releases through
  `GET /v1/statistics/{dataset}/releases:definitions` and pass optional
  `definitionDigest` on the release list, latest release, release version,
  series read, and release items of `POST /v1/statistics:batch-read` to read
  releases stored under earlier definitions, validating cell selections against
  the stored document and assembling earlier series from stored documents alone.
  `firstPeriod` bounds the active definition only. A series read of an earlier
  definition loads stored documents up to 8 MiB and refuses a longer range. A
  release stored under a minimum count below 3 is listed and can be withdrawn,
  and is not served. An earlier release hid the releases of a replaced
  definition and those before a moved `firstPeriod`. Current readers can now
  read those that meet the minimum and remain published. Before reopening reads,
  list `GET /v1/statistics/<dataset>/releases:definitions` and withdraw each
  release that must stay hidden. Refs #3373.

- BREAKING: every statistics document now carries `format`
  (`id.registrystack.org/formats/breg/statistics/v2`), groups cells into
  `tables` without `_T` total rows (the grand total is table `_total`), renames
  `dataset.unit` to `dataset.unitType` in documents and dataset metadata,
  states `disclosure.contributor` on every protected release and in dataset
  metadata, and addresses dry-run `suppressions` by `table` and `cell`.
  Selecting reads and batch reads accept `table`, `dimension.<field>` and
  `text/csv` require `table`, an unknown table answers `404`
  `statistics.table-not-published`, and stored flat documents without `format`
  continue to verify and serve in the tabled form. Refs #3372, #3359, #3374.

- Changed: statistical release correction and dry run now refuse with `422`
  `statistical-dataset.release-refused` and `refusalCode`
  `code-outside-period-list` (instead of `500`
  `statistical-dataset.domain-violation`) when a Record in that period carries a
  code outside the list of the period's first release. Refs #3373.

- BREAKING: a statistical dataset's definition digest no longer hashes dimension
  member codes, so adding a value to a vocabulary keeps the active series and
  each release header records the code lists it used in `code_lists`. The
  digest changes once for every dataset: its `population` now enters it as a
  predicate, and the `contributor` of a `minimum-count-and-rounding` dataset
  enters it too. Releases stored before this change then form an earlier series. A protected dataset under
  `minimum-count-and-rounding` must withdraw any unwithdrawn release of a period
  from an earlier series before publishing that period under the new series.
  Refs #3373.
- Added: statistical release publication and dry run refuse with `422`
  `statistical-dataset.release-refused` under two new refusal codes:
  `code-removed-from-list` when an active vocabulary lacks a code carried by a
  stored release of the series (withdrawn releases included), and
  `period-served-by-earlier-series` when a `minimum-count-and-rounding` dataset
  still has an unwithdrawn release of that period under another definition
  digest. The first release of a period in a series fixes that period's code
  lists for later corrections, including after withdrawal. Refs #3373.
- Added: `bregctl check` reports the finding
  `breg.statistical-dataset.dimension-mutable-stored-field` when a released
  statistical dataset has a stored dimension that a profile or an Action can
  patch. A release reads the current Record, so a late publication or a
  correction of an earlier period would use today's value.
- Added: a derived `vocabulary-code` field can name a project vocabulary
  without repeating its values, so a code list read by a stored field and by
  a derived dimension is declared once.
- BREAKING: a statistical dataset under `minimum-count-and-rounding` must
  declare `disclosure.contributor`. Write `type: each-record` when each Record
  is a different person or organisation, or `type: field` with the reference
  field to that person or organisation, and `minimumCount` then counts the
  distinct contributors of a cell instead of its Records. Only with
  `type: field` does withholding a count or distinct count also withhold
  every total that contains it (`contains-suppressed-count` in a dry run).
  A package sealed by an earlier release still loads as the predecessor
  of an upgrade. Its datasets read as `each-record`, which is what they computed.

- Fixed: a withdrawal reaches every stored statistical release. It answered
  `404` once the dataset's definition had changed, so the release content
  stayed stored until the earlier definition was active again. It also reaches
  a release whose period lies before a moved `firstPeriod`, which answered
  `before-first-period`, a release of a definition with another granularity,
  and a release stored under a minimum count of 2. The same withdrawal request
  sent again answers with its stored outcome.
- BREAKING: Submit checks a draft's stored input again under the active
  Action: input patterns and polygon topology, and the Records its reference
  inputs name, which it recomputes and saves first. An activation could
  change an input's pattern or Record type under a draft, and Submit froze
  what Start would refuse. A Record that is absent or outside the caller's
  Submit grant answers the new problem code
  `409 proposal.start-authority-refused`, which does not say which. Clients
  that match problem codes exhaustively add it. Correct the draft's inputs
  and references before submitting again, or cancel it.
- BREAKING: A direct write that a Record type's `mutationPolicy` sends to a
  Proposal now returns `409 mutation.proposal-required` instead of
  `400 request.invalid`. This covers Create, Patch, Tombstone, Batch items and
  ingestion chunks. The answer says that the change needs a Proposal, and its
  `actions` member lists the Proposal Actions that perform that operation on
  the Record type and that the caller may start. The list is empty when there
  are none. A caller without the write grant gets the same answer as before,
  and the refusal still does not reveal whether the Record exists. An
  ingestion run records the refused attempt as `refused` instead of
  `invalidItem`. In the TypeScript client, `describeError` has its own
  sentence for this refusal, replaceable under
  `availability.proposal-required`.

  To upgrade, pause BReg callers, upgrade and activate BReg, then upgrade the
  Adapter job host and other clients before you resume them. The shipped
  v0.60.x Adapter job does not make such writes. Code that calls the connector
  library directly stops its pass on this 409 instead of refusing the item. If
  your Adapter serves GovStack writes, also replace its `breg-records` pack.
  Change clients and tests that match `request.invalid` for this case.

- Changed: an Action input's `pattern` is part of the Action's revision, so
  an Action that declares one gets another revision from this release. Open
  submitted Proposals carry across that, and drafts follow the new revision.
  An Action without an input pattern keeps its revision.
- Changed: `bregctl migration draft` works for a project with no modules.
  Leave out `--module`: the migration directory is named after the project
  id. Naming a module there is refused (`migration.draft.module-unknown`). A
  project with modules still names one, and leaving it out is now the refusal
  `migration.draft.module-required` with exit code 1, not a usage error.
- Fixed: on an approved Proposal the closed links that answer an ask, add a
  form entry or add a file say `application-pending` with recovery `refresh`,
  or `invalid-input` with recovery `revise` once an automatic application has
  stopped and Revise is open. They said `review-ended` with recovery
  `revise`, even where the same Proposal refuses Revise. On a rejected
  Proposal the message link has recovery `receipt-only`, like every other
  link, instead of `revise`. Both were wrong in v0.60.0 too.
- BREAKING: `bregctl apply` reads live targets before changing anything.
  An edited Patch target can turn a submission that `bregctl plan` counts
  as carried into a `target-changed` block. If recovery grants or event
  destinations are missing, `apply` can refuse even after a successful plan.
  Restore the grants or bind the destinations and retry. Reactivating the
  same package for a role change blocks no open Proposal. A carried one
  whose target was edited stays open. Its Apply returns `application-rebase`.
- BREAKING: `bregctl plan` and `bregctl apply` refuse with
  `apply.proposals.recovery-required`, before maintenance, a package that
  changes the Action of an open submitted Proposal, leaves that Action without
  a recovery grant, and has a reviewed data step rewrite the Record type the
  Proposal patches. Such a package activated and, once the migration moved
  the target, left the Proposal blocked as `target-changed` with no profile
  able to Rebase or cancel it. Restore the recovery grants and bind the
  destinations for `blocked` events before running `bregctl plan` again. A new
  grant changes the Action, so the package then needs a reviewed migration.
- Fixed: the `apply.proposals.recovery-required` message says what the check
  accepts, a profile with Get and a profile with Cancel plus Get or List, and
  that it also covers Proposals blocked before this activation.
- Added: `bregctl plan` and `bregctl apply` report `openProposals`, for each
  changed Proposal Action how many open submitted Proposals would carry
  or block, with blocks split by detail code. Only `apply` checks live
  targets. Both count before the reviewed migrations run. The report also
  counts the carried submissions whose review request may have been sent
  under an exact review pin the package replaces, and names each Record type
  a profile's Get or Cancel grant drops, for one party or altogether, while
  open Proposals store it.
- Changed: `breg.unattended.frozen-proposals-affected` follows those counts.
  `bregctl plan` raises it at `openProposals` only when the plan counts
  at least one blocked submission. It can miss a moved target or a Proposal
  submitted between plan and apply.
- Changed: Submit records the revision of the Action's review context
  schema, and reviewers never read a submission through another one. When a
  package publishes another revision, activation blocks a submission whose
  required Review has no result yet (`review-context-changed`), with no
  `openWork` statement needed, and carries one whose Review has any stored
  result without serving its review context again. This also applies when the
  Action revision is unchanged, as when the inputs of an additional form
  that `reviewContext` shows change. The revision covers each context
  field's binding and published classification. Upgrade note: a submission
  from v0.60.0 has no recorded revision, so this check does not cover it.
  When activation carries it after a review context change, its reviewer
  sees it through the new review context, within the reviewer's current
  grants. After a context change, export the new
  review context to Casework before resubmitted Proposals are reviewed.
- Added: `bregctl proposal-retention list` shows `blockedDetail` beside
  `blockedReason` for a Proposal an activation blocked.
- Added: the metrics `breg_proposal_prior_revision_open` and
  `breg_proposal_prior_revision_oldest_age_seconds` give, for each Proposal
  Action, the open submitted Proposals frozen under another Action revision
  and the age of the oldest. Zero means drained.
- Changed: an automatic Apply refused for a moved target or a failed guard
  (`application-rebase`), a unique conflict or an Evidence answer that does
  not satisfy its rule (`application-refused`), or its party scope now
  blocks the Proposal as a manual Apply refusal does, with no lifecycle
  event. Retry already refused these applications;
  `bregctl review-recovery retry-application` now refuses them as
  `application-refused` instead of naming the job state. An outage or an
  expired lease stays retryable.
- Changed: activation also blocks a carried submission when a field its frozen
  effects write was removed or changed contract (`field-changed`), when it
  holds a file in a Proposal slot whose promotions into Record file slots
  changed (`promotion-changed`), when a record a frozen Patch targets moved
  past its frozen base revision once the reviewed migrations ran
  (`target-changed`, not checked for a Proposal an application refusal already
  blocks), or when it was frozen before Submit recorded which Evidence inputs
  are timestamps and an input its Evidence requirement reads changed type or
  was removed (`evidence-input-changed`). Retyping an input a commit guard or
  commit evidence rule reads is a guard change that needs an `openWork`
  statement. Apply verifies a carried submission against its frozen commit
  guards and commit Evidence rules and the timestamp inputs Submit now freezes
  with them.
- Fixed: a successor that adds, changes or removes a statistical dataset can be
  reviewed. The change needs no SQL, but the review was refused without a SQL
  step, and no step could cover it.
- Fixed: `bregctl test` rehearses a successor that changes a record timer or
  the Action it invokes. It refused one with
  `migration.rehearsal.schema-mismatch`.
- Fixed: the field encryption checks that look for frozen Proposal
  snapshots still holding a field's plaintext now read the effect target
  key the snapshot stores, so they see a frozen Create or Patch that sets
  the field. A retain-plaintext-history flip refuses while such a snapshot
  is open, the backfill preflight counts it, and the erase-and-rebaseline
  lifecycle erases it.
- BREAKING: Changing a review requirement needs an `openWork` decision even
  on an empty registry. Choose `continue` to keep eligible submissions or
  `resubmit` to require a fresh submission. Omission or the draft placeholder
  stops `bregctl test` and `bregctl package`. For an already sealed successor
  missing a required decision, activation blocks affected submissions
  as `statement-missing`.
  Apply, Retry and the automatic worker admit a submission frozen under
  another Action revision only while it is not blocked and the active
  activation's ledger row binds its exact frozen effects; the target Record
  row policies apply the same condition. A ledger row written by v0.60.0
  with a closure proof is read as such a row.
- BREAKING: `bregctl apply` no longer reads retained Reviews from the Review
  authority before activation, prints no warning about absent Review
  authority bindings or an unverifiable Review closure, and no longer reports
  `apply.proposal-compatibility.refused`; the Rust API
  `registry_breg::proposal_retention::{prepare_proposal_activation_compatibility,
  ProposalActivationCompatibilityInventory}`,
  `ApplyVerifiedPackageRequest::with_proposal_activation_compatibility` and
  `ReconcileRequest::proposal_activation_compatibility_inventory`
  are removed. Remove the inventory setup and arguments. Run `bregctl plan`
  and `bregctl apply` and inspect `openProposals`.
- Changed: activation carries open submitted Proposals across a changed
  Proposal Action when the change is to its Plan, inputs, messages or
  display, and across a change to its commit guards, commit evidence rules,
  review requirement, application policy or any unlisted member when the
  reviewed migration states `openWork: continue`; `openWork: resubmit`
  blocks them, or only those frozen under the revisions it names. A
  carried submission is still blocked when
  its frozen review authority is gone, a Record type its frozen effects
  write changes shape, or its frozen effects, guard reads or input targets
  fall outside the candidate Action's ceiling. Switching between manual and
  automatic application blocks every open submission. Removing the Action or
  leaving Proposal mode is refused while a draft or submitted Proposal is
  open on it. Activation no longer
  blocks drafts: an unblocked draft takes the candidate's revision. Each
  activation block records why in the new `blocked_detail` column of the
  Proposal state row; `blocked_reason` stays `package-changed`.
- BREAKING: the application status `reason` of a Proposal gains
  `evidence-not-accepted` for an automatic Apply that Evidence did not
  accept, which earlier read `dependency-outage`. Recovery stays `retry`,
  or is `revise` when the Proposal was submitted under an earlier Evidence
  configuration revision than the active Action names, since a retry would
  send that revision again. Strict clients must accept the new value; the
  Rust, Node.js, Python and TypeScript clients do.
- BREAKING: a Proposal document, and its review document, state the
  Action revision the Proposal answers to under the active package. A
  carried submission shows the current `actionRevision`. If the submitted
  revision differs, `submittedActionRevision` gives that revision, even
  when the Action changed. Apply and Cancel answers include it too.
  After a later activation an ended Proposal shows its stored revision again.
  Revise, Apply and Cancel of a carried submission now pass the Rust
  client's receipt check. The client can recover a command prepared before
  activation. Earlier clients reject the new member. Upgrade the client
  with the runtime.
  `bregctl proposal-retention list` adds `carriedActionRevision` for such
  a submission.
- BREAKING: `bregctl test` and `bregctl package` refuse a successor that
  changes a Proposal Action's commit guards, commit evidence rules, review
  requirement, application policy or another member beyond its Plan,
  inputs, messages, display, grants, retention, hooks, submit guards,
  review context and attachment slots, until a
  reviewed migration states `openWork: [{action: <id>, mode: continue}]`
  beside `covers` to keep its open Proposals and decide them under the rules
  they were submitted with, or `mode: resubmit` (optionally with
  `revisions`) to block them, so they are submitted again under the new rule
  (`breg.migration.open-work-statement-required`). A switch between manual
  and automatic application, or a removed Record type its inputs or
  targets name, accepts only `resubmit`
  (`breg.migration.open-work-continue-refused`), and a statement for an
  Action with no such change, or one the successor removes or takes out of
  Proposal mode, is refused
  (`breg.migration.open-work-statement-unused`). `bregctl migration draft`
  writes the placeholder `choose-continue-or-resubmit`, lists it as
  `openWorkToChoose`, and warns with
  `breg.migration.open-work-review-authority-absent` when the predecessor's
  review authority is gone. `bregctl check --file` refuses the placeholder,
  two statements for one Action and `revisions` without `resubmit`. A
  rehearsal receipt's `planDigest` leaves `openWork` out, and the package
  digest covers it. Packages already built are not checked again.
- BREAKING: `GET /v1/acting-for/parties` applies field grants. A source
  carries `validFrom` or `validUntil` only when one of the caller's listed
  profiles may read that field on the membership source, so a caller with no
  grant on the source rows, such as the `guardian` profile in the
  guardian-for-child example, no longer receives them. To keep returning
  them, give the profile a `get` grant on the membership source whose
  `readableFields` include the validity fields, bounded to the caller's own
  rows (in guardian-for-child: `recordType: guardianship`, row boundary
  `guardian-principal` equals the `sub` claim, `readableFields: [valid-from,
  valid-until]`). The list also names a source, and a profile under it, only
  when a grant of that profile is bounded by the source.
- Changed: the audit entry of a Proposal Apply in the actor's own right,
  or by the system, now names the party the Proposal recorded as
  `actingForReference`, keyed as on requests that name a party. It carries
  no `basis` and no `memberships` rows; history already named the party.
- BREAKING: a Proposal Start that names a party with `Registry-Acting-For`
  is refused when the owner could not reach the Proposal afterwards.
  `bregctl check` reports `breg.access.proposal-owner-party-unusable` when
  one profile's Start grant takes the header but its owner Proposal grant
  on that Action has no matching membership boundary. Otherwise Start
  answers `400 request.acting-for-not-applicable`, writing nothing, when no
  owner Proposal grant on a profile the caller reaches can use the party.
  Give the owner grant the Start grant's membership boundary.
- Fixed: upgrading to a release that computes a Proposal Action's revision
  differently no longer blocks its open Proposals. Activation compares the
  candidate with the active package's archived model, and an Action this
  release finds unchanged keeps its submitted Proposals in review and
  applicable on their original approval. Drafts take the current revision.
- BREAKING: `plan` and `apply` check recovery grants for both existing
  blocks and those the successor could cause. They refuse with
  `apply.proposals.recovery-required` unless one access profile holds Get
  and one holds Cancel with Get or List on the Action (they may be the same
  profile), and name each Action, its open count and the fix. `bregctl
  check` reports `breg.proposal.recovery-grant-missing` for a Proposal
  Action with no such grants.
- BREAKING: a `package-changed` block now stays when a later activation
  restores the Action. Its Review was already withdrawn and its application
  closed, so the requester Cancels, or Rebases and Submits, as after any
  other block. Operator `review-recovery resubmit` names the block.
- Changed: a Review cancel sent because activation blocked the Proposal
  says the package changed, under its own idempotency key.
- Changed: a submitted Proposal blocked by an application refusal keeps
  its accepted Review, its application jobs, its block and its Revise path
  across an activation that leaves its Action unchanged. When the
  activation changes the Action, `package-changed` replaces the application
  block, the Review is withdrawn as a package change, and the
  `proposal.blocked` event names the earlier reason in `fromBlockedReason`.
- BREAKING: downloading a Proposal file under Get with
  `readableAttachments` now needs the caller's Record read grant on every
  frozen target, unless the caller attached the file themselves under the
  same stated actor. Such a download is refused with a concealed `404`
  without that grant, writes a subject access entry for each target, and
  is refused whole when the entry cannot be written. An erased file is
  never the caller's own. To keep a reviewer or staff profile downloading
  other people's files, give it a Record `get` grant on each target Record
  type of the Action, with the row boundaries it should read under.
- Added: the review-context read and its document and answer-file
  downloads, the task-grant context read, and a message review receipt
  write a subject access entry for each Record whose values they release,
  in the read transaction, and refuse the whole read when it fails.
- Added: Proposal attachments and additions record the uploader's stated
  actor (`Registry-Acting-For-Actor`) as a keyed reference, added by an
  idempotent upgrade and cleared on erasure. Files uploaded before the
  upgrade have none, so a stating caller no longer counts them as its own.
- Added: `bregctl review-recovery cancel-proposal` lets an operator end a
  blocked submitted Proposal from stored state, without caller authority
  and even after its Action left the package. It withdraws an open Review,
  closes application jobs, records a `cancelled` event with authority kind
  `operator` and audits a keyed hash of `--operator-reference`. An
  unblocked, draft or ended Proposal is refused and nothing changes.
- BREAKING: activation records one `proposal.blocked` lifecycle event, with
  authority kind `system`, for each Proposal it newly blocks, and advances
  its revision. The `transition` enum gains `blocked`, `authorityKind`
  gains `operator`, and a `blocked` event may carry `fromBlockedReason`. Receivers that filter on `transitions` see no change.
  Hooks without a filter receive `blocked`, and receivers that validate
  `data` against a copy of the lifecycle schema must refresh that copy.
- BREAKING: a review request that ends refused (`remote-refused`,
  `producer-identity-mismatch`, `review-acceptance-changed` or
  `review-policy-changed`) advances the Proposal's revision and records one
  `proposal.review-request-refused` lifecycle event with authority kind
  `system`. The `transition` enum gains `review-request-refused`. The event
  carries no reason: read `handoffRefusal` on the Proposal. A command
  prepared from a read before the refusal now answers `412`. Receivers that
  filter on `transitions` see no change. Hooks without a filter receive it,
  and receivers that validate `data` against a copy of the lifecycle schema
  must refresh that copy.
- BREAKING: `plan` and `apply` also refuse with
  `apply.proposals.recovery-required` when the Get and Cancel grants do not
  name the Record type of every input target a blocked Proposal stores, and
  when the successor removes a Record type a draft references. The refusal
  names the Action, Record type, profiles and count. Cover all stored input
  types in each recovery grant. A `resubmit` decision waives that coverage
  for the revisions it covers. Finish or cancel drafts before removing a
  type they reference. Run `bregctl plan` again.
- Fixed: Cancel no longer answers `503` for a Proposal whose stored input
  target names a Record type no Action writes any more. Cancel checks the
  caller's current boundaries on each target without locking its row.
- Changed: a reviewed migration may state `openWork: resubmit` for an Action
  whose reference input moves to another Record type or is removed. No
  statement is required, and `continue` there is still refused as unused.
- Changed: across a changed exact review pin with `openWork: continue`,
  activation blocks a submission whose review request was never sent
  (`review-pin-changed`) and carries one that was accepted or may have been
  sent, without sending or cancelling it.
- BREAKING: `bregctl review-recovery resubmit` reports and stores the state
  `uncertain` instead of `pending`, because the authority may already hold
  the request. Accept `uncertain` and follow the existing Review request.
- BREAKING: `plan` and `apply` refuse with
  `apply.proposals.event-destination-required` when activation would block
  a Proposal whose Action has a `url` hook receiving `blocked` and the
  runtime configuration binds no destination for it. Bind the destination
  and run `bregctl plan` again.
- Added: a statistical dataset can declare `hooks` that notify a url
  destination when one of its releases is published or withdrawn. The event
  is captured in the release transaction, so a refused, rolled-back or
  replayed request captures none, and it carries identifiers only: dataset,
  period, version, status, transition and definition digest, never cells,
  the content digest, the withdrawal reason or the requester. The release
  subject requires `releaseReference` (`<datasetId>/<periodCode>`) and
  `releaseVersion`. Update closed decoders for this subject. Its envelope
  `id` is fixed per hook, release, version and transition, so receivers
  deduplicate retries and replays on it. A release hook is an observer: an
  answer carrying a proposal is dead-lettered. A receiver that verifies the
  envelope with a Registry Stack client needs the v0.61.0 client, the first
  that accepts the release subject. Fixes #3362.
- Fixed: an Evidence retention or Proposal detail erasure whose COMMIT
  returned an error is recorded with the outcome the database holds. The
  read-back waits, under the lock timeout, for a commit still in flight, and
  answers `erased` only when the erasure's own transaction committed and its
  effect is present, `failed` when it aborted, and `unfinished` otherwise. A
  commit still landing was recorded `failed`, and a re-erase or a concurrent
  operator's erasure could be recorded as this one's. Refs #1604.
- Fixed: `bregctl status` reports `instanceClaim.matches`, and its text output
  leads with `bregctl instance-claim adopt` when the instance claim names
  another database. A logically restored copy reported `ready` with no sign
  that it refuses to serve until adopted. The answer and the exit code are
  unchanged, so a restore can still be compared with its backup before the
  adopt. Fixes #2764.
- BREAKING: a statistical dataset under `minimum-count-and-rounding` needs a
  `minimumCount` of 3 or more. At 2, a suppressed cell always holds exactly 1.
  A project that declares 2 sets 3 or more and rebuilds its package, which
  gives the dataset a new definition digest and a new release series. A package
  sealed with 2 still reads as the predecessor for that upgrade and stored
  releases still verify, but the runtime does not serve it. Releases published
  under 2 are listed and can be withdrawn, and are not served. Withdraw each
  one, then publish again each period you still serve. A `roundingBase` above twice `minimumCount` is
  reported as the finding
  `breg.statistical-dataset.disclosure-rounding-hides-counts`. Fixes #1901.
- BREAKING: BReg no longer reads a package sealed by v0.58.x directly, unless
  this release rebuilds its sources to the same bytes. From a v0.58.x or
  v0.59.x seal that does not, activate a v0.60.0 successor first, then upgrade
  to this release. The predecessor refusal and `bregctl check` name v0.60.0 as
  the next release for a v0.58.x seal. Refs #3172.
- Fixed: a package sealed by a later release whose compiler identity carries a
  member this release does not know is refused as sealed by that later
  release, not as malformed JSON.
- Changed: runtime startup and the package refusal give the same guidance for
  a package in the retired apiVersion: keep its database for reconciliation,
  inspect the original package with the release line that sealed it, and
  deploy this release on a fresh database. `bregctl check` also says to keep
  the database. The `config.retired-api-version` code is unchanged.
- Fixed: every refusal record BReg writes for a verified delegated token,
  including read, revision read, and pre-I/O Action and Proposal refusals,
  names the actor by its keyed `authorization.actorPseudonym` with outcome
  `denied`. Attempt records still carry no `authorization`. Fixes #1537.
- Added: statistics document reads take `measure=` and `dimension.<field>=`
  and answer only the matching cells, echoed as `selection`. Supply `table`
  for dimension filters and for CSV. Values and statuses are those of the
  full read, so a suppressed cell stays suppressed.
  `POST /v1/statistics:batch-read` runs 1 to 10 reads, each admitted,
  bounded, audited, and answered as its own GET, and refuses a batch whose
  reads together predict more than 10,000 cells before any read runs. The
  Rust and Python clients add `statistics_read` and `statistics_batch_read`,
  and the Node client `statisticsRead` and `statisticsBatchRead`. Both
  request and response shapes sit on the experimental statistics surface.
  Fixes #3050. Fixes #3049.
- Added: `bregctl data status-extract` writes the status reconciliation
  extract Evidence checks its credential status ledger against. It reads
  every live Record of one type from one snapshot, under one export-enabled
  service profile, and writes each Record's `--field` key fields, its
  `--status-field` field, and its revision, keyed by compiled field id as a
  Record hook carries them. It refuses encrypted fields, optional key fields,
  a profile that could leave a Record out, and a local package that differs
  from the one BReg serves. Choose a fresh output path. An existing file is
  preserved and a failed directory sync can leave an unusable file. Use the
  extract only after a successful run. Refs #3380.
- Fixed: a Record mutation, Batch, or immediate Action whose caller is canceled
  after its COMMIT was sent, as when a deadline passes during a deferred
  trigger, no longer answers its audit attempt `unfinished` when the change
  committed. A task outside the caller reads the transaction's status back and
  appends the committed terminal entry once that status is committed and the
  change's stored idempotency result is present. A change that rolled back, or
  whose outcome cannot be read back within 30 seconds, still answers
  `unfinished`. Fixes #1611.
- Fixed: history erasure now scrubs cached immediate-action idempotency
  responses whose applied effects wrote an erased record revision, refusing
  replay with `409 idempotency.key-reused` while keeping actions that targeted
  later revisions or other records intact.
- BReg pins `TimeZone=UTC` and `lock_timeout` together in one typed
  transaction-local statement on every activation-fenced transaction (safe
  behind connection poolers that strip startup options), opens every
  activation-fenced transaction with `BEGIN ISOLATION LEVEL READ COMMITTED`
  (plus `READ ONLY` on already-read-only paths, preventing stale post-lock
  `registry_state` reads when a database or role defaults to
  `REPEATABLE READ`), and merges the post-lock `registry_state` and
  timer-protocol identity check into one typed query.
- Database-backed attachment uploads skip re-sending and re-comparing blob
  bytes when `INSERT ... ON CONFLICT DO NOTHING` inserts a new row.
- External-view queries split single-root and collection root predicates (so
  single-root lookups bind an exact equality predicate instead of
  `$p::uuid IS NULL OR ...`) and add JSONB `@>` containment predicates for
  non-Decimal, non-null exact filters.
- BREAKING: `authentication.authorityClaims` and access-profile row claims
  refuse a protocol claim (such as `act`, `scope`, `nonce`, `scp` or `sid`)
  and an issuer-owned claim (`identity`, `registry_approver`,
  `registry_posture`, `registry_assertion_issuer` or a `registry_grant_*`
  name), with the same refusal as before. `principal` may still be `sub`.
  Before upgrading, rename the claim at the issuer and in the runtime file,
  or, for a row claim, in the registry project, then rebuild and activate the
  package.
- Changed: A task-grant request takes its purpose from the verified grant's
  `registry_purpose`. `authentication.authorityClaims.purpose` now names only
  the purpose claim on direct tokens. A deployment whose purpose claim has
  another name served no task-grant token, because the exchanged token carried
  the purpose only as `registry_purpose`. It now serves them.
- BREAKING: The runtime file no longer accepts
  `authentication.authorityClaims.contextual`. BReg reads the task-grant and
  contextual claims only under their fixed names (`registry_actor_kind`,
  `registry_purpose`, `registry_grant_id`, `registry_grant_source_issuer`,
  `registry_grant_client`, `registry_grant_resource`, `registry_grant_exp`,
  `registry_grant_bounds` and `registry_approver`), the names the Casework
  task-grant signer and the generated exchange write. Upgrade in this order:
  make the issuer write these names, or stop issuing task grants during the
  change, then delete the block and upgrade. Once the block is gone, a token
  that carries the grant under other names is not recognised as a grant and is
  read as an ordinary token. A runtime file that keeps the block is refused
  with `config.removed-key`. `bregctl generate identity-facts` no longer refuses a renamed
  actor kind claim, because no setting can rename it.
- When the issuer network policy refuses an issuer or a `jwksSource.uri`, BReg and `breg-mcp` startup now name the endpoint and the fix, never the address, instead of a generic OIDC refusal. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).
- Changed: historical snapshot reads parse each stored revision once instead of
  once per field, and only the revisions the snapshot selects, so a large
  Record type stays within the 2-second statement budget for longer. An
  unreadable older revision no longer fails a snapshot read that does not need
  it. An unreadable selected revision still refuses the read with
  `503 source.unavailable`.
- Changed: submitting a Proposal runs its Action handler on a blocking thread,
  as invoking an immediate Action does, so a slow handler no longer holds up
  other requests on the same server thread.
- Changed: `bregctl apply` builds each added index with `CREATE INDEX
  CONCURRENTLY` before it takes the registry's exclusive activation lock, so
  reads and writes continue while a large table is indexed. A failed or
  interrupted build leaves the registry ready, and the next `apply` rebuilds
  or uses it. A unique index refuses repeated values from the build onwards,
  before the new package is active: `plan` and `doctor` name it, and `apply`
  drops one whose build failed. Checks that need no index, such as the backup
  file, now run before the first build. `bregctl plan` lists each index with its table, estimated rows
  and state under `preparedIndexes`. Indexes on a table the activation creates
  or rewrites are still built inside activation, and so is every index of the
  first activation from v0.60.x. An unusable index in a
  managed schema is now refused with the statement that repairs it
  (`startup.database.index-invalid`, `catalog.index-invalid`,
  `migration.reconcile.index-invalid`) instead of advice to restore a backup.
  Closes #3526.
- Added: `requiredWhen` and `allowedWhen` on Record fields and Action inputs
  require or allow a value only while a condition on other fields holds.
  BReg checks them on every write, a refusal answers `422
  field.rule-failed`, and an activation is refused while existing Records break
  an added rule. See
  [Unified predicates](https://docs.registrystack.org/reference/breg-configuration/#unified-predicates).
  Closes #3523.
- Added: Action availability runs the same checks as the write in a read-only
  transaction, and says which it could not run. `GET
  /v1/records/{type}/{id}?include=actions` returns the availability of the
  Actions on a Record beside it, and a list takes `include=actions&actions=<ids>`.
  Closes #3524 and #2503.
- Added: a Record type can declare `hierarchy: {parent: <field>}`, and a row
  boundary `within: <type>` with `fields` and `membership` admits Records at or
  below a node the caller is assigned to. It holds on every read path, and every
  write tests each changed field before and after in PostgreSQL. A write that
  moves a node requires an access reason and returns `hierarchyMove`. The
  reason is kept only when the type declares `accessLog`, and `bregctl check`
  warns when it does not (`breg.hierarchy.move-reason-not-kept`). See
  [Grant an area and everything below it](https://docs.registrystack.org/configure/breg-access/#grant-an-area-and-everything-below-it).
  Closes #3525.
- Added: `$filter=within(<field>,'<id>')` lists the Records a reference places
  under one node of a hierarchy.
- Changed: a profile with `requireAccessReason: true` may hold Action and
  Proposal grants. Their requests must send `Registry-Access-Reason`, and the
  subject access log keeps the reason for each Record they write.
- Added: the audit entry of a committed Batch carries `requestReference`, the
  value its revisions keep in `request_reference`, so an operator can find the
  Records it wrote. Refused and replayed Batches do not carry it.

- After a lost reply to an immediate Action, send the original command
  inside `lookupReceipt` with the original `Idempotency-Key` to the Action
  endpoint. BReg checks current access before returning the retained receipt.
  The lookup cannot perform the Action. A missing or expired receipt leaves
  the outcome unconfirmed. The generated request schema for immediate Actions
  changes, so check the compiled revision when rebuilding a registry.
- The TypeScript type `ServedApplicationStatus` names two more reasons why an
  application is blocked: `target-outside-party` and `transfer-refused`. The
  registry already sent both.

## 0.60.0

- Added: `bregctl test --format junit` writes a JUnit XML report.
- BReg v0.60.0 supports direct upgrades from v0.58.x and v0.59.x in one
  activation. With a membership boundary on a Proposal target, v0.59.0
  `bregctl plan` could refuse a valid v0.58.0 database with
  `apply.database.catalog-refused`. The database stays unchanged.
  Verify the original v0.58.0 package with v0.58.0 tools and use it as
  the baseline for the [v0.60.0 successor](https://docs.registrystack.org/v/0.60.0/operate/advanced/upgrade-and-retire/#upgrade-breg-directly-to-v0600).
  BReg checks the exact catalogue the sealing release installed. Fixes #3341.

- BREAKING: `bregctl history erase`, `bregctl proposal-retention erase`,
  `bregctl evidence-retention erase-expired`,
  `bregctl idempotency-retention erase-expired`, and
  `bregctl external-projection purge` now preview by default (exiting `0`
  without erasing or purging) and act only when passed `--apply`.
  `bregctl history erase --acknowledge-irreversible` is replaced by
  `bregctl history erase --apply`, and `bregctl proposal-retention dry-run` is
  removed (run `bregctl proposal-retention erase` without `--apply` instead).
  JSON reports for all five commands now carry `applied` (`false` on preview,
  `true` with `--apply`). **Update scripts and scheduled jobs that run these
  commands to pass `--apply`, or they can exit `0` while erasing nothing.**
  `bregctl proposal-retention cleanup-attachments` is unchanged and still acts
  immediately without `--apply`.
- BREAKING: `bregctl check <project> --runtime-config <file>` now checks the
  runtime path and permissions under the declared posture. Name the file by a
  path without `..` components or symbolic links. Check the owner and write
  permissions of the file and its ancestors under the account running the
  check. See
  [offline runtime file checks](../../docs/site/src/content/docs/reference/configuration-files.mdx#offline-runtime-file-checks).

- A profile without required scopes (`requiredScopes: unrestricted`) can now
  run an Action or Proposal write operation targeting a membership Record type
  when the target carries a membership entry or a row boundary on the profile's
  `principalClaim` and the plan cannot grant authority. A plan cannot grant
  authority when its effects on that source only set `active` to the fixed
  literal `false` or write or clear fields the membership probe ignores (Action
  and Proposal plan effects support only `create` and `patch`, with no
  tombstone effect). Direct Record writes (`create`, `patch`, `tombstone`,
  `batch`, and `import`) remain refused with
  `breg.access.scopeless-membership-source-write`, and `requesterClients` alone
  does not satisfy the target boundary requirement. See
  [Write a membership source without scopes](../../docs/site/src/content/docs/configure/breg-access.mdx#write-a-membership-source-without-scopes)
  and [Let a person name a delegate with an invitation code](../../docs/site/src/content/docs/configure/breg-delegate-invitation.mdx).
- BREAKING: Clearing a membership source's `validity` field (`from` or `until`)
  in a fixed Action or Proposal plan is now classed as granting authority. This
  breaks existing projects only where a scoped profile clears a `validity`
  field on a membership source and either the profile is bounded through that
  same source without a target boundary on the source's `key` over another leaf
  membership source (`breg.access.membership-source-write`) or the target is
  bounded by claims, fixed values, or a membership entry on a field other than
  `key` (`breg.access.membership-source-key-write`). Scoped profiles not
  bounded through that source with `rowBoundaries: unrestricted` on the target,
  and scoped grants whose target is bounded on `key` over a different leaf
  membership source, remain admitted. Scope-free profiles (`requiredScopes:
  unrestricted`) are also refused with
  `breg.access.scopeless-membership-source-write`. Before upgrading or
  rebuilding, run `bregctl check`. To keep lifting a validity bound, move the
  grant to a scoped profile not bounded through that source with
  `rowBoundaries: unrestricted` on the target, or bound the target on `key`
  over a separate leaf membership source. To end a mandate instead, replace
  `clear` on the validity field with a fixed `active: false` patch.

- A service grant may accept a stated actor with `actingFor: {sourceLabel}`.
  BReg checks the stated actor's membership on each request. Use a separate
  service profile for these grants and set `party: owner` on Proposal grants.
  BReg binds Proposal ownership to the stated actor, service client and
  profile. See
  [Configure a service profile for a stated actor](../../docs/site/src/content/docs/configure/breg-access.mdx#configure-a-service-profile-for-a-stated-actor).
- In Rust, `BaseRegistryClient::with_actor_statement` derives a client that
  states an actor for a party. It sends `Registry-Acting-For` and
  `Registry-Acting-For-Actor` on every request except health, readiness and
  metadata reads. If you supply run details, it includes all three
  `Registry-Run-*` headers on the same requests. The Node and Python clients
  do not send these headers.
- The generated TypeScript client does not send a stated actor. A service that
  states an actor for a party uses the Rust client or sets the headers over
  HTTP.
- BReg now binds the idempotency key of a request that names a party to how
  it established that party. Retrying a key first used for such a request
  before the upgrade returns `409 idempotency.key-reused`. Read the Record
  to check the outcome before attempting another write.
- Finish or cancel ingestion runs that name a party before you upgrade.
  After the upgrade their starter can no longer read, cancel or resume them.
- A register owner can grant a service profile [`permissions.mandateChecks`](../../docs/site/src/content/docs/reference/breg-configuration.mdx#mandate-checks)
  for named membership Record types without granting Record reads.
  [`POST /v1/mandate-checks`](../../docs/site/src/content/docs/reference/mandate-checks.mdx)
  checks one person's signed party selection against one source. An authorized
  `service-stated` request always returns `refused` without a lookup.
  Every membership profile on the source must use `principalClaim: sub`.
  The lookup cannot distinguish equal subjects from different issuers.
- For this permission, configure `authentication.callContext` and one register
  audience across issuers. Update strict readers of `bregctl explain access`
  to accept `mandateChecks` and audit readers to recognize `mandate-checks.check`.
- Public function access checks (`rstack service check`, `rstack dev`, and
  `rstack identity generate`) now refuse BReg mandate check grants the public
  service identity can reach and stated actor grants on selected BReg profiles,
  and require `mandateChecks` in `bregctl explain access` reports.
- BREAKING: When BReg verifies Session's call context (`Txn-Token`), a request
  that also carries `Registry-Acting-For-Actor` gets HTTP 400
  `request.acting-for-statement-not-accepted`, even for a matching party.
  Migration: remove `Registry-Acting-For-Actor` from requests that carry
  Session's context.

- BREAKING: Rebuilding a 0.59 project can change its compiled revision even
  when its records and actions are unchanged. Registry Manifest now omits
  the default ODRL offer from BReg's `generated/manifest/dcat.jsonld`.
  First upgrade readers to accept missing policy files and index members.
  Republish any standalone Manifest bundles from an empty staging directory.
  Recompile affected BReg packages, review the generated catalogue and
  publish the complete replacement. Update approved revision and digest
  pins, including downstream source exports, before activation. An absent
  offer conveys no permission. See the [Manifest migration](../manifest/CHANGELOG.md).

- BREAKING: `bregctl check` rejects two input declarations in fixed Plans for
  immediate Actions and Proposals. For `breg.action.effect-target-required`,
  add `required: true` to the reference input named by the patch's
  `target.fromInput`. Inputs used only to set optional fields can stay optional.
  For `breg.action.input-structured-nullable`, change the structured input
  schema to reject top-level JSON `null`. If `set` copies the input to a field,
  keep their schemas identical. Use `clear` in a patch to empty an optional field.
  Proposal Submit now matches immediate Invoke when you omit an optional
  input mapped to an optional field. A create leaves the field unset and a
  patch keeps its value. If an effect has nothing to write, both return
  `400 request.invalid` with `fieldPath` set to `/input/<apiName>` for the
  first optional input the effect reads in declaration order.

- `GET /v1/acting-for/parties` and its compiled OpenAPI schema
  (`BRegActingForPartiesPageV1`, including
  `products/breg/examples/household-head/openapi.json` and the `membership`
  fixture revision pin) now include a required top-level `register` string on
  every page, including empty and paginated pages, alongside `parties` and
  `pageInfo`. Update strict readers to accept it. `register` carries the
  configured audience of the issuer rule that accepted the bearer token, stays
  display-only (not an access decision, and the list grants no access), and lets
  [pages behind Registry Session](../../docs/site/src/content/docs/configure/breg-access.mdx#choose-a-party-through-session)
  read the list through the Session module and send `PUT /session/acting-for`
  with the returned `register` and chosen `party` without a manual audience
  string. Existing permission limits are unchanged. The generated TypeScript
  clients for `minimal` and `facility` both expose `acting-for.parties.list`.
  If a registry has no membership sources, a valid request with a verified
  non-delegated token returns `200` with `register`, `parties: []` and
  `pageInfo`. BReg sends the same `WWW-Authenticate: Bearer` challenge on every
  `401` for this operation.

- BREAKING: `400 query.filter-required` Problem responses, OpenAPI Problem
  examples and schemas, and `x-registry-queryProfiles` /
  `x-registry-queryProfile` now project each `requiredFilters` alternative as a
  JSON object with API field names and optional `minimumLength`, matching
  Registry Metadata (`query.requiredFilters`), for example
  `[{"fields": ["familyName", "nationalId"], "minimumLength": 4}, {"fields": ["homeJurisdiction"]}]`.
  `x-registry-queryProfiles` keeps `[]` and metadata omits `requiredFilters`
  when a grant sets no required filters. Update callers that read
  `requiredFilters` from `400 query.filter-required` or OpenAPI query profiles
  to read `alternative.fields` (and optional `alternative.minimumLength`)
  instead of bare string arrays.

  BReg raises the client Problem body limit from 4 KiB to 8 KiB (8,192 bytes).
  Compilation limits the whole serialized `400 query.filter-required` Problem
  body to 8,128 bytes, leaving 64 bytes spare. If you use `requiredFilters`
  in a project from v0.47.0 through v0.59.0, run this version's
  `bregctl check <project>` before rebuilding the package or starting BReg.
  Grants that now produce bodies of 8,129 to 8,192 bytes fail compilation
  even though they fit the client limit. If `bregctl check` refuses a grant with
  `breg.access-profile.required-filters-too-large`, reduce the serialized size
  without weakening the required criteria by removing redundant alternatives,
  shortening field API names, or splitting the grant across narrower access
  profiles, then run `bregctl check <project>` until it exits 0.

- Regenerate clients and validators from `generated/openapi.json` or
  `GET /openapi.json` and refresh affected compiled `revision` pins (DDL
  digests and Action fingerprints are unchanged). Compiled OpenAPI adds
  `/health` and `/ready` probes, `/openapi.json`, `/v1/registry`,
  `/v1/schemas/{record_type_id}`, `/v1/gis`, and batch/import `/ingestion-runs`
  routes with explicit operation `security` (no root fallback): public
  `GET`/`HEAD` probes use `security: []`, `POST /v1/review-completions` uses
  `reviewCompletion`, and Proposal, GIS (`GET /v1/gis/api`), and other
  authenticated routes use `bearerAuth`. Runtime authorization and disclosure
  did not change. Immediate Action responses narrow per-status Problem schemas
  and align Problem examples, refusal codes, and acting-for headers.
- Use `products/breg/generated/event-schemas/hook-envelope.schema.json` for
  the shared `HookEnvelope` wrapper (`dataschema` names the payload contract),
  separate from the Proposal lifecycle `data` payload schema at
  `products/breg/generated/event-schemas/proposal-lifecycle.schema.json`.
- Regenerated `facility` and `minimal` TypeScript clients add four public
  probe and three bearer metadata operations, omitting `/v1/gis` (four GIS
  operations per sample, six possible routes at the generator level). Direct
  QGIS clients use `/v1/gis`, while SDK spatial queries use `/v1/records`.
- Automatic Apply retries an Evidence outage while attempts remain. An invalid
  or unverifiable answer normally holds the job for an official or operator to retry.
  Manual and automatic Apply now call for Rebase when a frozen Evidence selector
  field changes. Automatic Apply reports `rebase` only while attempts remain.
- If your audit reader validates `refusalReason`, allow `evidence_outage`,
  `evidence_not_accepted`, and `evidence_not_satisfied` on refusal records for
  automatic and manual Proposal Apply and immediate Actions.
  These values are visible only to operators.
- An exhausted dependency outage now keeps `dependency-outage` with `retry`.
  Each authorised Retry then grants one more attempt, up to 1,000.
  `automaticRetry.maximumAttempts` includes these extensions.
  `bregctl review-recovery retry-application` also accepts retained
  `executor-unavailable` errors. Refusals still cannot extend the budget.

- BREAKING: `bregctl migration reconcile --execute` is renamed to `--apply`,
  and its JSON report field `executed` is renamed to `applied` (`true` or
  `false`). Running `bregctl migration reconcile` without `--apply` remains a
  read-only assessment by default (`applied: false`). Update scripts and
  automation that pass `--execute` or read `executed` to use `--apply` and
  `applied` instead.
- BREAKING: `bregctl init --from publicschema --starter <NAME>` is renamed to
  `--selection-preset <NAME>` (for example, `bregctl init my-registry --from
  publicschema --selection-preset household`). Update scripts and commands that
  pass `--starter` to `bregctl init --from publicschema` to pass
  `--selection-preset` instead. `--selection <FILE>`, `--template <ID>`, and
  the interactive terminal wizard are unchanged.
- BREAKING: `bregctl check` and compilation refuse a Record permission with
  `lookup` in `operations` when `lookups` is omitted or empty (`[]`), using
  `breg.access-profile.lookup-grants-required`. `breg.access-profile.lookup-*`
  diagnostics now point into `registry.yaml` or `modules/<id>/module.yaml`
  (including `extendRecordTypes`) with targeted suggested actions: omitted
  `lookups` points to the Record permission, an empty or unused `lookups` list
  points to `lookups`, and individual bad grants point to `lookups[index]`
  `selector` or `claimMapping` (or `lookups[index]` when `claimMapping` is
  omitted). Before upgrading, list only the intended selector or selectors
  under `lookups`, or remove unused `lookup` from `operations`. Fixes #2109.
- Unreadable lookup selector fields can be intentional (for example,
  Record-ID-only lookups) and pass `bregctl check` with no warning and no
  suppression or acceptance entry. `bregctl explain access` (Access v2) reports
  them as optional informational notes under `unreadableLookupSelectorFields`
  and in plain text, adding authored `source` locations for projects and
  omitting `source` on `--package` instead of inventing a path. See
  [bregctl explain output](https://docs.registrystack.org/configure/breg-access/#unreadable-lookup-selector-fields)
  for the note fields and format details.
- `bregctl prepare-source` reports `applied: false` on inspection and preview
  without taking a write lock. A successful apply reports `applied: true`.
  To finish an interrupted apply, repeat `--apply` with the same selection.
  For a row boundary, pass the original value through `--row-value-file`.
  The path can change. The recovery message omits the value.
- In split-role mode, BReg revokes direct table `DELETE` from the runtime role
  on `registry_internal.registry_outbox`,
  `registry_internal.registry_webhook_deliveries`, and
  `registry_internal.registry_webhook_delivery_state`, and prunes expired
  terminal webhook metadata through the migration-owned `SECURITY DEFINER`
  function `registry_internal.prune_terminal_hook_deliveries(integer, integer)`
  with runtime `EXECUTE` only (non-delete runtime hook writes stay granted, and
  single-role mode retains owner `DELETE`). Existing databases upgrade through
  the normal `bregctl plan` and `bregctl apply` workflow with no new
  configuration or commands. Configured payload retention duration rounds up to
  whole days, so terminal metadata retention stays the same or longer, never
  shorter. Rehearsing a successor package against a `0.59` baseline with
  `bregctl test --baseline-package` emits the advisory
  `migration.rehearsal.baseline-fingerprint-drift` finding once for this
  upgrade and still succeeds, while live database validation in `bregctl plan`,
  `bregctl apply`, `bregctl migration reconcile`, and `breg` startup remains
  unchanged. Fixes #2204.
- BREAKING: Operator references across `bregctl apply` (optional
  `--operator-reference`), `bregctl migration reconcile`, `bregctl timer retry`,
  `pause`, and `resume`, `bregctl import-authority open` and `close` (required
  `--operator-reference`), and the owner-only JSON request files for
  `bregctl history erase`, `bregctl history rebaseline`, and
  `bregctl field-encryption erase-history` (required `operatorReference`) now
  enforce the shared 1 to 64 character ASCII identifier grammar. Invalid values
  are refused with exit `1` before loading runtime configuration or connecting
  to PostgreSQL, without repeating the rejected value. Replace previously
  accepted spaced values such as `--operator-reference "change 1234"` with
  `--operator-reference CHG-1234` and `"operatorReference": "change 1234"` with
  `"operatorReference": "CHG-1234"`, keeping descriptions in your external
  change record or in `reason` where supported. Existing ledger rows, historical
  audit entries, keyed-hash storage under `operatorReference` in audit,
  `--backup` bindings, and `reason` rules remain unchanged. See
  [Deploy and operate Base Registry Engine](../../docs/site/src/content/docs/operate/breg.mdx#operator-references-across-breg-commands)
  for the full grammar, exit codes, storage details, and original-record
  guidance.

## 0.59.0

- BREAKING: Before upgrading `breg-review`, raise `session.maximumSessions` to
  at least 3 and `rateLimits.globalSignIn.burst` to at least 2 if you set
  lower values. The defaults already meet both limits. Run `breg-review
  --runtime-config /etc/breg-review/runtime.yaml check` with your file's path.
- `breg-review` refuses a sign-in if the access token has expired before the
  session opens. A live session gets at least one second of cookie lifetime.
- `breg-mcp` refuses a contract that advertises Proposal Get but hides the
  target. Include the target input identifier in the agent profile's
  `readableInputs` for that Action.
- `bregctl explain access --package DIR` verifies a sealed package before
  reporting the same versioned access explanation as its production project,
  with the verified `packageDigest` in the command report.
- BReg and its Rust client accept valid CRS84 Point and Polygon positions near
  zero when the value has no more decimal fraction digits than the declared
  precision, even when `serde_json` renders the number with an exponent. Values
  with too many fraction digits and coordinates outside the CRS84 bounds remain
  refused. This fixes #2645.
- `bregctl plan` reports `appliesUnattended` and `unattendedReasons`, each
  reason a stable `code`, the plan member as its `path`, and a value-free
  `message`. It is true when nothing is pending and this release would
  serve the database, for a rebuild with no change, the same governed model
  and the same schema fingerprint, and for a successor whose changes are
  only optional fields whose column carries no check, pattern, index or
  foreign key, with widened checks on encrypted fields beside them, whose
  statements are all of a recognised safe shape and whose governed model
  differs only by those fields, on Record types no Proposal Action writes.
  A changed Proposal Action definition revision is
  `breg.unattended.frozen-proposals-affected`, because apply blocks the
  Proposals frozen under the old revision and withdraws their Reviews. An access or disclosure change, an added or
  changed derived relation, a changed time zone or review authority, a new
  Record type, a lock-or-rewrite risk, an unrecognised statement, a reviewed
  migration, a database left in maintenance, a model change no listed change
  accounts for and any unclassified change need a person. The plan also
  reports the candidate's `schemaFingerprint` and the active package's
  `activeSchemaFingerprint`. A difference its listed changes do not
  explain, including across compiler releases, is
  `breg.unattended.engine-schema-change`.

- `bregctl diff` and the package change set list changes to disclosure
  conditions, a mutation policy, membership, consent requirements, lookups,
  read paths and inverse names, batch limits, a Record type's dataset, a
  derived field's type or classification and a field's API name
  (`field-api-name-changed`), each as an access or disclosure change. Behaviour change for package authors: a reviewed successor that
  also makes one of these changes now has to claim it in a descriptor's
  `covers` list, and `migration.review.coverage-refused` names each
  unclaimed change. An added optional field whose column carries a
  check, a pattern, a unique lookup, a spatial index or a foreign key is a
  lock-or-rewrite risk. With nothing pending, `plan` now
  compares the live catalog with what this release serves and reports
  `breg.unattended.package-not-servable` when they differ. A deploy job
  applies only when `pending` and `appliesUnattended` are both true, which
  replaces the advice to apply whenever `pending` is true.

- `bregctl plan`, `bregctl apply` and `--baseline-package` read a package
  sealed by an earlier release as this release's own package when this
  release rebuilds its sealed sources to the same bytes, as serving already
  requires. A quiet release step is then a new image with the package and
  its digest unchanged. A package that does not reproduce is still read only
  from the immediate predecessor, and a package sealed by a later release is
  still refused. The refusal for a package outside that window now names the
  fix: with the release that follows the sealing release, rebuild against
  the package and apply, then repeat one release at a time. Generic
  predecessor-unreadable guidance also tells the operator to start with the
  release that follows the sealing release. `bregctl check` gives a distinct,
  concise next action instead of repeating the refusal message.

- BREAKING: BReg refuses an access token that carries `cnf` with HTTP 401
  under the `sender-constraint` check, because it checks no proof of
  possession. A token carrying `may_act`, a nested `act`, or an `act` that is
  not a single non-empty object is refused at verification with HTTP 401
  under the `delegation` check, before the `trustedActors` match is asked.
  An `act` naming a client's trusted actor is admitted as before.

- BREAKING: `bregctl check` refuses `read-live` on a statistical dataset for
  an access profile whose `list` grant on the dataset's Record type declares
  `requiredFilters` (`breg.statistical-dataset.read-live-required-filters`). A
  live value is computed with no `$filter`, and such a profile lists only with
  its pinned criteria. Remove `read-live` or `requiredFilters`, or grant
  `read-releases`, whose values are disclosure-controlled.

- The citizen MCP gateway (`breg-mcp`) refuses an Action contract that
  declares a record-reference input besides the target input. It logs the
  Action and the input, and its registry tools answer `service-unavailable`
  until the Action is changed. The gateway fills the target from the citizen's
  own linked record and offers the model no other record reference.
- BREAKING: Every `membership` declaration on a Record type now requires
  `profiles`, a non-empty list of distinct access profile IDs that the source
  admits. A declaration without `profiles` fails `bregctl check` with
  `breg.access.membership-profiles-required`. Any record, Action, or Proposal
  grant that references a membership source whose `profiles` list omits that
  grant's profile fails with `breg.access.membership-profile-not-listed`. Full
  project compilation refuses unknown profile IDs with
  `breg.access-profile.unknown`, while standalone module checks allow forward
  references. Update every `membership:` block to list its admitted profiles.
  A listed profile counts as reading the principal: with more than one issuer
  entry, BReg refuses to start with `breg.runtime.principal-across-issuers`
  when more than one entry reaches it, so set `accessProfiles` on the issuer
  entries.
  `bregctl explain access` now includes `membershipSources` with each source's
  admitted profiles, appointing Actions, and optional validity fields.

- Membership sources can declare an optional `validity` block with `from`,
  `until`, or both, naming unencrypted `timestamp` fields on the source Record
  type (`breg.access.membership-validity-fields`, `-type`, `-encrypted`). A row
  outside `[from, until)` admits nobody. When `validity` is declared, BReg
  generates a `btree_gist` exclusion constraint that prevents overlapping active
  windows for the same `(key, principal)` pair. Databases activating such a
  package require the PostgreSQL `btree_gist` extension.

- Signed-in callers acting for another party can send `Registry-Acting-For:
  <uuid>`, naming the party Record that a membership source keys on. BReg checks
  the active, in-window membership in PostgreSQL through `registry.acting_for`,
  narrows reads, writes, snapshots, revisions, Actions, and Proposals to that
  party, and binds cursors, idempotency keys, and Proposal ETags to it. The
  header is accepted only on a token that is not delegated, under a grant whose
  every target is bounded by membership sources keying on one Record type.
  Refusals return `400 request.acting-for-invalid`, `400 request.acting-for-not-applicable`,
  or `403 acting-for.not-held`. A successful response to a request BReg bound
  to the named party repeats `Registry-Acting-For` with the same value. A
  successful route that did not bind it answers
  `400 request.acting-for-not-applicable` instead, and one whose binding BReg
  cannot confirm answers `503 source.unavailable`, a server defect that recurs
  and may follow a committed write. A Proposal started without
  a party answers `400 request.acting-for-not-applicable` to a request
  carrying the header, after its visibility check, and lists read with the
  header leave it out.
  A Proposal started for a party fixes its party scope at Start. A change that
  would reach a record outside that party answers
  `409 acting-for.target-outside-party`, and so does a record of a type the
  frozen scope does not name. One that would move a record of that party out
  of it, by clearing its party or setting another, answers
  `409 acting-for.transfer-refused`, unless it names the other party's own
  record, which answers `409 acting-for.target-outside-party` first. Such a
  move is made as its own change, acting for neither party. Start, Edit,
  Revise and Rebase check records as they are now, and Submit, Apply and
  immediate Actions also check them as the change would leave them. A
  Proposal either check blocks recovers only by Cancel. Committed writes store
  the party UUID as `changeContext.actingFor` (disclosed under `provenanceFields: [actingFor]`),
  taken for a Proposal from the party it recorded at Start, never from the
  applier. Action receipts and Proposal documents carry `actingFor`, and audit
  records carry `actingForReference` plus committed-write `memberships` rows.
  `GET /v1/acting-for/parties` lists the parties a verified non-delegated
  token may act for now, paginated and without display labels.
  `bregctl explain access` adds `actingFor: {keyRecordTypes, usable,
  unboundedTargets}` to membership-bounded `rowReach` entries. The Rust client
  and its bindings read `actingFor` on Proposals, submissions and Action
  receipts. They do not send `Registry-Acting-For`, so an Action receipt
  returned through them carries no party. An older client drops `actingFor`
  from a Proposal it can decode, and fails to decode a Proposal that a party
  scope check blocked, and any Proposal list page holding one, because the
  blocked reasons `target-outside-party` and `transfer-refused` and the
  recovery `cancel` are new values of closed client enums. Read such
  Proposals with a client from the same release as the server or later.

- Added five worked acting-for examples under `products/breg/examples/` with
  production checks, journeys, real-PostgreSQL end-to-end tests, and access
  guide sections: `guardian-for-child`, `household-head`, `service-agent`,
  `delegated-access`, and `single-record-delegation`.

## 0.58.0

- `recordTypes.<id>.accessLog.subjectField` may name an optional
  (`required: false`) field. It must still be a plaintext stored `string` or
  `text` field with `maximumLength` at most 512. BReg still logs reads of a
  Record whose `subjectField` is null, empty or whitespace-only, and conceals
  that Record's `/access-log` from every caller until the field holds the
  subject's verified principal. Once bound, the subject sees every retained
  entry for the Record, including reads logged before the binding.
- BReg refuses an access token whose principal claim is whitespace-only at
  authentication, with `401` `authentication.refused` (an empty principal was
  already refused). The `/access-log` handler and its PostgreSQL read also
  refuse a blank principal.

## 0.57.0

- Registry Metadata (`GET /v1/registry`) publishes `minimumLength` (1 to 1,024)
  on each `query.requiredFilters` alternative when configured (omitted when
  absent). The BReg Rust, Node.js, and Python clients validate and expose
  `minimumLength`. The addition is additive: older clients ignore unknown
  response members. Rust callers constructing `BRegRequiredFilter` by struct
  literal must populate `minimum_length`.

- Unmarked v1 seals from v0.53.0 or v0.54.0 now produce dedicated refusal
  guidance naming the first step (retain the database and use the supported
  v0.55.1 bridge, after which operators step through v0.56.0, v0.56.1, and
  v0.57.0), using `verify.package.predecessor-unreadable`,
  `breg.package.predecessor-unreadable`, and
  `apply.package.predecessor-unreadable`. Display-block refusals point directly
  at the `display` key and name the converter command.

## 0.50.0 to 0.56.1

- Access profiles can pin a grant to a reviewed field value with a fixed
  `value` row boundary, enforced in the PostgreSQL row policy.
  `requiredFilters` alternatives accept `minimumLength`, which BReg checks
  before Record I/O and on every cursor continuation. A public Registry
  Session function reads under such a profile. A profile without
  `requiredFilters` serves a pageable list of every row and field it
  grants, so approve a browse list deliberately.

- The runtime, `bregctl verify`, `bregctl check --package` and
  `bregctl doctor` refuse a retained v0.55.x seal in the authored `display`
  format with successor guidance: keep the database, convert the project,
  and build a successor with the seal as `--baseline-package`. The codes are
  `verify.package.predecessor-successor-required` and
  `breg.package.predecessor-successor-required`. `bregctl plan` and
  `bregctl apply` report `apply.package.predecessor-successor-required` when
  such a package is the target. `bregctl doctor` reports
  `startup.package.refused` with the same text.

- `bregctl plan` and `bregctl apply` accept `--expected-database-id` and
  refuse a runtime file that names another database before contacting it.

- Client metadata selection returns `profile-mismatch` when an advertised
  Proposal list or get does not grant the selected profile the read.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of the runtime file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- BREAKING: BReg v0.56 refuses authored `display` blocks. Move `label`,
  `description` and supported `titleField` members onto their declaring
  objects. Move Record type and Action `purpose` and `group` under
  `presentation`. Run the [converter](scripts/convert-display.py) with
  Python 3 and PyYAML. Give it explicit paths to the authored project and
  module files to list the files that would change. Run it again with
  `--write` and review `git diff`. An equivalent conversion preserves
  module locks. Use the original sealed v0.55.x package as
  `--baseline-package` to test and package the successor. Update consumers
  of Model, Access, Actions and Proposals explanations to use the `v2`
  schemas. See
  [Upgrade and retire](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- PublicSchema selections can require properties, bind URI relationships to
  local Records, and carry Organization or Location URIs as bounded text.
  Derived fields inherit their Record classification unless model sensitivity
  raises it. Opt in to `mode: issued-permission` for create-only Records,
  jurisdiction-bound recording Actions and reads, and matching local journeys.

- BReg checks `requesterClients` against the issuer entries that can reach
  each access profile. On upgrade, a deployment that lists a client only
  on an entry that cannot reach its profile now fails startup. Move or add
  the client to `allowedClients` on the entry that reaches its profile and
  signs its tokens. Profiles outside HTTP reach need no requester client
  listing.

- Rust clients configured for a trusted gateway can opt into recognising its
  marked 401, 403 and 503 answers before decoding engine Problems. Direct
  engine clients keep the existing response handling by default.

- Proposal Actions can require a filing channel to attest the applicant's
  identity. Declare `submitGuards.identity` on the Action and `attests` on
  every Submit grant. BReg freezes the attesting channel's label with the
  exact submission. `action-contracts/v1` exports add `subject` for every
  Proposal Action that declares one, and `submitGuards` for a guarded
  Action. A Record-reference subject includes the declared field ID
  in `subject.field`. The `subject.input` member uses the Action input's
  API name for both forms. Exporting an already-declared subject preserves its Action
  revision. Changing a guard ID changes the revision. Editing a guard
  label alone preserves it. Regenerate the export and its paired schema
  if a form generator validates against a pinned schema.
  Generated OpenAPI declares the optional `submitGuards` member of a
  submission read for every package, so a submission keeps a valid receipt
  after a successor package removes its guard. A v0.52 binary cannot read a
  guarded submission.

- BREAKING: Statistical dataset authoring requires `recordType` in place of
  `unit` and a `measures` map keyed by measure ID in place of a list with
  inline IDs. Migrate the keys and keep the population text. Newly compiled
  measures are ordered by ID. Previously sealed packages keep their order and
  an order change can hide a retained release series after activation.
  Database-aware `bregctl plan` reports those series and the two definition
  digests. Authored dataset and measure `label` and `description` appear in
  `display` objects in registry metadata for authorized callers. Editing
  these members preserves statistical definition digests and stored
  releases. Result documents and discovery still use `unit`.

- BREAKING: BReg project, module, runtime and PublicSchema model selection
  files move to `v1`. Change their headers and URL-based schema associations.
  Remove `execution: live` from derived declarations in `recordTypes` and
  `extendRecordTypes`. Rehearse verification and startup with the retained
  package on a restored deployment. If that pairing fails, plan an approved
  successor against the original sealed baseline. A format-only rebuild can
  return `apply.package.empty-plan`. Rerun
  `bregctl --format json explain` and update consumers to use the schema
  for each report's emitted `apiVersion`.
  See [Upgrade and retire](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx).

- BREAKING: The BReg SDK event record view now emits
  `id.registrystack.org/formats/breg/event-record-view/v1`. Update consumers to
  expect the v1 discriminator and validate current views with the v1 schema.

- BREAKING: Direct Record writes now check the caller's authority over referenced records, under the caller's own grant on the referenced Record type. Actions keep checking against their own target grants. An unavailable reference returns `409 mutation.conflict` for Create, Patch, and Batch, or the value-free `412 precondition.failed` for ingestion. Each Batch or ingestion item checks the references it sets against the transaction state at that item. Migration: give each writing profile a `get` or `reference` grant on the referenced Record type that covers the records it may name.
- BREAKING: `bregctl check` refuses a writable reference field whose profile has no `get` or `reference` grant on the referenced Record type, with `breg.access.reference-target-ungranted`. A stored package that lacks the grant is refused when BReg starts, since startup compiles it again. The startup error is generic, so run `bregctl check` on the source project to see the code. Migration: add the grant and rebuild the package; an unrestricted `reference` grant keeps today's reach and reads nothing. Projects generated by `bregctl module add consent` now give the consent link steward such a grant on the subject Record type.
- New grant operation `reference`: it lets the profile's direct writes name records of the Record type, within the grant's row boundaries and membership entries, and serves no route. It grants no other operation, field, read path, lookup, filter, count, revision, export or spatial access (`breg.access-profile.reference-exclusive`), a derived field cannot read its Record type through it (`breg.disclosure.derived-reads-unreadable-source`), a grant no writable reference field of its profile uses is refused (`breg.access.reference-grant-unused`), and an unrestricted one is not reported as `breg.access.profile-unrestricted-rows`.
- BREAKING: BReg authoring diagnostics use Record type codes. Migration: update diagnostic code matchers using these mappings.

  - `breg.manifest.entity-id-collision` → `breg.manifest.record-type-id-collision`
  - `breg.manifest-entity.duplicate-title` → `breg.manifest-record-type.duplicate-title`
  - `breg.manifest-projection.entity-primary-dataset-required` → `breg.manifest-projection.record-type-primary-dataset-required`
  - `breg.manifest-projection.entity-dataset-dangling` → `breg.manifest-projection.record-type-dataset-dangling`
  - `breg.manifest-projection.dataset-entities-empty` → `breg.manifest-projection.dataset-record-types-empty`
  - `breg.manifest-projection.entity-duplicate` → `breg.manifest-projection.record-type-duplicate`
  - `breg.manifest-projection.entity-not-visible` → `breg.manifest-projection.record-type-not-visible`
  - `breg.access.membership-entity-unknown` → `breg.access.membership-record-type-unknown`

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: Invoke returns `403 write.outside-boundary` if an immediate Action Plan produces a
  valid Create from the request alone and a target row predicate fails during the early boundary
  check. BReg makes this check before reading target Records, evaluating
  guards, or acquiring Evidence. A Create that takes a value from another effect's Record, a
  boundary on a generated field, a timer firing, and a Plan computed on Evidence keep the generic
  `412 precondition.failed` for target row-boundary refusals. Invoke OpenAPI documents the
  row-boundary `403` when the compiled Plan admits a valid request-only Create and a target row
  predicate can fail on that Create before any effect runs. Update clients that handled the early
  refusal as `412` to handle `403 write.outside-boundary`.

- BREAKING: BReg reserves a Record hook's proposal `principal` for hook
  delivery. When `accessProfiles` is omitted, issuer HTTP access includes only
  HTTP-reachable profiles. BReg refuses an issuer that lists the reserved
  profile explicitly. Applying a hook Proposal requires an Action grant that
  runs without caller context. Keep ordinary HTTP access on another profile,
  and omit `principal` for a notification-only hook.
- PublicSchema derivation classifies application and decision subject
  references as restricted in their respective Record types. Review the
  access profiles of existing derived projects before redeploying.
- BREAKING: PublicSchema reporting is opt-in. A selection without
  `reporting` creates only `operator`. To generate `reader`, add a non-empty
  `reporting.purpose` and list each derived `recordType` with its exact
  `readableFields`. The generated profile grants only `get` and `list`,
  excludes restricted Record types and fields, and receives its matching role
  in `service.yaml`. If an existing project uses the reporting grant, add it
  to the selection before regenerating.
- BREAKING: Before upgrading BReg, settle or cancel outstanding Proposal
  reviews with a named initiator using the previous matching release.
  Startup, plan and apply refuse unfinished work that lacks the initiator's
  claim binding, including failed reviews that an operator could resubmit.
  After upgrading, current review-status grants still allow read-only access
  to exact retained Review metadata, including provider refusals on submitted
  Proposals.

- Record and read-path permissions can select stored fields with
  `readableFields.upToClassification`. Consent-gated permissions require
  explicit fields.
- The Evidence provider `trustedJwksRef` key set is read as a public document
  and refused when it holds a private or symmetric member.
- BREAKING: BReg uses Action Plans for scripted Action logic. In `registry.yaml`
  and `module.yaml`, rename `functions` to `actionPlans`. In an Action's
  `plan`, change `type: function` to `type: scripted` and rename `function` to
  `actionPlan`. Keep the existing IDs, script or Wasm sources, input and write
  declarations, and `registry.action-plan/v1` ABI. Update `bregctl` explanation
  consumers to read `plan.type: scripted` and the `plan.actionPlan` details.

- BREAKING: BReg Action Plan diagnostics use `breg.action-plan.id-collision`
  and `breg.action-plan.contract-invalid` in place of `breg.function.*`.
  Replace `breg.action.function-unknown`, `breg.action.function-contract-invalid`,
  and `breg.action.function-input-unknown` with `breg.action.plan-unknown`,
  `breg.action.plan-contract-invalid`, and `breg.action.plan-input-unknown`.
  Replace `breg.action.plan-function-unavailable` with `breg.action.plan-unavailable`.
  Expect diagnostic paths under `/actionPlans/` and the human explain label
  `Action Plan` in place of `plan function`.

- BReg Record, history, relationship and External View list contracts use `limit`
  and `cursor`. Update first-page requests and continue on the same route with
  the returned cursor and access profile. The server still reads earlier query
  spellings during upgrades. Rust and Node list clients use `limit`, Python
  takes `limit=`, and clients write `cursor` in persisted continuations. They
  still read prior `skiptoken` continuations. A generated project SDK's
  `related()` takes `limit` in place of `top`. Regenerate the SDK and rename
  the argument where a caller passes it by name.

- BREAKING: v0.51 `bregctl check --package` refuses sealed v0.49 packages whose
  generated OpenAPI uses `$top`, with `breg.package.generated-artifacts-refused`.
  Keep the old package intact and use its
  matching v0.49 tools and runtime until cutover. Update the authored Action
  Plan keys, then use v0.51 `bregctl test` on a disposable database and
  `bregctl package` to build the successor. Pass the active old package as
  `--baseline-package` to both commands. Check the new package, run
  `bregctl plan` and the reviewed `bregctl apply`, then serve the successor
  with the matching v0.51 runtime.

- BREAKING: A generated artifact that was changed and then resealed with
  matching digests now reports `breg.package.generated-artifacts-refused`
  instead of `breg.package.integrity-refused`. Update alerts for that refusal.
  Strict checks use the same code for historical Action Plan spelling, even
  when the generated artifacts match. A predecessor may use one spelling
  per source file. A sealed source file that mixes the historical and current
  spellings, or declares both for one key, is refused as
  `breg.package.integrity-refused`, because no release writes one.

- An Action can declare named additional forms with `execution.proposal.additionalForms.<formId>` (at most 8 forms of 1 to 16 typed inputs, `maximumCount` 1 to 32 entries per submission, default 8). While review is open, a caller whose grant holds `add` and lists the form in `writableForms` adds an entry with `POST /v1/proposals/{proposal_id}/additional-forms/{form_id}`; the submission version and effect digest stay the same. Get with the form in `readableForms` serves its entries. A review-context field of type `additional-form` shows them to a person reviewing for themselves: compilation refuses the field on an agent, service or task-grant profile (`breg.additional-form.context-reader-invalid`), and any other reader who is not a person reading for themselves is refused. A Casework ask can name a form, and the applicant cites its entry in the answer's `formEntries`. New problem codes `404 proposal.form-undeclared` and `409 proposal.form-limit-reached`. Proposal detail erasure covers the entry, citation and held response.
- Proposal message writes emit `proposal.messaged` with `messageFrom` set to `party` or `official`. Hooks without a `transitions` filter also receive this event. Message text stays out of the event, and marking the thread read emits no event.
- BREAKING: A Proposal grant names the party it is bound to with `party: owner`, which replaces `ownership: caller`. `bregctl check` refuses the old key with `config.removed-key` and names the replacement. Packages built by an earlier release still load as predecessors with the same meaning. Migration: replace `ownership: caller` with `party: owner` in every `permissions.proposals` entry, then build a successor package.
- A Proposal's subject, the person it is about, follows it when someone else filed it. An Action names the subject's input with `execution.proposal.subject: {input}`, or `{input, field}` to read it from the referenced Record. BReg binds it at the first Submit and refuses a later change (`400 request.invalid`, or `409 proposal.subject-changed` for the field form). A `party: subject` grant admits a verified person whose principal equals the bound value, with `get`, `list`, `get-review-status`, `answer`, `add`, `message` and `cancel` only. Submit refuses a subject other than the submitter with `403 proposal.subject-not-caller` unless the grant says `submitsFor: anyone`. The Proposal document carries `partyRole`, List returns both parties' Proposals, and audit records a keyed subject pseudonym on the binding Submit and `partyRole` on later requests. New diagnostics: `breg.proposal.subject-undeclared`, `breg.proposal.subject-input-unknown`, `breg.proposal.subject-input-type`, `breg.proposal.subject-input-optional`, `breg.proposal.subject-field-type`, `breg.proposal.subject-operation-forbidden`, `breg.proposal.submits-for-invalid` and `breg.access.open-subject-principal-not-sub`. Proposals submitted before their Action declared a subject have none until they are rebased and submitted again.
- A Record field a Proposal subject is read from is authority. A direct write grant, an immediate Action grant, or a grant for a Proposal Action applied automatically without required review, whose row boundaries let the writer name anyone in that field, is refused with `breg.proposal.subject-field-write`. Unrestricted grants, grants bounded on the field by their own principal claim, and reviewed or manually applied Proposal Actions stay admitted. Erasing a Proposal's detail also erases its stored subject.
- BREAKING: the Proposal state store keeps the bound subject's reference in its own column with a partial index, and the managed schema fingerprint changes with them. Migration: build and apply a successor package with this release. Its activation adds the column and index in place and keeps every Proposal, each with no subject until it is submitted again.
- `GET /v1/metadata` serves one `proposals.actions` entry for each Proposal grant, with its `party` when the grant is bound to one, and `writableInputs`: the grant's list, every declared input when the grant names none, and an empty list when the grant writes nothing. A Proposal Action's description names `subject: {input}` and the selected profile's `writableInputs`. The Rust, Node and Python clients expose `party`, `writableInputs`, `subjectInput` and the Proposal's `partyRole`.
- A profile that can read a Proposal but not start its Action keeps the Action's `resultEffects` on Record types it can see in the same metadata document; effects on other Record types stay omitted.
- Record Create, Patch, Tombstone, and Batch grants and immediate Action targets accept membership entries. A bounded write commits only while an active membership names the caller for each required key. A lock timeout returns `503 service.unavailable`. A writer may acquire a shared membership lock while a removal waits.
- BREAKING: Generate a unique partial index over the key and principal of active membership records, so a membership source holds at most one active row per key and principal and deactivating that row always ends the access it gave. A successor package builds it for existing membership declarations. Migration: before upgrading, deactivate or tombstone all but one active row for each key and principal in every membership source. Activation refuses with `breg.membership.duplicate-live-rows`, positioned on the source, until they are repaired.
- An idempotent replay of a Record write or Batch rechecks current membership for each written row. A member removed since the original request gets `412 precondition.failed`, not the stored response.
- Action availability answers for targets bounded by the record's own `id`.
- Grant the runtime role column-level row-lock privilege only where a compiled write grant needs to lock membership records and table-level update privilege is absent. A successor package reconciles the grant.
- BREAKING: Declare membership fields once on the membership Record type and use membership entries in `rowBoundaries`. Migration: Add `membership: {key, principal, active}` to the membership Record type and replace each authored `membershipBoundaries` entry with `{field, membership}` in `rowBoundaries`. The AccessExplanation schema accepts an empty claim array only when membership boundaries are present.
- Check membership and open-profile write admission with `breg.access.membership-import-unsupported`, `breg.access.membership-access-requirement-unsupported`, `breg.access.membership-hook-unsupported`, `breg.access.membership-timer-unsupported`, `breg.access.open-write-without-principal-boundary`, `breg.access.scopeless-membership-source-write`, and `breg.access.open-membership-principal-not-sub`.
- Proposal Start and lifecycle target grants accept membership entries in `rowBoundaries`. Caller Apply holds shared membership locks through the write. Proposal reads and lifecycle operations check current membership for the targets they authorize.
- A membership entry may name the protected Record type's own `id` when the membership key references that Record type. It bounds reads and Action or Proposal targets the plan only references. A write bounded by `id` is refused with `breg.access.membership-key-type`.
- BREAKING: A profile that a membership source bounds can no longer create that source's rows or write its key, principal or active field, unless the write carries a membership entry on the source's key over a different source, whether the project or a module declares the profile, refused with `breg.access.membership-source-write`. Writes that only remove authority (a fixed `active: false`, a tombstone, or a field the probe does not read) stay admitted. A membership source also cannot require consent from a consent record that membership bounds, refused with `breg.access.membership-source-recursive`. Migration: move the membership writes of a profile that is also bounded by that membership into a separate administrator profile, and select it for those writes.
- A Record type that declares membership may carry membership entries over a different membership source that has none of its own and no incoming read paths. Self-reference and longer chains stay refused with `breg.access.membership-source-recursive`.
- Add the organisation stewardship example: stewards manage an organisation's members through two Actions, bounded by a stewardship record that a registrar names and ends through jurisdiction-scoped Actions, which also register facilities and rename organisations.
- BREAKING: A grant bounded on a membership source's own rows, by claims or by a membership entry on a field other than the key, can no longer set that source's key or principal, and on an existing row can only set `active` to `false`. This covers Create, Batch, Import, Patch, and Action, Proposal and function-plan writes, refused with `breg.access.membership-source-key-write`. Unrestricted grants and grants bounded on the key are unaffected. Migration: set the key through an Action whose reference input targets the key's Record type under a target grant you scope, as the organisation stewardship example's `name-steward` does, or make the administrator's grant unrestricted.
- `tests/journeys.yaml` steps invoke a `concurrency: current-revision` Action without `preconditions`, as its HTTP contract requires.
- A `tests/journeys.yaml` Proposal `get` step may wait for automatic application with `waitSeconds`, from 1 to 60: `bregctl test` runs the built-in application executor and reads the Proposal again until the response matches the step's expectation, and fails the step with `fixture.proposal.wait-timed-out` when the time runs out. Steps without `waitSeconds` never run the executor. A Proposal `get` or `apply` step may also map an effect to a record capture with `captureResults`, taken from the application's result links, when that effect is the Action's only one on its Record type. The `minimal-directory` starter journey waits for its contact registration and reads the contact back.
- Observed membership refusals count under `membership` in `breg_request_refusals_total{check}` and in the refusal log. Generic precondition responses retain their existing body in both postures.
- A Proposal can carry one message thread between its party (the owner or the subject) and the office. An Action opens it with `execution.proposal.messages: {maximumCount}` (1 through 1000, default 200, counted for each side), with or without review, and without changing the Action revision, so Proposals in flight get the thread at activation. A grant's `message` operation reads and writes it; a message written under a party-bound entry is `from: party`, under any other grant `from: official`. Only a verified person acting for themselves reads or writes. Routes: `POST /v1/proposals/{proposal_id}/messages` (`If-Match`, `Idempotency-Key`, at most 2,000 UTF-8 bytes of text that displays as written: no control character but a line break or tab, a carriage return only before a line feed, and no reordering, zero-width or tag character), `GET /v1/proposals/{proposal_id}/messages` (newest first, with the thread's links, `limit` for page size and `cursor` for the preceding page's `nextCursor`) and `POST /v1/proposals/{proposal_id}/messages/read`. The thread opens at the first Submit and closes for writes when the Proposal is applied, rejected or cancelled. The Proposal document and `GET /v1/proposals/{proposal_id}/review-context?include=messages` carry a `messages` member; list items carry the thread summary. The batch review-context summary identifies the read position that supplied `unread` with `readerSide: party` or `readerSide: official` from the admitted thread grant. It carries no message text or links. New problem code `409 proposal.message-limit-reached`, new diagnostics `breg.proposal.message-grant-invalid` and `breg.proposal.message-count-invalid`.
- `tests/journeys.yaml` Proposal steps gain `transition: message`, which writes `text` to the thread under the step's captured condition and an idempotency key, and `transition: read-messages`, which marks the thread read through the newest message the captured document shows. Proposal steps may also expect `status` and `turn`.
- A message write advances the Proposal revision and ETag. Mark Read moves the caller's read position only when `through` points to a later message. Repeating Mark Read for the same or an earlier message leaves the position as it was. A move advances the Proposal revision and ETag only while the Proposal is open (`draft` or `submitted`). After writing a message or marking it read, refetch the Proposal ETag before the next conditional command. A reviewer whose profile holds the thread but not Get is answered with the thread alone while no review context is readable, between review rounds or after the Action changed. Thread activity never fences automatic application.
- An office message the party has not read makes it the party's turn, so `GET /v1/proposals?turn=party` lists the Proposal, while its `status` and every offered command stay as they were. `bregctl explain lifecycle` lists the new turn condition and advances to `v1alpha10`.
- BREAKING: the Proposal store gains the form entry and ask citation tables, a message table and one read position for each side on the Proposal state row, and the managed schema fingerprint changes with them. Migration: build and apply a successor package with this release; its activation adds them in place.
- An unchanged project can activate a successor of its sealed v0.51.0
  package when Base Registry Engine needs to upgrade the Proposal
  store. Use the active package as the baseline for the schema test,
  package, plan, and apply procedure. BReg checks both catalogs and
  retains existing Records and Proposals.

## 0.49.0 - 2026-12-01

- BREAKING: `bregctl data export` JSONL uses `recordId` and `revisionId` in place of v0.48.0's `recordIdentifier` and `revisionIdentifier`. Migration: Update export file consumers for both keys. Finish an in-progress export with the matching v0.48.0 `bregctl`, serving runtime, and compiled package before upgrading, or start a fresh output and checkpoint pair after upgrading. Convert archived exports on a separate copy to preserve any checkpoint digest.

- BREAKING: Registry Record envelopes use `revisionId` beside `recordId`, and `registryId`, `datasetId`, and `recordTypeId` in `meta`. Migration: update JSON and JSON-LD consumers, Rust record field access, and Node and Python code using these wire-shaped records. The new keys remain required.

- BREAKING: Statistical release lists accept `limit` and `cursor`. Migration: rename `$top` to `limit` and `$skiptoken` to `cursor`. In Python, rename `top=` to `limit=` and `skip_token=` to `cursor=`.

- BREAKING: The pre-1.0 Registry Record v1 profile, schema and context, batch items and results, and client bindings use `recordId` under their existing contract identifiers. Migration: rename `recordIdentifier` to `recordId`, use `record_id` for Python batch items and keyword arguments, recompile packages with the retired key in their OpenAPI artifacts, and replay stored ingestion receipts with the retired key before upgrading.
- BREAKING: Use hyphens in registry-owned problem and diagnostic codes. `action.evidence_failed` → `action.evidence-failed`, `action.guard_failed` → `action.guard-failed`, `action.handler_failed` → `action.handler-failed`, `breg.action.commit_guards.current-date-offset-invalid` → `breg.action.commit-guards.current-date-offset-invalid`, `breg.action.commit_guards.label-invalid` → `breg.action.commit-guards.label-invalid`, `breg.action.commit_guards.label-requires-reason` → `breg.action.commit-guards.label-requires-reason`, `breg.action.commit_guards.targets-bounds` → `breg.action.commit-guards.targets-bounds`, `breg.action.commit_guards.targets-duplicate` → `breg.action.commit-guards.targets-duplicate`, `breg.action.commit_guards.targets-field-encrypted` → `breg.action.commit-guards.targets-field-encrypted`, `breg.action.commit_guards.targets-field-unknown` → `breg.action.commit-guards.targets-field-unknown`, `breg.action.commit_guards.targets-input-unknown` → `breg.action.commit-guards.targets-input-unknown`, `breg.action.commit_guards.targets-reference-required` → `breg.action.commit-guards.targets-reference-required`, `breg.action.commit_guards.targets-value-invalid` → `breg.action.commit-guards.targets-value-invalid`, `external_view.incomplete` → `external-view.incomplete`, `hook.causation.child_missing_parent` → `hook.causation.child-missing-parent`, `hook.causation.child_not_chained` → `hook.causation.child-not-chained`, `hook.causation.child_own_parent` → `hook.causation.child-own-parent`, `hook.causation.hop_beyond_ceiling` → `hook.causation.hop-beyond-ceiling`, `hook.causation.invalid_id` → `hook.causation.invalid-id`, `hook.causation.root_carries_parent` → `hook.causation.root-carries-parent`, `hook.causation.root_not_own_root` → `hook.causation.root-not-own-root`, `hook.declaration.abi_missing` → `hook.declaration.abi-missing`, `hook.declaration.abi_unknown` → `hook.declaration.abi-unknown`, `hook.declaration.before_phase_remote_handler` → `hook.declaration.before-phase-remote-handler`, `hook.declaration.id_duplicate` → `hook.declaration.id-duplicate`, `hook.declaration.id_empty` → `hook.declaration.id-empty`, `hook.envelope.bad_shape` → `hook.envelope.bad-shape`, `hook.envelope.invalid_revision` → `hook.envelope.invalid-revision`, `hook.envelope.not_canonical` → `hook.envelope.not-canonical`, `hook.envelope.not_canonicalizable` → `hook.envelope.not-canonicalizable`, `hook.envelope.not_strict_json` → `hook.envelope.not-strict-json`, `hook.envelope.payload_too_large` → `hook.envelope.payload-too-large`, `hook.envelope.time_not_normalized` → `hook.envelope.time-not-normalized`, `hook.message.bad_shape` → `hook.message.bad-shape`, `hook.message.not_canonical` → `hook.message.not-canonical`, `hook.message.not_canonicalizable` → `hook.message.not-canonicalizable`, `hook.message.not_strict_json` → `hook.message.not-strict-json`, `hook.message.output_too_large` → `hook.message.output-too-large`, `hook.proposal.action_not_found` → `hook.proposal.action-not-found`, `hook.proposal.action_without_handler` → `hook.proposal.action-without-handler`, `hook.proposal.answer_conflict` → `hook.proposal.answer-conflict`, `hook.proposal.answer_refused` → `hook.proposal.answer-refused`, `hook.proposal.binding_refused` → `hook.proposal.binding-refused`, `hook.proposal.boundaries_unsatisfiable` → `hook.proposal.boundaries-unsatisfiable`, `hook.proposal.document_refused` → `hook.proposal.document-refused`, `hook.proposal.envelope_refused` → `hook.proposal.envelope-refused`, `hook.proposal.handler_refusal` → `hook.proposal.handler-refusal`, `hook.proposal.input_refused` → `hook.proposal.input-refused`, `hook.proposal.mutation_refused` → `hook.proposal.mutation-refused`, `hook.proposal.no_principal` → `hook.proposal.no-principal`, `hook.proposal.no_visible_results` → `hook.proposal.no-visible-results`, `hook.proposal.observer_only` → `hook.proposal.observer-only`, `hook.proposal.outcome_refused` → `hook.proposal.outcome-refused`, `hook.proposal.package_unavailable` → `hook.proposal.package-unavailable`, `hook.proposal.precondition_failed` → `hook.proposal.precondition-failed`, `hook.proposal.precondition_refused` → `hook.proposal.precondition-refused`, `ingestion.chunk_mismatch` → `ingestion.chunk-mismatch`, `ingestion.profile_mismatch` → `ingestion.profile-mismatch`, `ingestion.receipt_erased` → `ingestion.receipt-erased`, `ingestion.run_blocked` → `ingestion.run-blocked`, `ingestion.run_not_open` → `ingestion.run-not-open`, `postgres.autovacuum.not_inspected` → `postgres.autovacuum.not-inspected`, `postgres.baseline.not_inspected` → `postgres.baseline.not-inspected`, `postgres.connections.not_inspected` → `postgres.connections.not-inspected`, `postgres.connections.pool_over_half` → `postgres.connections.pool-over-half`, `postgres.pg_stat_statements.not_inspected` → `postgres.pg-stat-statements.not-inspected`, `postgres.pg_stat_statements.unavailable` → `postgres.pg-stat-statements.unavailable`, `postgres.track_counts.not_inspected` → `postgres.track-counts.not-inspected`, `postgres.track_counts.off` → `postgres.track-counts.off`, `proposal.review_result_mismatch` → `proposal.review-result-mismatch`, `proposal.submission_expired` → `proposal.submission-expired`, `query.cursor_invalid` → `query.cursor-invalid`, `query.filter_required` → `query.filter-required`, `request.access_reason_required` → `request.access-reason-required`, `resource.not_found` → `resource.not-found`, `runtime.field_encryption.unavailable` → `runtime.field-encryption.unavailable`, `runtime.not_ready` → `runtime.not-ready`, `statistical_dataset.domain_violation` → `statistical-dataset.domain-violation`, `statistical_dataset.release_refused` → `statistical-dataset.release-refused`, `statistical_dataset.version_conflict` → `statistical-dataset.version-conflict`, `statistical_dataset.version_withdrawn` → `statistical-dataset.version-withdrawn`, `unsupported.media_type` → `unsupported.media-type`. Migration: match the new codes.

- BREAKING: Record type lookup declarations, compiled snapshots, and export reports use `lookups`. Source preparation reports one `lookup` and takes `--lookup`. Migration: finish any pending source preparation with its matching release, replace `selectorProfiles` with `lookups`, `selectorProfile` with `lookup`, and `--selector-profile` with `--lookup` in authoring and tooling, refresh module locks, then build an initial package for a fresh database.
- BREAKING: BReg Manifest projections accept a list of public services.
  Migration: rename `manifestProjection.publicService` to
  `manifestProjection.publicServices` and wrap the existing object in a list.
- BREAKING: Remove the duplicate `/healthz` liveness probe route. Migration: rename `/healthz` probes to `/health`.

- BREAKING: BReg MCP gateway refuses a runtime configuration file that another account can change. Migration: make the file and its directories owned by root or the runtime account and not writable by others.
- BREAKING: BReg review page refuses a runtime configuration file that another account can change. Migration: make the file and its directories owned by root or the runtime account and not writable by others.
- `bregctl generate identity-facts` refuses runtime configuration with
  assertion issuers, which hosted identity generation cannot configure into
  the registry yet. Generate facts from the runtime file the server runs.
- `bregctl provision` accepts `database.transport: loopback-plaintext` from the runtime file using the runtime's loopback host rule in both postures, and refuses `private-network-plaintext` execution (`platform.provision.transport-unsupported`).
- BREAKING: HTTP 401 answers for bearer authentication now carry `WWW-Authenticate: Bearer`, and the `authentication.refused` problem `detail` changed from `"The bearer credential is missing or refused."` to `"The bearer token or delivery signature was not accepted."`. Migration: Clients that matched the old `detail` text must match the HTTP 401 status and the `authentication.refused` `code` instead.
- BREAKING: A verified caller refused by profile admission on a served route receives `403 profile.not-authorized`. When `accessProfile` is omitted, BReg uses the sole admitting profile or an admitting route default. If several profiles admit and none is the route default, BReg returns `400 access-profile.ambiguous` with their sorted IDs in `accessProfiles`. Migration: Update clients to select a profile explicitly when required. After Proposal route admission, a missing or inaccessible Proposal returns `404 resource.not-found`. A mixed review-context batch keeps each visible item and marks inaccessible or missing items as `concealed`.
- BREAKING: BReg reads named issuer entries under `authentication.oidc.issuers`. Migration: Move the former members of `authentication.oidc` into one entry under `authentication.oidc.issuers.<id>`. Keep `authentication.authorityClaims` alongside `authentication.oidc`.
- Set `authentication.oidc.issuers.<id>.accessProfiles` to limit an issuer entry's tokens to the listed compiled profiles.
- `bregctl provision` no longer requires `package.root` to exist on disk, so operators can provision the database before building the package.
- BREAKING: Use `dev.yaml` for local BReg development. The `dev-clients.yaml` (`BRegDevClients`) format and its schema have been removed, and `bregctl check` refuses any project or file that retains it with `breg.check.retired-development-file`. Migration: move people, bindings, and seeds to `dev.yaml` (using `externalBreg.hooks`, `bindings.bregReviewAuthority` or `externalBreg.reviewAuthority`, `externalBreg.taskGrant`, and `issuer` or `externalJwksUri` where needed), move `destinations.hooks`, `evidenceProviders`, `reviewAuthorities`, `taskGrantStatus`, `secretProviders`, and `issuer` settings to the BReg runtime configuration, and remove the retired file.
- Record each authenticated caller under the issuer that verified its token when more than one issuer entry is configured, separating idempotency keys, proposal ownership, ingestion-run creators, read cursors, strong ETags, stored provenance, and audit pseudonyms per issuer while keeping single-issuer deployments byte-identical (moving from one issuer entry to more changes callers' audit pseudonyms, like rotating the audit hash key). Locate issuer-entry configuration and key-source refusals at the offending entry, refuse differing audiences across issuer entries when task-grant status is configured, and document WWW-Authenticate: Bearer on every bearer 401 response in generated OpenAPI.
- BREAKING: in `breg-mcp` runtime configuration, issuer configuration now lives in a map. Migration: Move `resourceServer.issuer`, `resourceServer.jwksSource`, `resourceServer.allowInsecureHttp`, `resourceServer.algorithms`, `resourceServer.allowedClients`, `resourceServer.scopeClaim`, and `resourceServer.maximumTokenLifetimeSeconds` to `resourceServer.issuers.<id>.*`, with a required `audience` per entry.
- BREAKING: in `breg-mcp`, tokens carrying only OpenID Connect scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`) and no declared `actorKind` or `clientActorKinds` receive HTTP 403 `forbidden` (`actor-kind`) before scope checking runs. Migration: Configure `actorKind` or `clientActorKinds` on the issuer entry to admit them.
- Production `breg-mcp` refuses bearer access tokens carrying `registry_posture: "development"` with `401` and problem code `platform.task-grant.development-assertion`. In development posture, pre-tool RFC 9457 refusal bodies include `failedCheck` naming the failed check.
- BReg examples recover exact pending requests after a kept development run restarts on a new loopback port.
- Run-backed `bregctl examples` and `bregctl prepare-source` refuse an explicit production posture before reading run state.
- `breg-review` refuses repeated `--posture` flags, including flags on both sides of `serve`.
- BReg Review reports its loopback HTTP sign-in issuer as an explicit production setting.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- BREAKING: `bregctl dev start|stop|token|grant|export-client|events|prepare-source` and
  `bregctl __dev-supervisor` were removed. Migration: Use `rstack dev` for local BReg runs and pass
  the ready run ID to `bregctl examples run --run-id` or `bregctl prepare-source --run-id`.
  `bregctl check --file` no longer accepts `BRegDevState`, `BRegDevPreparedSource`, or
  `BRegDevSourceTransition` documents.

- The published runtime schema types each `authentication.oidc.issuers` key as a local identifier (`propertyNames: {$ref: LocalId}`), as the other products' issuer maps do.


- BReg accepts development attachment storage and verifier responses when the runtime declares development.

- Production BReg returns HTTP 401 with `platform.task-grant.development-assertion`
  for a verified development bearer token, including when it carries no task
  grant. The BReg client recognizes this refusal as a typed problem.

- `bregctl status` reports an error with code `platform.activation.posture-mismatch` from the database state row and exits 1 on mismatch.
- The JSON status report for a posture mismatch carries `ok: false` and `status: domain-refusal`. It includes available activation ledger details.
- `bregctl doctor` includes the recorded posture mismatch alongside startup refusals for maintenance or a different active digest.
- Successful development `bregctl plan` and `bregctl apply` report development settings in text and in the JSON `diagnostics` array.
- A package verification refusal reported alongside a posture refusal points to `arguments` when `--package` supplied the candidate.

- `bregctl provision` reports all runtime posture refusals and includes the resolved `posture` in JSON.
- BREAKING: Rust client configurations take a peer policy in `BaseRegistryClientConfig::new`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.

- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, the database connection goes to the numeric addresses its host check accepted at startup. A host name such as `localhost` is no longer looked up again for each connection, so a later, different answer cannot send the connection to an address that was not checked.
- Under `database.transport: loopback-plaintext` or `private-network-plaintext`, a keyword connection string host written as an IP address in brackets, such as `host=[::1]` or `host=[127.0.0.1]`, is skipped when the transport otherwise permits it and the driver would dial it, as the driver itself fails that entry and tries the next. When no other host is left, the connection is refused when it is configured, with `platform.database.bracketed-host` naming the address. Write `host=::1`. When a keyword host has an authored `hostaddr`, the connection still uses that `hostaddr`. A bracketed IPv6 address in a URL, such as `postgresql://app@[::1]/registry`, still works.

- `bregctl init` writes a plan and journey for `rstack dev`, including projects derived from PublicSchema.
- BREAKING: an `attachmentStorage` or `attachmentVerification` URL over https
  whose host name answers a loopback, link-local, `0.0.0.0` or cloud metadata
  address is now refused at every request, so attachment uploads and
  verification fail. Before, such a name was followed wherever it answered.
  An https URL whose host is a cloud metadata or always-denied address
  literal is refused at startup. To reach a store or a verifier on the same
  host, write `https://localhost:<port>` or a loopback literal such as
  `https://127.0.0.1:<port>`, both admitted. `http://localhost` is now
  accepted beside the loopback literals.
  An https URL whose address literal, or an address its name answers, is an
  IPv4-compatible (`::/96`) or 6to4 (`2002::/16`) IPv6 address carrying a
  loopback, link-local, `0.0.0.0` or cloud metadata IPv4 address is now
  refused. Migration: Write the store's or verifier's own IPv4 or native
  IPv6 address, or a name that answers one.

- Proposal applicants can answer mirrored review asks with text and cited additions.
  The independent `answer` grant and promoted link bind the command to the current
  submission and ETag. Open asks derive `awaiting-party` status. Answer delivery
  sends only subject and stored time under the producer credential, with its own
  recovery deadline. Human reviewers read answers and cited verified files live
  from `context.asks`, even without an authored additions context field.
  Agents, standing or task-granted, delegated reads and services receive no
  answers and cannot download cited files, and the batch review-context read
  carries no asks. Applicant pages must explain that disclosure before answering.
- BREAKING: Proposal documents gain `asks` and the availability reasons
  `ask-answered`, `ask-closed` and `ask-due-passed` (all `receipt-only`).
  Migration: Update strict Proposal clients to accept these members and reasons.
  Per-version erasure plans count questions, answers and citation references.

- BREAKING: Proposal slot uploads now answer `413 attachment.too-large` and
  `415 attachment.content-type`, matching supporting-document additions.
  Migration: Match the new size and media-type codes in upload error handlers.
- Submit and its link share the stored-file check before planning or identifier
  reservation. Pending verification answers `409 attachment.verification-pending`
  with `attachment-pending` / `refresh`; a rejected optional file answers
  `422 attachment.verification-rejected` with `invalid-input` / `correct-input`.
  A rejected required file counts as empty. Problems disclose only the slot
  location, including to a caller who cannot read the file metadata.

- Proposal routes declare problem bodies in generated OpenAPI. Submit with an
  empty required attachment slot answers `422 attachment.required`, naming the
  slot in `fieldPath`. Its link is unavailable with `attachment-required` and
  recovery `correct-input`, including for write-only slots. An uploaded file
  enables Submit once it passes any configured verification. Update BReg clients
  for the added codes and availability reasons.

- BREAKING: Proposal documents serve the closed display `status` from the same rule as
  `turn`. Revise and Rebase preserve approved and processing submissions:
  their unavailable links name `application-pending` with recovery `refresh`,
  and the commands answer 412. Draft Rebase and party recovery remain available.
  `bregctl explain lifecycle` advances to `v1alpha9`, listing status conditions
  alongside turns. Migration: Update BReg clients to accept the additional Proposal member
  and availability reason. Proposal link checks propagate unexpected failures.

- BREAKING: Proposal hooks without a `transitions` filter also receive `added`, `asked`
  and `answered` (`proposal.added`, `proposal.asked` and `proposal.answered`).
  Migration: Update receivers to accept those events or configure an explicit transition filter.
- Declaring or changing an `additions` slot changes the Action revision.
  Previously submitted Proposals must Rebase and Submit again for fresh review.
  Additions require required review. Each accepted file consumes a count place
  for its submission, and this release has no addition removal operation.
  BReg trusts the declared media type as for other attachments and serves
  downloads as attachments with `nosniff`.

- Proposal Actions can declare one bounded `additions` slot for supporting files
  during an open review. The independent `add` grant uses `writableAttachments`.
  Get uses `readableAttachments`. Each addition changes the Proposal ETag while
  keeping the submission version and frozen effects unchanged. Review context
  can project an `additions` field, and hooks can observe `proposal.added`.

- BREAKING: the compiler refuses a Proposal grant that holds `edit`, `revise`
  or `rebase` unless its `readableInputs` cover every input it may write
  (`writableInputs`, or every declared input when absent), with
  `breg.proposal.input-write-unreadable`. With the existing rule for inputs
  outside `writableInputs`, such a grant reads every declared input. Migration: Add the
  named inputs to `readableInputs`, and `get` if the grant lacks it, because
  `readableInputs` requires Get. An agent profile without a task grant is
  exempt.

- Every Proposal command response, attachment uploads and removals included,
  carries `decision` and `input` as a Get by the same caller would serve them
  right after the command, so a client need not read the Proposal again. A
  profile without Get on the Proposal gets neither. Attachment metadata on a
  command response follows the same Get check. A replay returns the stored
  response and records the `proposal-review-public-reason` audit marker when
  that response holds a public reason. A command receipt stored before this
  release replays without the two members. The idempotency binding covers the
  grant's `readableInputs` when it names any, so after a package narrows them
  an earlier key conflicts instead of replaying a withheld input.

- The Proposal attachment download declares its 200 response as `*/*`, the
  stored file's own media type, instead of `application/octet-stream`.
  Generated clients that switch on the declared response type regenerate.

- BREAKING: BReg signs every URL hook delivery with Standard Webhooks. The
  POST carries `webhook-id`, `webhook-timestamp` and `webhook-signature`, an
  HMAC-SHA-256 over the id, the timestamp and the exact body. It no longer
  sends the Version 1 headers or `Idempotency-Key`. A retry or a replay keeps
  the same `webhook-id`, so a receiver treats it as the delivery's identity.
  Each hook destination names its own key with `hmacSha256KeyRef`, 32 to 64
  bytes. To rotate, keep the old bytes behind `previousHmacSha256KeyRef` and
  write new bytes behind the current reference. BReg then sends both
  signatures, the current one first. `bregctl hook sample` renders a Standard
  Webhooks request. Migration: Configure a key for each URL destination and update
  receivers to verify Standard Webhooks and use `webhook-id` for deduplication.

- BREAKING: a review authority that sends completion notifications declares a
  `completion` block with its own key, and BReg authenticates each notification
  with Standard Webhooks. The `Registry-Recipient-Binding` header only selects
  the authority's key. BReg refuses a timestamp more than 300 seconds from its
  clock and keeps one completion per authority and `webhook-id` for the
  authority's recovery window. A first `bregctl apply` now needs the review
  authority credentials and completion key files to resolve. Migration: Configure
  the completion key and update the producer to send signed completions with
  `Registry-Recipient-Binding`.

- BREAKING: startup, `bregctl doctor`, `bregctl plan` and `bregctl hook drain`,
  `list`, `replay` and `discard` refuse a key whose bytes equal another
  destination's or review authority's key, previous keys included. The refusal names both paths and
  says how to give the second one its own key. A previous key equal to its own
  current key gets its own refusal with the rotation order. Migration: Give every
  destination and completion authority distinct current and previous keys.

- `rstack dev` writes a separate delivery key for each compiled hook destination.

- BREAKING: `bregctl check` without a declared posture reports development
  settings as errors. Migration: Pass --posture development, or set REGISTRY_STACK_POSTURE, when checking a laptop file.
- BREAKING: `bregctl package --local` is removed. Migration: Use bregctl package --posture development.
- BREAKING: `bregctl apply` and `plan` refuse a database activated in the
  other posture, and `status` and `doctor` report it. The activation ledger
  records posture, and existing databases read as production. Migration:
  Recreate development databases and apply the package with development declared. For a managed development run, run `rstack dev stop RUN_ID --clean`, then `rstack dev start PROJECT`.
- `bregctl check`, `test`, `plan`, `apply`, `status`, `doctor`, `verify`,
  and the migration commands accept `--posture`. Their JSON reports include
  the resolved posture and its source. `provision` accepts the declaration
  and uses the shared provisioning report format.
- `bregctl doctor` no longer reports `authentication.insecure-http`.
  Development settings appear in its advisories and startup lists them.
  A posture mismatch appears in the normal doctor report, including
  `checked`, `roleMode`, `diagnostics`, and `advisories`. Doctor exits 0 when
  its other checks pass. If a later check fails, doctor keeps the posture
  finding beside the refusal. `status` and `doctor` locate it at `/database`.
- `bregctl migration reconcile` and the timer operator report
  `platform.activation.posture-mismatch` when the recorded posture differs.
- `bregctl verify`, `migration explain`, runtime-bound `diff`, and runtime-backed
  generation include accepted development settings in their success diagnostics.
- Hook listing and Proposal retention include accepted development settings
  in human output and the JSON `diagnostics` member.
- Hook listing, drain, replay, discard, Proposal retention, and idempotency
  retention preserve runtime posture refusal codes, pointers, and remedies.
- Hook operations, external projection maintenance, import authority commands,
  instance claim commands, and operator identity checks report
  `platform.activation.posture-mismatch` at `/database` when they detect a mismatch.
- `bregctl generate odrl` refuses an incompatible `--runtime-config` selector
  with `generate.arguments` before writing output.
- `bregctl data import`, `data runs list`, `data runs cancel`,
  `statistics publish`, and `statistics withdraw` now accept `--posture`.
  These commands and `data export` accept development peers in development.
  In production, a development peer produces `data.export.development-peer`,
  `data.import.development-peer`, `data.runs.list.development-peer`,
  `data.runs.cancel.development-peer`, or `statistics.development-peer`.
- BReg accepts development Evidence and Review peers when its own posture is
  development. Production BReg refuses those peers.
- `bregctl mcp check`, `mcp serve`, `review check`, and `review serve` accept
  `--posture` and pass the resolved declaration to the supporting service.
- Production `package`, `test`, and `migration draft` refuse a
  `--baseline-package` with group- or world-writable files and report
  `package.baseline.permissions-refused`.
- Runtime configuration refusals that contain a posture diagnostic place
  recovery instructions in each JSON `suggestedAction` and omit the recovery
  suffix from each diagnostic message.
- Production startup reports a refused package as `startup.package.refused`
  at `/package/root` alongside any runtime posture refusals. The startup
  headline states that the deployment posture was refused.
- `doctor`, `plan`, and `apply` collect runtime and selected package posture
  refusals in one report.
- Malformed loopback HTTP public origins and loopback HTTP origins carrying a
  path prefix report `breg.runtime.invalid-listener` in either posture.

- BREAKING: Production is the default posture. It refuses
  `authentication.oidc.issuers.<id>.allowInsecureHttp: true` in place of the former startup
  warning. It also refuses `authentication.oidc.issuers.<id>.jwksSource.type: test-issuer`,
  `audit.hashKeyCustody: development-generated`, `fieldEncryption.provider.type: local-file`,
  a placeholder `canonicalBaseIri` and a loopback HTTP `/listener/publicOrigin`.
  Non-loopback HTTP public origins are refused in either posture with
  `breg.runtime.invalid-listener`. Migration: Use production
  settings for deployments and declare `REGISTRY_STACK_POSTURE=development`
  or `--posture development` for local runs that need these settings.
- BREAKING: `identity.databaseInitializationEnvironment` is retired. Migration:
  Delete the key and recreate a development database as described above if
  the key said `local` and you use the database in development.
- BREAKING: The loopback event destination profile is now `loopback-http`.
  Migration: Write `networkProfile: loopback-http` in place of
  `loopback-development-http`.
- BREAKING: `breg.posture.placeholder-identity` replaces
  `breg.registry.canonical-base-iri-reserved`. `platform.database.test-only-plaintext`
  replaces `breg.runtime.plaintext-database`. The
  `breg.runtime.environment-identity-conflict` code is removed. Migration: Update scripts
  that match the old codes.
- `/ready` includes `posture` and `developmentSettings`. Probes can keep
  checking the status code.
- The audit line's existing `posture` member can now be `development`.
  The activation audit record body also gains a `posture` member.
- Development responses carry `Registry-Posture: development`. A development
  runtime accepts a development task-grant peer.
- BReg omits HSTS on development loopback listeners. Production keeps HSTS
  on every API listener, including a loopback bind behind a TLS proxy.
- PostgreSQL supports `database.transport: loopback-plaintext` in either posture
  and `private-network-plaintext` in development.

- Under `accessTokenType: JWT`, a token that carries an ID-token marker (`nonce`, `at_hash`, `c_hash`, `s_hash`, or a `typ` claim of `ID`) is refused at the token-type check.

- A `rowBoundarySets` member declares a named list of row boundaries once
  per project or module file. A grant, an Action or Proposal target, or a
  Record type's `accessRequirements` writes
  `rowBoundaries: {rowBoundarySet: <id>}` and gets the list. Each grant still writes its own `rowBoundaries`,
  and omitting it is still refused. A set holds at least one boundary and is
  never `unrestricted`. A reference to an undeclared set is refused with
  `breg.row-boundary-set.reference-invalid`. The compiled package is the
  same as one that writes each list inline.

- A date guard can shift the registry-local date by whole calendar months
  with `currentDateOffsetMonths` (-12000 to 12000), beside
  `currentDateOffsetDays`. It requires `currentDate` and cannot be combined
  with the day offset. The day of the month is kept and clamps to the last
  day of a shorter month. A shift outside years 1 to 9999 fails the guard
  closed.

- A commit guard with a `reason` can carry a `label`, constant display text
  of at most 256 bytes. It is returned where `guardReason` is: as `detail`
  of `412 action.guard-failed` for an Action or a Proposal Submit or Apply,
  and as `guardLabel` in the availability response. A guard the caller
  cannot read still answers the fixed `precondition.failed`.

- An immediate Action can declare
  `execution: {mode: immediate, concurrency: current-revision}`. The caller then sends no condition and no
  `preconditions`. BReg evaluates the commit guards against the Record it
  locks and patches that row. `bregctl check` refuses the Action unless
  every Record it patches has an `equals` or `isNull` guard its own write
  makes false, and refuses a `revision: unchanged` guard, a function plan
  that writes an existing Record, and caller-supplied values written into an
  existing Record. A Proposal cannot declare `concurrency`.

- `bregctl migration draft` writes `descriptor.json` and `rehearsal.json`
  under `<output>/modules/<module>/migrations/<id>` for a successor whose
  changes are access or disclosure changes that alter no table, column or
  index, beside any compatible-additive changes (such as an optional field)
  that BReg applies through its own additive plan and a reviewed migration
  never covers. It measures the schema fingerprint and PostgreSQL major on the
  disposable database and binds them to the verified baseline package. It
  refuses, before reading the runtime configuration, when nothing needs
  review (`migration.draft.nothing-to-review`), a change needs SQL
  (`migration.draft.sql-required`), the module is unknown
  (`migration.draft.module-unknown`), the directory exists
  (`migration.draft.output-exists`), the identifier is not a local id
  (`migration.draft.id-invalid`), or `--output` is not a safe absolute path
  (`migration.draft.output-invalid`). It never overwrites.

- Migration note: registry revisions change on upgrade because the
  availability response schema gained `guardLabel`. A package built before
  this release is a new revision, so rebuild, test and package successors.

- A secret file BReg refuses at startup reports the check that failed and
  its fix under `breg.runtime.secret`, instead of one fixed sentence.

- `bregctl provision` creates the PostgreSQL objects a Registry needs, from the
  two database URLs in its runtime file and an administrator URL read from
  `--admin-url-file` or `--admin-url-env`. It creates or adopts the migration
  and runtime login roles, each with no privilege beyond `LOGIN`, and the
  database, closed to `PUBLIC`. Both roles get `CONNECT` on the database. It
  installs `btree_gist` and creates the five managed schemas, each owned by
  the migration role and closed to `PUBLIC`. The runtime role gets nothing
  else, and no `USAGE` on `public`: `apply` grants the rest. With `--package`
  and a package that needs PostGIS, it also installs PostGIS in
  `registry_spatial_ext` (the step that needs a superuser), creates the
  `<runtime role>__spatial_bbox` role, makes the migration role a member of
  it, and grants `USAGE` on that schema to the migration, runtime and bbox
  roles. `--print-sql` connects to nothing and prints the script, which holds
  `\password` prompts and no password. Running the command again creates only
  what is missing, and it refuses a role that exists with other attributes.

- BReg counts the requests it refuses by the check that refused it, in
  `breg_request_refusals_total{check}`, published at zero for every check from
  the first scrape. Each refusal writes one `request refused` line at `INFO`
  level with `failed_check` and the request's trace id, at most five lines per
  check per minute. That line replaces the authentication refusal line that
  carried a `stage` field. A request answered `404 resource.not-found` because
  the caller may not see the target counts under the rule that hid it, and so
  does a write refused as outside the caller's boundary. A batch of Proposal
  review contexts answers `200` and counts each concealed item once. An expired
  task grant counts under `task-grant-expired`, a grant bound to another client
  or resource under `task-grant-binding`, and a grant token with no `iat`, an
  `iat` ahead of the clock or an `exp` not after `iat` under
  `task-grant-claims`. A `412` for a stale version and an unknown route are not
  counted. A failed field guard counts under `action-guard`, also when it
  answers the generic `412`. A refusal on the `scope` check also names the
  claim that carries scopes, the scope the operation needs and the access
  profile, each as the configuration or package declares it. The line never
  names a scope the token held. Counting and logging do not change refusal
  statuses, headers or production bodies. Development refusal bodies add
  `failedCheck`.

- BReg MCP and BReg Review accept BReg responses marked `Registry-Posture: development` when they run in development. Production refuses marked responses.
- BREAKING: the BReg MCP gateway (`breg-mcp`) and the review page
  (`breg-review`) default to production when no posture is declared.
  Production refuses every development-only setting at startup, and `check`
  lists each one with its code and pointer. `check` also takes `--production`.
  Migration: for laptop and test runs, start with `rstack dev`, set
  `REGISTRY_STACK_POSTURE=development`, or pass `--posture development`.

- BREAKING: in production the BReg MCP gateway refuses plain HTTP in
  `resourceServer.resource`, `resourceServer.issuers.<id>.issuer` and
  `service.reviewBaseUrl`, on loopback too. It also refuses
  `resourceServer.issuers.<id>.allowInsecureHttp: true`, a `test-issuer` key source and
  `audit.hashKeyCustody: development-generated`. Development accepts each one
  and lists it. A plain HTTP issuer beyond loopback also needs
  `allowInsecureHttp` in development, and the finding
  `breg.mcp-runtime.plain-http-endpoint` at `/resourceServer/issuers/<id>/issuer` says so.
  Migration: publish the HTTPS URLs the chat host and the browser reach.

- BREAKING: in production the review page refuses an HTTP `publicOrigin`,
  an issuer whose discovery document names an HTTP `authorization_endpoint`
  (`breg.posture.review-http-authorization-endpoint` at `/signIn/issuer`),
  and `audit.hashKeyCustody: development-generated`. Plain HTTP transport to
  a loopback issuer still works in both postures. Migration: publish an
  HTTPS `publicOrigin`, and use an issuer that publishes an HTTPS
  `authorization_endpoint`.

- BREAKING: production sends HSTS and `Secure` cookies with `__Host-` names on
  every listener, including `loopback-plaintext` behind a same-host TLS
  proxy. Only development on a loopback listener omits HSTS, and only an HTTP
  `publicOrigin`, which only development accepts, drops `Secure` and the
  `__Host-` prefix. Migration: write `tlsTermination: loopback-plaintext` for
  a listener behind a TLS proxy on the same host.

- The BReg MCP gateway and the review page answer `/ready` with `posture` and
  `developmentSettings`. Probes that read only the status code see no change.

- BREAKING: BReg MCP and review page audit lines carry `posture`, and their
  development responses carry `Registry-Posture: development`. Migration:
  audit readers with a closed line parser accept the `posture` member, and
  production runtimes call production peers.

- BREAKING: the Rust API builds a runtime only from what
  `load_with_posture` returned. `registry_breg_mcp::runtime::build` and
  `registry_breg_review::router` are removed. Migration: Use
  `registry_breg_mcp::runtime::build_with_posture(config, posture, witness)`
  or `serve(config, posture, witness, shutdown)`, and
  `registry_breg_review::router_with_posture(loaded)` or
  `router_with_audit_writer(loaded, sink)`. Each refuses a witness that does
  not match the posture report, and in production each refuses a
  configuration whose `development_settings()` is not empty.
  `registry_breg_mcp::breg_binding` takes the witness after `service`.
  `ResourceServerConfig.resource` and `.issuer` are private: read them with
  `resource_url(witness)` and `issuer_url(witness)`, and `options(witness, ..)`
  returns a `Result`. `ServiceConfig.review_base_url` is private: read it with
  `review_base_url(witness)`. The review page's `RuntimeConfig::origin(witness)`
  and `redirect_uri(witness)` return a `Result`.

- The BReg MCP gateway and the review page read loopback the way every
  other service does. Under `development-loopback`, plain HTTP to the
  IPv4-mapped form of a loopback address, for example `[::ffff:127.0.0.1]`, is
  now accepted. The rest of `127.0.0.0/8`, `[::1]` and `localhost` were already
  accepted. `localhost.` and `*.localhost` stay refused. A
  static key set the BReg MCP gateway refuses is logged with the reason, and
  its startup code is unchanged.

- The Rust BReg client decodes `/health` and `/ready` answers that carry
  members besides `status`, and ignores them. `status` is still required and
  checked.

- BREAKING: The Rust, Node and Python hook verifiers in the BReg clients refuse a
  delivery time more than 300 seconds from the receiver clock, either way,
  with the new code `stale-delivery`. A receiver that passed nothing gets that
  window. Migration: Verify deliveries within the default window, set
  `maxSkewSeconds` (Python `max_skew_seconds`, 1 to 3600) sets another
  window, and `callerEnforcedFreshness: true` (Python
  `caller_enforced_freshness=True`) keeps the earlier behaviour of checking
  only that the time is well formed. Rust callers that build
  `BRegHookDelivery` as a struct literal add the `freshness` member
  (`BRegHookFreshness::default()` for the window).
- A pinned static key set (`authentication.oidc.issuers.<id>.jwksSource.type: static`)
  follows the shared public-key rule every product uses. Members BReg does not
  name, such as `x5c` or `ext`, and members beside `keys` no longer refuse the
  document. BReg still reads `use` and `key_ops`, and refuses a `use` other
  than `sig` and a `key_ops` other than `["verify"]`. A private or symmetric
  key member, a repeated member name, and a missing or repeated `kid` are still
  refused. When the shared rule refuses a key set, the startup log and
  `bregctl doctor` name the rule and, for a rule about one key, the key's
  position, and the refusal keeps the `startup.oidc.refused` code. A listener
  origin treats an IPv4-mapped
  loopback literal, such as `[::ffff:127.0.0.1]`, as loopback.

- Refused Record file downloads use the same attachment audit operation as
  served downloads, including refusals before database access. The slot suffix
  names only a declared slot. Caller-supplied undeclared names stay out of audit.
- A Record type can keep files. It declares write-once slots under
  `attachments`, each with `maximumBytes`, `contentTypes`, `classification`
  and `writeOnce: true`. The create effect of an immediate Action fills a slot
  from a file sent in the same request, under the request's new
  `attachments` member. The file commits with the record, its history, the
  idempotency receipt and any hook event, or nothing commits. Hook events
  never carry the bytes. A profile reads a slot only when its record grant
  lists it in `readableAttachments` beside `get`. The new
  `GET /v1/records/{route}/{record_id}/attachments/{slot_id}` route returns
  the stored bytes, the stored media type and a `Repr-Digest` header. Any
  other caller, a record outside the row boundary and an empty slot get the
  same 404. New problems are `attachment.slot-write-once` (409),
  `attachment.too-large` (413), `attachment.content-type` (415) and
  `attachment.digest-mismatch` (422). `bregctl check` refuses a request file
  on a patch effect, an Action with Evidence and a timer Action. An applied
  Proposal can also fill a record slot. The create or patch effect of a
  Proposal Action names the Proposal file to promote, as
  `"attachments": {"<record slot>": {"fromAttachment": "<Proposal slot>"}}`.
  The record slot then refers to the same stored bytes, so nothing is copied.
  The reference commits with the applied revision. An empty optional Proposal
  slot leaves the record slot empty. `bregctl check` refuses a promotion from
  a Proposal slot the Action does not declare, into a slot the target record
  type does not declare, from a Proposal slot that accepts a content type or
  size the record slot does not, into a record slot classified less
  restricted than the Proposal slot, and a second promotion into one slot of
  one record. Promotions and an immediate Action's request files are part
  of the Action's definition revision. When the record slot already holds a
  file, apply answers `409 attachment.slot-write-once` and nothing commits.
  When the Proposal file's verification is pending or rejected, apply
  answers `412 precondition.failed` and nothing commits. Invoke also refuses
  files whose stored verification verdict is already rejected. History erasure
  keeps current record files and clears attribution from erased revisions.
  The existing `history erase` request's `eraseFiles` member explicitly names
  slots to erase, including after their history is gone while coverage is ready.
  Undeclared or repeated slots are refused before any erasure.
  The report and `breg-history-erasure-audit/v4` entry count erased and kept
  file references and removed Proposal links. Erased Record and Proposal file
  references keep only their slot identity and erasure timestamp, with no
  file digest, media type or size. Bytes go once no record or
  Proposal refers to them. Proposal erasure keeps bytes a record refers to,
  including promoted files, and removes the rest. The Rust and Python
  clients gain `download_record_attachment`, and the Node.js client gains
  `downloadRecordAttachment`. A download reads at most 8 MiB unless the
  client's maximum response size is raised. The clients cannot yet send
  request files, so an immediate Action that declares attachments is not
  invocable from them.
- BREAKING: record file references live in the
  `registry_internal.registry_record_attachments` table, and the managed
  schema fingerprint changes with it. The fingerprint also covers a new index
  on the Proposal result rows by target record and revision, which record
  history uses to name the Proposal behind a revision. Migration: install the
  release on a fresh database.
- Every registry revision changes on upgrade, even for a project that
  declares no slots, because the problem code list in the generated OpenAPI
  document grew. Per-action contract revisions do not change. Operators who
  pin a registry revision update the pin.
- Record history names the Proposal that produced a revision. A revision list
  item and a revision detail gain an optional `proposal` member with
  `actionId`, `proposalId` and `submissionVersion`, derived from the existing
  Proposal result rows. The member appears only when the selected access
  profile could read that Proposal under its `get` grant, ownership and row
  boundaries. Otherwise the member is absent and the response is unchanged.
  A revision written by an immediate Action, a direct write, a batch or an
  import never carries it. Operator Proposal erasure keeps the link.
  Task-grant callers do not see it, and it disappears once a record the
  Proposal targeted is tombstoned. A link check that cannot finish answers
  `503 source.unavailable`. The generated OpenAPI document declares the member
  only for a registry with a Proposal Action, and the caller-filtered document
  only for a caller who would receive it.
- History erasure can erase a revision that an applied Proposal wrote. Before,
  the Proposal's result row still named the revision and the erasure rolled
  back. The erasure now removes that result row in the same transaction. The
  Proposal keeps its state and application, a current Proposal read leaves
  the erased revision out of `resultLinks`, and record history shows no
  Proposal link for it. A retry of the original apply by the same authorized
  caller with the same idempotency key still returns the receipt as first
  issued while the registry holds it. That receipt names the record and the
  revision number and carries no field values. `bregctl proposal-retention
  erase` removes it with the rest of the Proposal's detail, where the
  Action's retention mode allows it. A
  file the Proposal promoted at that revision is erased like any other record
  file. A Proposal read still requires the caller's row boundaries to hold
  every record the Proposal wrote.
- `bregctl generate evidence-source --public-check` exports the Source of an
  Evidence public check. Evidence compares the check code only after the
  Source returns a record, so this export states each fact's scalar type and
  nothing else, makes every fact optional, omits a missing, null or mistyped
  fact, and answers no match when the returned identity disagrees with the
  request. Content rules belong in the Evidence definition's derivation. The
  flag is one more member of the behaviour the pack version digests, so the
  export is another pack version. `--optional-fields` and `--require-value`
  are refused with it. The export also refuses a selection whose declared
  field bounds can exceed the 64 KiB lookup response limit. The default
  export is unchanged.
- `bregctl generate identity-facts` and `external-source-facts` now refuse
  `--optional-fields` and `--require-value`, which only `evidence-source`
  reads. They were accepted and ignored.
- The model explanation schema now declares `derivation` on a derived field:
  a non-empty string naming the derived relation the registry uses to work the
  field out when the record is read. `bregctl explain model` already emitted
  it. Stored fields still omit it.
- Each OpenAPI query profile (`x-registry-queryProfile` and
  `x-registry-queryProfiles`) now carries `requiredFilters`: the alternatives
  a list by that profile must satisfy, each a list of API property names. It is
  an empty list when the grant requires none.

## 0.48.0 - 2026-11-23

- BREAKING: `bregctl check` refuses an access profile that reads, filters or
  sorts a derived field when the profile cannot see every row the derived SQL
  links to on another Record type. The derived view runs under the caller's
  row security, so such a profile got a value computed from part of the data,
  with no error. The rule follows the derived relation, so reading one of its
  columns needs a grant on every other Record type its SQL reads. Each such
  grant needs `get`, `lookup`, `list`, `batch`, `revisions` or `snapshot`
  (`breg.disclosure.derived-reads-unreadable-source`). It must have the same
  `rowBoundaries`, in the same order, as the profile's grant on the Record
  type that owns the field, or on the root Record type of a read path. Fewer
  boundaries are refused too, because they see no rows rather than more. It
  must require no `requiredPurposes`, or every purpose that grant requires
  (`breg.disclosure.derived-reads-source-boundary`). A profile bounded by `id`
  cannot read a derived field over another Record type. SQL that reads its
  own Record type more than once, in a join, a subquery or a table expression
  used twice, counts that type as another Record type it reads. So does SQL
  whose key is not each row's own `id`, read from the Record type itself
  rather than through a table expression or subquery, and SQL that combines
  or picks among its rows with an aggregate, `GROUP BY` or `DISTINCT ON`,
  unless any `GROUP BY` or `DISTINCT ON` includes that `id`. Those refusals
  use `breg.disclosure.derived-reads-other-owner-rows` and name the rewrite:
  read the Record type once, in the top-level `FROM`, key on its own `id`, and
  group or pick `DISTINCT ON` by nothing or by that `id`. A derived
  field that reads its own Record type once, row by row, is unaffected. BReg
  cannot check that linked rows hold the same boundary values, so keep them
  consistent. A `record` disclosure condition that binds the reader on a
  Record type the SQL reads, and `membershipBoundaries` or `requireConsent` on
  the reader's grant on that type, leave rows out of the derived value. Each
  is reported as the finding
  `breg.disclosure.derived-reads-withheld-source-rows`, not refused, because
  the same grant governs the profile's direct reads. So is a grant with row
  boundaries on a Record type that a subquery referring to no column of the
  row reads: its value covers only the rows the reader sees, and is exact
  only for readers whose grant on that type is unbounded. BReg flags only a
  subquery inside an expression. It does not detect a join to a table
  expression or `FROM` subquery over rows not linked to the row, so keep such
  a derived field to readers whose grant on that type is unbounded.
  Migration: for each refusal, grant the profile `get` on the named Record
  type with only the link fields readable and the row boundaries the message
  names, or remove the derived field from the profile.
- BREAKING: `bregctl check` refuses derived SQL that applies `LIMIT` or
  `OFFSET` to the rows it returns, directly or through a table expression or
  `FROM` subquery (`breg.derived.sql-invalid`). The view runs under the
  caller's row security, so which rows got a value depended on which rows the
  reader could see. A correlated subquery in an expression may still use them
  to pick among one row's linked rows. A `FROM` subquery cannot use them, even
  when it is `LATERAL`. Migration: rank within an expression subquery, or
  remove the limit.
- BREAKING: `bregctl generate evidence-source` carries a fact field's
  declared `pattern` into the generated fact and response schemas, and states
  a decimal fact's declared precision and scale as a `pattern`. Every pattern
  the schemas carry also enters the export's `behaviorRevision`, so an export
  with a patterned or decimal fact gets a new pack version. A selector field's
  pattern stays out of the pack, because the generated lookup already requires
  the returned identity to equal the caller's input. The export refuses a fact
  field whose pattern uses a construct that PostgreSQL and Evidence read
  differently, such as `.` outside brackets, `\w`, `\s`, `\b`, `\x`, a POSIX
  class like `[[:alpha:]]`, a PostgreSQL-only anchor, an embedded option like
  `(?i)`, or an escaped backslash followed by `c` and a letter. It also refuses
  a pattern Evidence cannot compile. An export whose facts declare no pattern
  and include no decimal produces the same files and the same
  `behaviorRevision`. Migration:
  regenerate the export of a registry with a patterned or decimal fact and
  review the changed pack schemas and version on import. Rewrite a refused
  pattern with the characters spelled out, such as `[A-Za-z]` or `[^\n]`, or
  use a reviewed custom adapter.
- `bregctl generate evidence-source` accepts `--require-value FIELD=VALUE` and
  `--optional-fields A,B`, both naming fields already in `--fields`.
  `--require-value` lists the values a fact field may hold. Repeat it to allow
  several values for one field. A record holding any other value answers
  `no-match`, decided in the generated lookup before any fact is returned.
  A caller receives the same answer for a refused record and an unknown one.
  Only the Evidence audit record of a single request and the
  `evidence_source_lookups_total` metric record the difference (`no-match`
  versus `unresolved`).
  `--optional-fields` names facts a record may leave empty: a null value
  leaves the fact out of the answer and out of the fact schema's `required`
  list, and the lookup still matches. A key absent from the response stays a
  source protocol error. The command refuses a rule on a field that is not an
  exported fact, a value that does not fit the field's type, and a field that
  is both required to hold a value and optional. A value fits a boolean,
  int64, string, text, vocabulary, date, uuid or reference field. A date must
  be a calendar date, a uuid or reference must be lowercase and hyphenated,
  and no value may hold a control character. Either option, when set, enters
  the export's `behaviorRevision` as the lookup compares it, so `7` and `007`
  for an int64 are the same rule. An export that sets neither keeps the
  revision it had.
- `bregctl generate evidence-source` refuses an export whose generated schema
  file is larger than the 256 KiB Evidence reads a schema within. Evidence
  would refuse to load such a pack.
- `bregctl generate evidence-source` refuses `--require-value` values that
  make the generated lookup script larger than the 64 KiB Evidence reads a
  script within, as a few long text values can. Evidence would refuse to load
  such a pack.
- Hook conditions of `type: fields` accept `changedAny`, two or more fields of
  which at least one must change. `changed` keeps its meaning: every listed
  field must change. A condition sets one or the other, and both are valid only
  with the `patched` trigger. `bregctl check` refuses a one-field `changedAny`
  (`breg.event.when-changed-any-single`) and a condition that sets both
  (`breg.event.when-changed-ambiguous`), and applies the unknown-field and
  encrypted-field checks to `changedAny`. A module that does not use
  `changedAny` keeps its digest.

## 0.47.0 - 2026-11-21

- BREAKING: the project's `datasets`, `vocabularies`, `statisticalDatasets`,
  `reviewAuthorities`, `evidenceProviders`, `externalRecordTypes`,
  `externalProjections` and `externalViews` are mappings from each id to the
  rest of its entry. The old list shape is refused, and so is an `id` member
  inside an entry, with a message that names the mapping. A repeated key is
  refused at the repeating key. Migration: write
  `datasets: {registry: {display: ...}}` in place of
  `datasets: [{id: registry, display: ...}]`, and the same for each of the
  other seven. An entry with nothing else to say is `registry: {}`. Source
  pointers that `bregctl check` and `bregctl explain` report name the id in
  place of its position. Compiled output, explanations and the manifest
  metadata under `manifestProjection` keep their shapes. The project holds
  these collections sorted by id, so only `datasets` and `reviewAuthorities`,
  which a command used to list in the order the project wrote them, now list
  in id order. `bregctl init --from-model` and the consent module write the
  mapping, and `caseworkctl provider add` prints `accessProfiles` and
  `reviewAuthorities` fragments as mappings under the change path
  `accessProfiles/ID` and `reviewAuthorities/ID`.
- BREAKING: `actions` and `functions` are mappings from each id to the rest of
  its entry, in the project and in a module. The old list shape is refused, and
  so is an `id` member inside an entry, with a message that names the mapping.
  A repeated key is refused at the repeating key. Migration:
  `actions: {correct-name: {execution: ...}}` in place of
  `actions: [{id: correct-name, execution: ...}]`, and the same for
  `functions`. Source pointers that `bregctl check` and `bregctl explain`
  report name the id in place of its position. Compiled output keeps its array
  shape. A module's actions are now held sorted by id, so a command that listed
  them in the order the module wrote them lists them in id order. The lock
  digest of every module changes, even a module that declares no action or
  function, because a module now serializes `functions` as a mapping (`{}`
  when empty) where it serialized a list (`[]`). After converting, run
  `bregctl project lock` for each module.
- BREAKING: `accessProfiles` is a mapping from each profile id to the rest of
  its entry, as a pre-1.0 cleanup so a profile has one name and a duplicate
  cannot be written. The change covers the project's `accessProfiles` and the
  `accessProfiles` of a module's Record types and of its `extendRecordTypes`
  entries. The old list shape is refused, and so is an `id` member inside an
  entry, with a message that names the mapping. Migration: write
  `accessProfiles: {operator: {principalClaim: ...}}` in place of
  `accessProfiles: [{id: operator, principalClaim: ...}]`. `bregctl explain`
  keeps its output shape and lists profiles in id order, and the source
  pointers it reports name the profile id in place of its position.
  Two default profiles may no longer share an operation on one Proposal
  action (`breg.proposal.default-multiple`).
  `bregctl test --baseline-package` and `bregctl diff --runtime-config` refuse
  a baseline package built before this release, as does `bregctl plan` and
  `bregctl apply` over a database whose active package was. The refusal names
  the fresh-database path: recreate the database, build a package with this
  release, then run `bregctl apply --package DIR --initial`.
- `bregctl module add consent` refuses a project that already declares an
  access profile the module would generate, with
  `module.consent.profile-clash` naming the profile, in place of failing while
  it renders the project.
- BREAKING: `recordTypes` is a mapping from each Record type id to the rest of
  its entry, in the project and in a module. The old list shape is refused, and
  so is an `id` member inside an entry, with a message that names the mapping.
  A repeated key is refused at the repeating key. Migration:
  `recordTypes: {permit: {primaryDataset: ...}}` in place of
  `recordTypes: [{id: permit, primaryDataset: ...}]`. Source pointers that
  `bregctl check` and `bregctl explain` report name the Record type id in place
  of its position.
- BREAKING: `extendRecordTypes` is a mapping from the extended Record type to
  the extension, with no inner `recordType`, so a module extends a type once.
  The old list and an inner `recordType` are refused with a message that names
  the mapping. Migration: `extendRecordTypes: {entry: {fields: ...}}` in place
  of `extendRecordTypes: [{recordType: entry, fields: ...}]`.
- BREAKING: a project's `modules` lock is a mapping from each module id to its
  `version` and `digest`, and `bregctl project lock` writes it sorted by id.
  Migration: `modules: {core: {version: 0.1.0, digest: sha256:...}}` in place of
  `modules: [{id: core, version: 0.1.0, digest: sha256:...}]`. Run
  `bregctl project lock`.
- Every module digest changes with these conversions, because an empty
  `recordTypes: []` is now `{}` and every entry is keyed. After converting, run
  `bregctl project lock` for each module. Registry revisions change with them.
  A package built before this release is refused with a message that names the
  fresh-database path: recreate the database, build a package with this
  release, then run `bregctl apply --package DIR --initial`.
- BREAKING: BReg no longer reads the `entityId` member that packages compiled
  by v0.38.0 to v0.41.0 wrote in place of `recordType`. A database whose active
  BReg package was compiled by v0.41.0 or earlier can no longer be upgraded in
  place by this release. Recreate it. The package refusal names `entityId` and
  the fresh-database path.
- BREAKING: in the runtime configuration, `database.trustedRootCertificateRef`
  -> `database.caBundleRef`, as a pre-1.0 cleanup, to match the `caBundleRef`
  the other TLS blocks use. The old key is refused as an unknown key. The value
  is unchanged: a secret reference to the PEM CA bundle the connection trusts.
- The Evidence starter `evidence/starter/definitions.yaml.fragment` writes
  `functions` as a map keyed by the Function id, the shape `EvidenceProject`
  reads. Merge its entries into the project's `functions` map.
- An access profile record permission can set `requiredFilters`, a list of
  alternative `fields` sets that a `list` must pin with top-level `eq`
  predicates carrying a non-null value. A list or `$count` that does not is
  refused with `400 query.filter_required` before any query runs. The problem
  carries a `requiredFilters` member that names the acceptable sets as API field
  names, and a fixed `detail`. A continuation page cannot drop the criteria,
  because the signed cursor binds the first page's filter. `bregctl check`
  refuses a `requiredFilters` that has an empty alternative, repeats an
  alternative, has more than eight alternatives or an alternative of more than
  32 fields, names a field outside the same grant's `filterableFields` or one
  that cannot take `eq`, or sits on a grant without `list` or with
  `allowDataExport`, whose pages carry no filter. An empty
  `requiredFilters` is refused when the file is read, with
  `config.invalid-value`, so an author omits the key to put no criteria on
  lists. A field repeated within one alternative is refused the same way, with
  `config.duplicate-item`, and each alternative compiles in field order. Runtime metadata lists the
  alternatives beside `filterableFields`, the Rust client exposes
  `BRegQueryDescriptor::required_filters` and
  `BRegProblemCode::QueryFilterRequired`, and the OpenAPI problem enum gains
  `query.filter_required` and the Problem schema a bounded `requiredFilters`
  member, so a package's revision changes on rebuild. The OpenAPI declares that
  `400` on a list operation only where an admitted profile requires a filter.
  The ODRL export omits a list grant under `requiredFilters`, with the reason
  `required-filters`, and still exports its get. The key governs `list` only.
  Lookups, get, read paths and `snapshot` are unchanged.
- Runtime Action metadata (`GET /v1/registry`, `metadata/registry.json` and the
  OpenAPI `x-registry-action` extension) carries `execution.review` (`none` or
  `required`) and `execution.application` (`manual` or `automatic`) for each
  Proposal Action, so a host can explain what follows Submit. Immediate Actions
  carry neither. The review authority, source, policy and attempt limit stay in
  the build-time Action contracts. The members are additive within
  `metadataVersion: "2"`, and earlier clients ignore them. The Rust client
  exposes `BRegActionDescriptor::review()` and `application()`, returning
  `BRegActionReview` and `BRegActionApplication` with an `Unknown` variant for a
  value it does not recognise, and the `registry-stack-client` facade re-exports
  both. The Node.js and Python clients expose `review`
  and `application` on each Action as the served string, or `null` (`None`) when
  the server sends none, as an older server does.
- A Record type can declare `disclosureConditions`, a mapping from each condition id to the
  condition. Each is a conjunction of one to four literal
  tests on the record's current values, and withholds the whole record (`withhold: record`), its
  revisions and snapshots (`history`) or named optional fields (`fields`) from every access profile
  that does not list it under `exemptProfiles`. A profile that writes the type only through an
  Action or Proposal permission can be listed. The record timer is never withheld from. A withheld
  record answers as an absent one, and a withheld member is `null` on reads and revisions and absent
  from write responses. A JSON Patch `test` on a withheld field is refused, and a direct write,
  immediate Action or Proposal applied by hand whose result a `record` condition would hide from the
  writer is refused with `write.outside-boundary`. So is a Patch, Batch item, immediate Action or
  Proposal applied by hand, when a condition that binds the applying profile matches the record and
  the write names a field it withholds, changes a field a constraint checks together with one, or
  would lift the mark. A bound profile cannot tombstone a record that a `fields` or `history`
  condition binding it matches. A Proposal applied automatically is checked against the profile that
  submitted the version being applied, so an exempt submitter's Proposal can make that change, and
  one whose submitting profile was removed or lost its exemption is refused. An automatic Proposal
  still reads and writes under `system-proposal-apply`, which no condition can exempt, so even for an
  exempt submitter it cannot change a record a `record` condition matches or set a `record` mark. It
  ends `blocked` with no retry scheduled and the record unchanged. Use an immediate Action, or apply
  the Proposal by hand under an exempt profile. An import item the write rule refuses answers the
  generic `412 precondition.failed`. The OpenAPI of Create, Patch, Batch, immediate Action invoke
  and Proposal apply declares that 403 wherever a binding condition can refuse the write, and its
  `detail` names disclosure conditions beside row boundaries. PostgreSQL enforces a `record`
  condition as a restrictive row policy. `bregctl check` refuses a bound profile whose filters,
  sorts, lookups, export, hook projections, read paths, row, membership or consent boundaries,
  derived fields, spatial queries, Evidence facts, external view links or statistical datasets reach
  a withheld value, a Record timer that reads a withheld field, and a Record timer on a hidden
  record that creates a record a bound profile reads (`breg.disclosure.*`). It refuses a `record`
  condition on a consent Record type that a `requireConsent` names, because the consent check reads
  that type under the gated profile and a hidden revocation would let an earlier consent stand
  (`breg.disclosure.consent-record-condition`). It warns, ranked as widening access, when a field a
  `fields` condition withholds is in a uniqueness constraint or a partial one's `when`, a unique
  encrypted lookup or a temporal non-overlap, because a Create, or a
  Patch of another record, that repeats the value answers `409` and confirms it exists on a hidden
  record (`breg.disclosure.withheld-field-probe`). It also warns when a `record` condition on a
  view's root binds a profile that may refresh the view, because the refresh then skips the
  records the condition matches and still succeeds
  (`breg.disclosure.external-refresh-withheld-root`). Runtime metadata flags `mayBeWithheld` and lists
  the bound conditions without their literals, `bregctl explain access` lists them in full, the
  access preview names the ids that bind a profile, and the ODRL export omits a grant a condition
  binds (`disclosure-condition`). Proposal inputs stay visible to reviewers, and a uniqueness or
  reference conflict on a Create or Patch can reveal that a withheld record exists. The security
  model gains obligation 22 and BREG-RES-27 for these limits. Packages that
  use the new key change revision, and the metadata, OpenAPI and Explain documents gain members that
  earlier clients ignore.
- An access profile can set `requireAccessReason: true`. A request under it without a valid
  `Registry-Access-Reason` header (unpadded base64url UTF-8, at most 512 bytes) is refused with
  `400 request.access_reason_required`. The reason is stored on the subject access log entry and
  returned as `accessReason`. On a Record type with `accessLog`, each record a direct Create, Patch,
  Batch item or Tombstone changes gets an entry with the reason and `accessKind: write`, written in
  the same transaction and raising no read alert. Action and Proposal writes record none. A read
  entry carries `accessKind: read`. A hook with `trigger: read` and `profiles` raises a value-free
  event for each logged read by those profiles, carrying an `access` object. The event is written
  with the access log entry, so `bregctl check` refuses a read hook on a Record type without
  `accessLog` (`breg.disclosure.read-hook-access-log-required`). `bregctl check` refuses the key on
  a profile that grants import, invoke, start, `allowDataExport`, or an action, proposal, dataset,
  external view or projection-refresh permission, which do not check the reason
  (`breg.access-profile.access-reason-operation-unsupported`). The ODRL export omits each grant of
  such a profile (`access-reason`).
- BREAKING: the subject access log keeps the access reason and the access kind in their own
  columns, and the managed schema fingerprint changes with them. Migration: install the release on
  a fresh database.

- Report hook deliveries and ingestion runs as metrics:
  `breg_hook_deliveries` by state, including `dead-lettered`, and
  `breg_ingestion_runs` by state, including `blocked`. A failed sample is logged
  and counted in `breg_metrics_sample_failures_total`, and does not stop the
  other samples. The monitor page now lists all seven background workers,
  including `record-timer`.
- The metrics listener accepts `metricsListener.networkExposure`. Set
  `metricsListener.networkExposure: container-private` to also allow the
  unspecified address (for example `0.0.0.0`), for a container whose network
  is private to the deployment. The default, `private-address`, keeps the
  loopback-or-private rule.
- Every database-sampled gauge is read under one 5 second scrape deadline,
  with a server-side statement timeout set to the time left, so the server
  cancels a slow read. Failed reads are logged by error class.

- BREAKING: A bearer token that carries a Casework task grant
  (`registry_grant_*` claims) must carry `iat` and `exp`, and `exp - iat` must be
  at most 900 seconds, and `iat` must not be later than BReg's clock plus
  `authentication.oidc.leewayMilliseconds`. A longer token, one without `iat`,
  or one whose `iat` is later than that is refused with
  `401 authentication.refused`, whatever time it has left. Tokens without a task
  grant keep the `authentication.oidc.maximumTokenLifetimeSeconds` ceiling.
  Migration: confirm the exchange issuer issues task-grant tokens for at most
  900 seconds (Casework's documented exchange step uses 300) and that its clock
  agrees with BReg's within the configured leeway; nothing changes in the BReg
  configuration.
- BREAKING: Record reads, read paths, statistics and the Proposal review-record
  read admit a task grant only when the grant names the request's principal (the
  value of `authentication.authorityClaims.principal`) and purpose (the value of
  `authentication.authorityClaims.purpose`), and only before the grant's
  deadline. Immediate Actions and Proposals already required this. A mismatch
  answers the ordinary `404` read refusal. Migration: none for a deployment
  whose principal claim is `sub` and whose purpose claim is the contextual
  purpose claim; otherwise issue the exchanged token with the profile's
  principal and purpose claims.
- BREAKING: a private-key JWT client assertion names the authorization
  server's issuer identifier as its only audience and has the header
  `typ: client-authentication+jwt` (RFC 10070 section 4); the audience has no
  default. The runtime configuration requires
  `evidenceProviders.<id>.privateKeyJwt.assertionAudience`, the BReg MCP
  gateway runtime configuration requires `assertionAudience` on its token
  exchange, and a configuration without either fails to load.
  The Node.js and Python clients require `audience` in `privateKeyJwt`
  (`private_key_jwt`), the exchange `client` and the remote `bootstrap`, and
  refuse a configuration without it at construction with kind `configuration`.
  Migration: set the audience member to the authorization server's issuer
  identifier, exactly as its metadata publishes it.
- The `rstack dev` run issuer's machine token endpoint accepts a client assertion typed
  `client-authentication+jwt` or `JWT` whose only audience is its issuer
  identifier, as one string. It refuses any other type, its token endpoint URL
  as the audience, and an audience array.

- `rstack dev` runs BReg projects, including spatial projects, through the
  installed `bregctl`. See [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).
- BREAKING: `bregctl examples review` is removed. It drove the removed
  `caseworkctl dev` and could no longer run. Start BReg and Casework together
  with `rstack dev`.
- BREAKING: `bregctl api --client` is removed. Pass `--url URL --header @FILE`
  with the header file `rstack dev token RUN --as PERSON` writes, or use a
  saved `--connection`. `bregctl dev` itself remains.
- BREAKING: `bregctl explain access` emits `v1alpha9` and `bregctl explain
  model` emits `v1alpha8`. Access adds the required
  `claimContract.requesterClients` (every client a Record profile, statistical
  dataset, Action or Proposal permission restricts its requester to) and now
  requires `claimContract.purposeRequired`; Model adds the required
  `requiresPostgis`. A consumer that pins the earlier versions must accept the
  new `apiVersion` values. See the [explain contract
  policy](https://docs.registrystack.org/reference/bregctl-explain/#schemas-and-compatibility).
- A publisher can dry-run a publication:
  `POST /v1/statistics/{dataset}/releases/{period}/versions:dry-run` takes the
  same body as a publication (`status`) and no `Idempotency-Key`, and is open
  to the publisher only, for every dataset with releases. It runs the
  publication's computation and checks and returns the release document a
  publication made at that moment would store, including its next version
  number, plus `suppressions`: for each suppressed cell, its index in
  `document.cells` and the reason (`minimum-count`, `minimum-contributors`,
  `dominance`, or `contains-suppressed-sum`; the list may grow). It stores
  nothing, reserves no version, and writes an audit attempt and one terminal entry. The clients gain
  `statistics_release_dry_run` (Rust and Python) and `statisticsReleaseDryRun`
  (Node.js), and the Rust client and `bregctl statistics publish` recognize the
  `negative-value` refusal code. This change is additive.
- A release under `minimum-count-and-rounding` is built to carry sums, with
  rules for disclosure control: the `disclosure` block takes `contributor`
  (`{type: field, field}` over a `reference` field of the unit, or
  `{type: each-record}`) and `dominancePercent`, an integer from 1 to 100,
  both required when a dataset that grants `publish` declares a sum and
  refused otherwise, with no defaults. A cell is suppressed when it has fewer
  than `minimumCount` contributors, and a sum is suppressed by the p% rule
  when the total less the two largest contributor totals is below p percent of
  the largest. A suppressed sum suppresses the same measure in every total
  that contains it. A sum over an `int64` field is rounded to `roundingBase`;
  a sum over a `decimal` field is exact. A publication refuses with refusal
  code `negative-value` when a summed value is negative, and the compiler
  refuses a decimal field without a `minimum` of zero or more, day periods,
  more than 4 dimensions, and a second dataset that releases a sum of the
  same field over the same unit
  (`breg.statistical-dataset.sum-field-released-twice`). The compiler also refuses a
  `publish` or `read-releases` grant on such a dataset
  (`breg.statistical-dataset.sum-release-held`) until a statistician has
  reviewed the rules and their implementation; until then, sums are served
  through `read-live`, `read-exact`, or an `exact-public-values` release. The
  release document states `contributor`, `dominanceRule`, and `sumTotals`,
  never p; the contributor joins the definition digest and p does not. The
  security model gains BREG-RES-26.

- A statistical dataset can declare a `ratio` measure,
  `{type: ratio, id, numerator, denominator, scale}`, and a `percentile`
  measure, `{type: percentile, id, field, percentile, scale}`. A ratio divides
  one `count`, `distinct-count`, or `sum` measure of the dataset by another,
  such as hectares per owner; any other operand, an unknown id, the ratio's own
  id, or one measure on both sides is refused
  (`breg.statistical-dataset.ratio-operand`). It is computed from the operands'
  exact values and rounded half away from zero to `scale` digits, and a total's
  ratio is the ratio of the totals. A percentile takes `percentile`, an integer
  from 1 to 99 (the median is 50), over an `int64` or `decimal` field, which
  every `read-live` profile, the publisher, and the `exactReads` profile must be
  able to read, and which must be classified `public` under
  `exact-public-values`. It averages the two middle values where the rank is
  whole (Hyndman and Fan definition 2), so the median of 1, 2, 3, 4 is 2.5. Both
  values are decimal strings with exactly `scale` digits, or a null `value` with
  status `not-applicable` for a zero denominator or a cell with no values.
  Every measure type is available on `read-live`, `read-exact`, and a release
  under `exact-public-values`; a release under `minimum-count-and-rounding`
  carries counts and distinct counts, and sums once their rules are reviewed
  (see the sum entry above), and a dataset that declares a mean, a ratio, or a
  percentile with a `publish` or `read-releases` grant under it is refused with
  `breg.statistical-dataset.measure-release-unsupported`. A
  percentile is not additive, so a dataset that declares one declares at most 4
  dimensions (`breg.statistical-dataset.non-additive-dimensions`), as for a
  distinct count. Adding either measure changes the definition digest and starts
  a new release series.
- A statistical dataset can declare a `distinct-count` measure,
  `{type: distinct-count, id, field}`, that reports how many different values
  a `reference` field takes among a cell's records, such as the number of
  distinct owners of a dataset of parcels. Records with no value for the field
  are left out. The field must have type `reference`
  (`breg.statistical-dataset.measure-field-type`), and two distinct counts over
  the same field are refused
  (`breg.statistical-dataset.measure-distinct-count-duplicate`). The value is a
  JSON integer, like a count, and an empty cell is 0. A distinct count is not
  additive, so a total is counted over the records and a reader must not add
  the cells; a dataset that declares one declares at most 4 dimensions
  (`breg.statistical-dataset.non-additive-dimensions`). The field must be
  readable by every live reader, the publisher, and the `exactReads` profile,
  as for a sum or a mean, and classified `public` under `exact-public-values`.
  A distinct count may appear in a `minimum-count-and-rounding` release, where
  the minimum count and rounding apply to each distinct-count cell on its own
  value, independently of the record count of the same cell; means, ratios,
  and percentiles stay refused there, and sums follow the rules of the sum
  entry above. Adding a distinct count changes the definition digest and
  starts a new release series.
- A statistical dataset has a fourth operation, `read-exact`, beside
  `read-live`, `publish`, and `read-releases`. It serves exact statistics
  (every measure type, and cells of one) to a named machine consumer, such as
  a policy-simulation or costing service, over records it cannot read itself.
  The route is `GET /v1/statistics/{dataset}:exact?from=<period>&to=<period>`;
  both parameters are required, `accessProfile` and `Accept` (JSON or CSV) work
  as on `:live`, and only ended periods are served, by the rule publication
  uses. A dataset that depends on the evaluation date accepts one period per
  request, computed with that period's reference date. A dataset declares the
  visibility an exact read computes under with
  `exactReads: {accessProfile: <profile id>}`; the caller needs only the
  `read-exact` grant. The compiler checks that profile as it checks a
  publisher, and refuses a `read-exact` grant without `exactReads`
  (`breg.statistical-dataset.exact-reads-missing`), `exactReads` without a
  `read-exact` grant (`breg.statistical-dataset.exact-reads-unused`), and an
  unknown profile (`breg.statistical-dataset.exact-reads-profile-unknown`);
  its other checks report codes beginning
  `breg.statistical-dataset.exact-reads-`. A standing agent cannot hold
  `read-exact` (`breg.access-profile.standing-agent-read-exact-forbidden`), and
  a profile with `actorKind: agent` or a `taskGrant`, from the project or
  contributed by a module, cannot be the `exactReads` profile
  (`breg.statistical-dataset.exact-reads-profile-agent`). The document carries
  `exact` with `evaluatedAt` and the caller's `accessProfile` instead of
  `live`, no `release`, and no `disclosure`; statuses are `exact` and `not-applicable`. Each read is audited
  as `read-exact` with the caller's profile and the range in clear
  (`periodFrom`, `periodTo`). `exactReads` and `read-exact` grants do not
  change the definition digest. The clients gain `statistics_exact` (Rust and
  Python, with `from_period` and `to_period`) and `statisticsExact` (Node.js).
  The security model gains BREG-SEC-212 and BREG-RES-25: an exact read is as
  sensitive as the records, so grant it only to a named service under a
  data-sharing agreement.
- BREAKING: A statistical dataset's `disclosure` block is tagged by a required
  `type`. Add `type: minimum-count-and-rounding` to the `disclosure` block of
  every existing project file; `minimumCount` and `roundingBase` stay members
  of that method and behave as before. A block without `type` is refused. The
  definition digest now covers the disclosure method, so every dataset's digest
  changes once on upgrade. Releases published before the upgrade belong to an
  earlier series that stays in storage and is no longer served; republish the
  periods you still need. The released document's `disclosure` member is the
  existing minimum-count object or exactly `{"method": "exact-public-values"}`.
  A second method, `type: exact-public-values`, takes no other member and
  releases exact values of every measure type, with cell statuses `exact` or
  `not-applicable` only. It compiles only when the unit record type, every
  field the dataset reads, and every source record type of a derived field it
  reads are classified `public`; otherwise the compiler refuses with
  `breg.statistical-dataset.exact-release-not-public`, one diagnostic per item
  to reclassify. A dataset with a mean can be published only under this
  method; under `minimum-count-and-rounding` it is refused with
  `breg.statistical-dataset.measure-release-unsupported`, and a sum is held for
  review (`breg.statistical-dataset.sum-release-held`). The security model
  gains BREG-SEC-211 and BREG-RES-24.
- BREAKING: A statistical dataset may declare `measures`, a list of `id` and
  `type` pairs, and every cell names its measure. `count` is the only type in
  this entry; the entries above add the others. A
  dataset that declares none has one count measure with the id `count`, so no
  registry configuration change is required. In the JSON document,
  `dataset.measure` (the string `"count"`) is gone and `dataset.measures` is an
  array of `{"id", "type"}` in declared order; every cell carries
  `"measure"`, with one cell per period, dimension combination and measure,
  and the 10,000 cell limit counts cells as served. The CSV gains a `measure`
  column before `value`: `period,periodStart,periodEnd,<dimension field
  IDs...>,measure,value,status`. Readers of statistics JSON must read
  `dataset.measures` and each cell's `measure`, and CSV readers must expect
  the extra column. `measure` is a reserved column name, so a dimension with
  that id is refused. The compiler refuses an empty `measures` list
  (`breg.statistical-dataset.measures-empty`), two measures with one id
  (`breg.statistical-dataset.measure-duplicate`), two measures whose ids
  differ only by `-` versus `_`
  (`breg.statistical-dataset.measure-id-collision`), and more than one `count`
  measure (`breg.statistical-dataset.measure-count-duplicate`). The definition
  digest covers the measures, their ids and order included (renaming or
  reordering a measure starts a new release series, and `display` does not),
  so every dataset's digest changes once on
  upgrade. Releases published before the upgrade belong to an earlier series
  that stays in storage and is no longer served; republish the periods you
  still need.
- BREAKING: A statistical dataset declares at most 12 dimensions. The
  compiler refuses a longer list with
  `breg.statistical-dataset.dimensions-exceeded`, and the authoring schema
  bounds `dimensions` at 12 items. PostgreSQL now computes every total in the
  query that counts the cells, and 12 is the most one `CUBE` accepts.
- BREAKING: A statistical dataset may declare two more measure types, served
  by `read-live`, `read-exact`, and `exact-public-values` releases (a
  `minimum-count-and-rounding` release carries counts and distinct counts, with
  sums held for review). `{id, type: sum, field}` is the sum of a unit entity
  field over the records in a cell, and `{id, type: mean, field, scale}` is
  the mean, with `scale` a required integer from 0 to 38. A cell's `value` may
  be a decimal string such as `"1234.50"` for a sum or a mean, so readers must
  not assume an integer; a count stays a JSON integer. `dataset.measures` lists
  `field` and `scale` for these measures. A mean over no values has a null
  `value` and the new status `not-applicable`; the status vocabulary can grow,
  and a reader must treat an unknown status as no usable value. The compiler
  refuses a field that is not integer or decimal
  (`breg.statistical-dataset.measure-field-type`), a field that a `read-live`
  profile cannot read
  (`breg.statistical-dataset.measure-field-not-readable`), and a `publish` or
  `read-releases` grant under `minimum-count-and-rounding` on a dataset with a
  mean (`breg.statistical-dataset.measure-release-unsupported`) or, while the
  sum rules are held for review, a sum
  (`breg.statistical-dataset.sum-release-held`). Datasets that
  declare only counts, and their documents, are unchanged by this entry.
- A `crs84-polygon` field stores a bounded `Polygon` or `MultiPolygon` in
  WGS 84 longitude and latitude. It takes `precision`, `maximumPositions` and
  an optional `bbox`, and the compiler validates it with PostGIS and generates
  a stored geometry column with a GiST index. A bbox grant in an access
  profile filters Polygon and MultiPolygon fields by bounding-box
  intersection, as it does for a Point. The GIS profile and the spatial
  clients carry the new geometry types.
- BREAKING: The geometry of a GeoJSON Feature in the Rust, Node.js and Python
  clients is a union of Point, Polygon and MultiPolygon, where it was always
  a Point. The wire format of a Point is unchanged. In Rust, `geometry` is
  `Option<BRegGeoJsonGeometry>` instead of `Option<BRegGeoJsonPoint>`; match
  `BRegGeoJsonGeometry::Point(point)` before reading `coordinates`. In
  TypeScript, `GeoJsonGeometry` replaces `GeoJsonPoint` on a feature; narrow
  on `geometry.type === "Point"` before reading `coordinates`. In Python the
  `.pyi` stubs describe the union, so a type checker flags code that assumes a
  Point.
- Fix reading back an encrypted field on PostgreSQL. A registry that uses
  field encryption failed a record, list, snapshot or revision read with
  `503 source.unavailable` once a stored value was long enough for its
  encrypted envelope to exceed 57 bytes, and the value could not be read
  until this fix. A reviewed migration whose history journal capture read
  such a value, such as a field-encryption flip that sealed one, failed its
  apply, because the capture uses the same decoder. Writes and shorter values
  were unaffected. The fault was in the read path since v0.33.0, through
  v0.46.0; no stored data changes and nothing needs migrating.
- Add read-only external views. A registry can show a person or business held
  in another registry beside its own Record, without copying the other
  registry's data into the Record. Declare `externalRecordTypes`,
  `externalProjections` (`mode: live` or `indexed`) and `externalViews` in the
  project, and grant `externalViews` and `refreshExternalProjections` in an
  access profile. In the runtime file, bind each source under
  `externalSources`, whose `allowedFields` is the operator's approval of the
  outside fields BReg may copy, and give each indexed link a refresh plan
  under `externalRefresh`. Readers use
  `GET /v1/external-views/{view}/{link}/records` and `.../records/{root}`.
  BReg runs refresh plans in process as each plan's configured worker
  identity. A source notifier posts to
  `/v1/external-refresh-plans/{plan}/source-changes`, and a staff
  application's service client can ask for one root to be refreshed with
  `POST /v1/external-views/{view}/{link}/records/{root}/refresh`. A plain
  indexed list marks a record whose outside copy is missing `unavailable` and
  keeps serving the rest; a filtered, sorted or counted list returns the
  problem `registry-breg/external_view/incomplete` until every record it reads
  has a current copy. A refresh plan whose worker identity its access profile
  would refuse does not resolve (`breg.external-refresh.worker-not-admitted`).
  `bregctl external-projection
  inspect|purge` operates the cached values, and `bregctl generate
  external-source-facts` writes the source facts. An indexed projection keeps
  its cache in four store tables and two refresh queue tables in
  `registry_internal` (see
  [External projections](https://docs.registrystack.org/configure/breg-external-projections/))
  and needs separate migration and runtime database roles. Exclude their data
  from logical backups with
  `--exclude-table-data='registry_internal.registry_external_*'`. Physical
  backups, WAL archives and replicas carry the cached values; see the back-up
  and restore page. The
  [synthetic licensing example](examples/external-views/README.md) shows live
  and indexed views.
- A Rhai Action plan can call `today()`, `add_days(date, days)` and
  `add_months(date, months)`. `today()` returns the registry-local date captured
  once for the evaluation, and a registry that calls it must set
  `project.timezone`. A date guard in `commitGuards` accepts
  `currentDateOffsetDays` (a signed whole-day offset; absent or zero keeps the
  earlier comparison with today). `bregctl project action-test` takes
  `--evaluation-date YYYY-MM-DD`, which a handler that calls `today()`
  requires; the command never reads the workstation clock. A Proposal plan
  evaluates `today()` when the Proposal starts and its guards compare again at
  Apply, so write the offset with that gap in mind. See
  [Actions](https://docs.registrystack.org/configure/breg-actions/).
- Request audit records include a keyed `clientReference` when the bearer
  verifier matches an allowed OAuth client. It uses the same pseudonym as
  `authorization.clientPseudonym` and tells apart two clients acting for the
  same principal. Client identifiers and tokens stay out of the journal.
- An applicant can see where a submission is in review. Set
  `readableReviewProgress: true` on the caller-owned Proposal grant that
  includes `get-review-status`, then read the Proposal's `reviewStatus` link
  with `include=progress`. A response can add a `progressCode` from the
  review provider; it is omitted when the stage has no code or the provider
  cannot answer. The opt-in response omits the Proposal ETag. The Rust,
  Node.js and Python clients expose `read_proposal_review_status_with_progress`
  and `readProposalReviewStatusWithProgress`. See
  [Proposals](https://docs.registrystack.org/configure/breg-proposals/).
- The Node.js client's record, record-list and continuation reads, and the
  metadata, contract, schema, revision and lookup reads, accept a final
  `{ signal: AbortSignal }` argument. Aborting rejects with
  `BaseRegistryClientError` of kind `cancelled` and drops that call's queued
  credential acquisition, token or request exchange, or response read. An
  already-aborted signal starts no request, and no read is retried. See the
  client README.

## 0.46.0 - 2026-11-08

- A `record_timer.worker.iteration_failed` warning carries a closed `error`
  field naming the failure class: PostgreSQL or another runtime dependency
  was unavailable, a concurrent change conflicted with this timer step, the
  commit outcome is not proven, an action handler failed, field-encryption
  key state was unavailable, or a timer step was refused. The field never
  carries a record, SQL, or handler value.
- BREAKING: `manifestProjection` declares the identified public authorities
  it names in a required `authorities` list (`id`, `name`, optional `iri` and
  `authorityType`, shaped like `catalog.publisher`), and `publicService` names
  the authority legally competent for it with a required `competentAuthority`
  id from that list. The generated Registry Manifest carries them in
  `authorities[]` and `public_services[].competent_authority`, so CPSV-AP
  renders `hasCompetentAuthority` for the named authority instead of the
  catalogue publisher. A project without either key is refused with
  `config.missing-key`; an empty list with
  `breg.manifest-projection.authorities-empty`; a repeated id with
  `breg.manifest-projection.authority-duplicate`; an empty name with
  `breg.manifest-projection.authority-name-empty`; a lookalike id with
  `breg.manifest.authority-id-collision`; and an id that names no authority
  with `breg.manifest-projection.competent-authority-dangling`. To keep the
  previous Manifest output, copy `catalog.publisher` (its `id`, `name`, `iri`
  and `authorityType`) as the single entry of `authorities` and set
  `publicService.competentAuthority` to the publisher's `id`. Dataset `owner`
  is unchanged. `bregctl init --from` writes both keys. Rebuild the package; no
  stored row changes.
- Fix blind-index lookups that missed Unicode-equivalent spellings. The
  composed and decomposed forms of one name hashed to different digests, so a
  lookup missed the record and a `unique` index accepted both as two records.
  `lookup.normalization` gains `nfc` (Unicode normalization form C) and
  `case-fold` (NFC, then the full Unicode case fold, then NFC again, so `ß`,
  `ẞ`, and `ss` are one value, a folded capital such as `Ϊ́` still matches
  `ΐ`, and canonically equivalent spellings match whatever the order of their
  combining marks).
  List `nfc` first for name-like fields. Existing steps keep their exact
  output, so unchanged lookups keep their digests.
- Changing only the `normalization` list of an already encrypted lookup,
  previously refused as `FieldLookupChanged`, is now a `DataBackfillRequired`
  change covered by a reviewed `field-encryption-backfill` step that names
  only the field's `<field>#lookup` column and carries no `history` choice. The
  step re-derives each digest from the stored envelope and writes only that
  column, in resumable chunks. Before the apply commits anything, it refuses
  the package when two records would collide on a unique lookup, so `bregctl
  migration reconcile` reports the refused target `revertible`. A new digest
  equal to the old digest a later record still holds is a valid end state:
  each chunk clears that stale digest before it writes, so the re-index
  completes in any record order. The registry stays in maintenance and serves
  no Record reads or writes for the whole re-index. Once the first chunk
  commits, the target cannot be reverted: `bregctl migration reconcile`
  reports it `unresolvable` (steps only the same target can finish), and
  retrying the same `apply` resumes it. Adding or removing a
  lookup, or changing `unique`, stays refused. A package that changes a list
  without the step is refused. `bregctl field-encryption preflight` scans
  re-index steps with the configured field-encryption key, reporting each
  step's row count beside its `maxTotalRows` and the records that would
  collide. It runs every step in one transaction on the serving registry, and
  the scan's `ALTER TABLE`, which lifts `FORCE ROW LEVEL SECURITY`, holds an
  `ACCESS EXCLUSIVE` lock on the Record type's table until the preflight ends,
  so that Record type's reads and writes wait for the whole scan: run it in a
  quiet window.
- A reviewed plan whose authored SQL writes a blind-index column
  (`<field>#lookup`), in a transactional step or a chunked backfill, beside
  a re-index or an encryption flip, is refused with `BlindIndexWrite`
  (`migration.review.blind-index-write-refused`), naming the Record type and
  field only. Only the engine derives digests, from the envelopes authored
  SQL cannot open. A plan that authors such a write in place of the engine
  re-index stays a coverage refusal, which names the missing step.
- A blind-index re-index step whose table holds more rows than its
  `maxTotalRows` is refused before any write with `BlindIndexReindexRowLimit`
  (`field-encryption.reindex.row-limit`), naming the step and both counts,
  instead of stopping partway with old and new digests mixed.
  `bregctl field-encryption preflight` fails on the same condition.
- A reviewed `field-encryption-backfill` step whose object names another
  Record type or table than the step's `entityId` is refused as an invalid
  descriptor. The engine walks the step's own table, so such a plan could
  satisfy coverage while leaving the other Record type unprocessed.
- Fix a refused field-encryption flip that reconcile could not revert. The
  normalized-duplicate and retained-proposal checks ran after the apply had
  committed compiler DDL, and dropped the read views when views changed.
  Every field-encryption check now runs before the apply commits anything, so
  the refused target is `revertible`.
- Share the access-token algorithm roster, the stop-signal handler, the
  Prometheus exposition, and cursor sealing with the platform crates. The
  accepted algorithms, the cursor wire format, and the metrics scrape bytes
  of finite values are unchanged. A stop-signal handler that cannot be
  installed now refuses startup instead of running without one. When the
  stop-signal stream ends, BReg now shuts down and returns `Ok` instead of
  `StartupError::Shutdown`. An infinite metric value now renders `+Inf` or
  `-Inf`, as the Prometheus text format requires, instead of `inf` or `-inf`.
- Governed-action Evidence acceptance requires an assertion with
  `channel: source`. A correctly signed `holder-presented` assertion is
  refused through the existing `action.evidence_failed` refusal; there is no
  configuration key to accept other channels. The assertion's channel
  stays inside the retained signed response, and the retained verification
  context records the accepted-channel policy; BReg adds no separate channel
  field.
- `breg-mcp` installs its stop-signal handlers before it starts serving. A
  handler that cannot be installed used to be logged while the process kept
  running with that signal unobserved; startup now fails with "the stop signals
  cannot be observed" and the operating-system cause. SIGINT is installed at
  startup alongside SIGTERM. The accepted `resourceServer.algorithms` values
  (`RS256`, `RS384`, `ES256`, `ES384`, `EdDSA`) and the configuration schema are
  unchanged; the roster is now the shared `registry-platform-oidc` one.
- `breg-review` draws its session and sign-in tokens with the shared
  `random_base64url` and compares them with the shared `constant_time_eq`. The
  token shape (32 random bytes, unpadded base64url) and the comparison result are
  unchanged.
- Add `bregctl generate identity-facts PROJECT --runtime-config FILE --output FILE
  [--production]`, which writes a `registry.identity-facts/v1` document from the
  runtime's OIDC settings and the project's access profiles for
  `rstack identity generate thunderid`. The facts always declare the
  `registry_actor_kind` claim, which BReg requires of every token that is not
  delegated, and state a human or service profile's `actorKind` as the kind it
  requires, so the generator gives each principal granted it that kind or
  refuses the grant. A profile that requires an agent is left out, because BReg
  reaches it only through a delegated or task-grant token, which hosted
  generation does not issue; the command names each one, and a grant that names
  one is refused as an unknown profile. The command refuses a renamed
  `authorityClaims.contextual.actorKind` claim, and an
  `authorityClaims.purpose` claim other than `registry_purpose`, the purpose
  claim the generator derives for each principal. Each profile's
  `requiredClaims` lists a principal claim other than `sub` and the claims its
  row boundaries read, across every record type, action and proposal the
  profile is granted, and each claim a verified-claim lookup reads, so the
  generator refuses a principal that would carry a token the engine rejects. A
  profile that grants only actions or proposals is stated too. The command
  refuses a row boundary on a boolean or integer field, naming the field and
  its type, because the token issuer writes every claim as a string.
- Flag a task-grant profile that binds no rows. For a non-public record type,
  `breg.access-profile.task-grant-rows-unbound` is a finding (not an error)
  when a profile with a `taskGrant`, or an Action or Proposal permission of
  one, authors no row boundary, even if it requires scopes and purposes. A
  task-grant token's row claims other than `sub` come only from the grant's
  signed identity, so without a boundary the profile's ceiling applies to
  every row. `TASK_GRANTS.md` now says so and corrects the wider-bounds and
  immediate-action statements.

- BREAKING: Action plans and Rhai hook programs run on a deterministic
  engine, so the evaluation deadline holds for every call a script can make.
  The engine no longer provides `timestamp`, `elapsed`, `sleep`, `exit`,
  `take`, `tag`, `set_tag`, `parse_json` or `get_fn_metadata_list`, and a
  plan or hook program that uses the `curry` keyword no longer compiles. A plan
  that calls one of them by literal name, directly, as a method or through
  `Fn("name")`, is refused by `bregctl check` and the package compile with
  `breg.action.plan-function-unavailable`, which names the function and its
  line. The runtime rederives a package when it loads it, so it refuses to
  load a package an earlier release built with such a call. A call the
  compile cannot see fails the invocation with `action.handler.execution`, as
  does string `pad` with an empty padding string, which never returned; a
  hook program that makes either call fails its delivery attempt. Remove
  those calls, pass any time a plan needs as an action input, and rebuild the
  package.

## 0.45.0 - 2026-11-03

- BREAKING: `bregctl generate evidence-source` exports a reviewed Adapter pack
  under `adapter-packs/<source>/` in place of the `adapters/*.rhai` and
  `schemas/*.yaml` artifacts, to match Evidence sources moving into Adapter
  packs. The export `apiVersion` is unchanged, so nothing in the file marks
  the new layout: regenerate every export with this `bregctl` and import it
  with a matching `evidencectl`. The pack changes the export's
  `behaviorRevision` for an unchanged registry, so expect a new
  `behaviorRevision` against the same `registryRevision` and review the import
  as a new revision. Source inputs are named `<selector>--<field>`, hashed only
  when that name is over 64 bytes, so a reviewer can read which selector field
  each input binds.
- BREAKING: `bregctl generate evidence-source --authentication` selects the
  authentication the generated pack endpoint declares, and the default stays
  `static-authorization`. A target that authenticates with
  `oauth2-private-key-jwt` needs
  `--authentication oauth2-private-key-jwt` at export time; the selection also
  changes the pack version. `evidencectl check --target` refuses a pack and
  target that name different types with `evidence.source.authentication-mismatch`
  and names the flag to regenerate with.
- Permit an explicit standing-agent `get-review-context` grant for a verified
  trusted actor and exact nonempty requester-client ceiling, including on
  submitted Proposals. This is an opt-in source service permission, independent
  of task grants and the represented person's human BReg permissions. Institutions
  must approve the profile's disclosure ceiling before enabling it; submitted
  mutations and decisions remain refused.
- Share MCP transport, authentication and durable audit with the configurable
  supporting service. `breg-mcp` retains its configuration, seven citizen tools
  and audit identity. Catalogs now sort public tool names alphabetically and
  acquire downstream authorization independently for each binding; catalog
  failures retain their safe code and trace.

- BREAKING: Registry Record v1 renames `entityTypeIdentifier` to
  `recordTypeIdentifier` before the 1.0 freeze. The v1 identifiers, schema,
  context and profile are edited in place, so a client keeps its profile check
  and reads the renamed `meta.recordTypeIdentifier`, which is required. The Rust
  client field `entity_type_identifier` becomes `record_type_identifier`.
- BREAKING: Batch writes rename their members. A Patch item takes
  `recordIdentifier` in place of `recordId`. A result carries
  `recordIdentifier`, `revisionIdentifier` (a string) and `domainData` in place
  of `id`, `revision` (a number) and `data`. The ingestion result and `bregctl`
  data checks use the same names, and the Rust `BRegBatchResult` accessors are
  `revision_identifier()` and `domain_data()`.
- BREAKING: Direct Create, Patch and Tombstone responses no longer carry
  `data.snapshot`, and the OpenAPI document drops it. The Rust client refuses a
  response that still does. Take a snapshot token from a Batch response or a
  `:snapshot` read.
- BREAKING: An authorized caller of `GET /v1/proposals` or an ingestion run list
  gets `400 query.invalid` for an unknown or malformed query parameter, where it
  got a concealed `404`. `fieldPath` names a parameter the list recognizes and is
  `query` for any other, without repeating the name. A caller without the grant
  still gets the concealed `404`.
- BREAKING: Proposal lifecycle event subjects carry `proposalReference` and
  `proposalRevision`. Record events keep `recordReference` and `recordRevision`.
  A subject that mixes the two shapes or adds other members is refused.
- BREAKING: The Node SDK renames `entitySchema` to `recordSchema` and
  `entityRoute` to `recordRoute`; the Python SDK renames `entity_schema` and
  `entity_route` the same way. Node `startProposal`, `listProposals` and
  `prepareProposal` take plain objects (`inputs`, `query`, `body`) in place of
  JSON text (`inputsJson`, `queryJson`, `bodyJson`). Python patch arguments
  `etag` and `operations` become `if_match` and `patch`, and a Python hook
  receives `headers` as an ordered sequence of pairs in place of a dict.
  `EngineReason` replaces `contract-changed` with `package-changed`;
  `RecoveryHint` drops `terminal` and adds `rebase`.
- BREAKING: Action `plan.capabilities` is removed; declare the Action's Evidence
  dependencies in `evidence`. A named Function's `capabilities` list is closed
  and accepts only `evidence`.
- BREAKING: Database pool defaults change: wait 1000 ms (was 30000), create 2000
  ms and recycle 2000 ms. Startup refuses a pool with
  `breg.runtime.pool-budget-exceeded` when wait plus the larger of create and
  recycle reaches the HTTP request deadline.
- BREAKING: `authentication.oidc.deniedKids` is renamed `revokedKeyIds`. The old
  key is refused with a rename hint.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed.
- BREAKING: `bregctl` adopts the shared report envelope. Machine-readable
  reports open with `ok`, `command`, `status`, `apiVersion` and `kind`, command
  members are flat, and every report carries the binary's displayed `version`
  and a `diagnostics` array. `status` is `complete`, `domain-refusal`,
  `usage-error` or `operational-failure`, matching exit codes 0 through 3.
  Command-specific results such as `declined` or `ready` move to `outcome`. An
  internal failure is reported as `bregctl.internal-error` and exits 3.
  `bregctl` statistics report the numeric release as `releaseVersion`, `version`
  being the binary version, and `instance-claim status` nests its domain object
  under `instanceClaim`.
- BREAKING: The migration descriptor names a changed Record type as kind
  `record-type` in place of kind `entity`. A change target carries `recordTypeId`
  in place of `entityId`, and a reviewed migration step or object carries
  `recordType` in place of `entityId`.
- Add `atLeastFromInput` and `atMostFromInput` Action commit guard keys beside
  `equalsFromInput`. A guard compares a stored `int64`, `date`, or `timestamp`
  field with a required Action input of the same type, with inclusive bounds,
  so a caller no longer copies the stored value into a hidden input. Dates
  compare as dates and timestamps as instants, so `Z` and `+00:00` spellings of
  one instant are equal. `bregctl check` refuses mismatched types, fields with no
  order, undeclared inputs, and optional inputs. A failed guard keeps the
  existing `412` guard refusal. See [immediate Actions](immediate-actions.md).
- Allow an optional native `pattern` on `string` and `text` Action inputs, in
  the dialect and with the bounds of a Record field `pattern`. A submitted value
  that does not match is refused with HTTP 400 `request.invalid` naming the
  input (`/input/<apiName>`), for immediate Actions and when a Proposal Action is
  started, edited, revised, or rebased. `bregctl check` reports
  `breg.action.input-pattern-unverified-offline`; invalid syntax is found only
  when an Action receives a value. See [native patterns](native-patterns.md).
- Add root-granted Record timers that invoke bounded timer-only immediate
  Actions from current governed Record controls and facts. The operator surface
  provides status, list, show, pause, resume, and exact-occurrence retry. See
  [Record timers](record-timers.md).
- BREAKING: `bregctl explain access` emits `v1alpha8` instead of `v1alpha7`.
  The new required `timers` inventory reports each timer's control,
  predicate, effect-shaping input, writer, and system-grant authority. Strict
  readers must add `v1alpha8`; see the [explanation contract version
  policy](contracts/explain/README.md).
- BREAKING: every package built by this release declares the
  `record_timer_store` engine feature, including projects that define no
  timers. Packages built by an earlier release are predecessor-only. Before
  starting this runtime, test, build, plan, and apply one governed successor
  with the current tooling. The successor installs the shared engine store;
  there is no separate timer schema command.
- BREAKING: take today's date in the registry's time zone, set by
  `project.timezone` (an IANA zone name such as `Asia/Colombo`). Earlier
  releases used UTC. A project with a date-interval Record type, a
  `currentDate` requirement, an `evaluation_date()` field or a statistics
  dataset fails `bregctl check` with `breg.timezone.required` until it adds
  the line; `timezone: UTC` keeps the dates the project had before. A name
  that is not an IANA zone is refused as `breg.timezone.unknown`. See
  [the registry's time zone](HISTORY.md#the-registrys-time-zone).
- BREAKING: `:as-of` on a date-interval Record type takes a calendar date such
  as `2026-06-05`; a timestamp interval keeps the UTC RFC 3339 instant. Any
  other `asOf` value answers `400 query.invalid` naming `asOf`. On a date
  interval, `:current` uses the registry's local date.
- Echo the `asOf` each `:current` and `:as-of` read used in collection `meta`.
- Add `lastDayField` to date intervals: a nullable `date` field holding the
  inclusive last day in force, in place of an exclusive `endField`. Declare
  exactly one of them; `bregctl check` refuses both, or neither, with
  `breg.temporal.end-conflict`, and a `lastDayField` on a timestamp interval
  or a non-date field with `breg.temporal.last-day-type`. A statistics stock
  counts a record through its last day, under `validity: temporal` or a
  `validity.until` that names the field.
- Add `handoffRefusal` to Proposal Get, each Proposal in a list, and the
  per-version submission read, while the current submission stands refused by
  the review authority. The code is `review.initiator-required`,
  `review.initiator-excluded` or `review.policy-mismatch`, and any other
  authority refusal reads `review.refused`; BReg never copies the authority's
  text. The member is absent for a failure on BReg's side. See
  [the hand-off refusal](proposals.md#when-the-review-authority-refuses-the-hand-off).
- The Rust, Node.js and Python clients read `handoffRefusal` on Proposal Get
  and on the per-version submission read, and refuse a code outside the
  four above.
- Generated record-type schemas of a Record type with a validity interval
  carry an `x-registry-temporal` marker: `startProperty`, `endProperty`,
  `valueKind` (`date` or `timestamp`), `semantics`
  (`start-inclusive-end-exclusive`, or `start-inclusive-last-day-inclusive`
  for a `lastDayField`), the collection `route`, and the
  `nonOverlapScopeProperties` of each `temporal-non-overlap` constraint. The
  query profile's interval uses the same rendering.
- BREAKING: the Proposal hand-off store keeps the refusal code in its own
  column, and the managed schema fingerprint changes with it. Migration:
  install the release on a fresh database.
- Add `bregctl generate odrl` for an experimental, partial ODRL description of
  configured `get` and `list` permissions. Preserve token requirements and field
  projections; omit permissions with unsupported row, membership, consent or
  task-grant restrictions and report coverage. The output is for operator review
  and does not change runtime authorization or public Manifest publication.
- BREAKING: Proposal Submit and Apply now answer `412 action.guard_failed`,
  with `guardReason` when the guard declares one, instead of
  `412 precondition.failed` when a field commit guard fails and the selected
  profile can perform the ordinary target Get, read the guard field and every
  row-boundary field, and the guard still fails against the value that Get
  returns. A Record revision mismatch, a profile without that authority, and a
  guard that no longer fails on the re-read stay `412 precondition.failed`.
  Clients that match `precondition.failed` on these operations, for example to
  offer reload and retry, must accept the new code. The generated OpenAPI
  `412` description for the Proposal `submit` and `apply` operations names both
  codes.
- A lookup that sends `values` to a selector whose values come from a verified
  claim still answers `400 request.invalid`, and now carries `fieldPath`
  `/values`. The pointer is a fixed constant, never a submitted name or value,
  and is returned only after the selector and its grant resolve; unknown,
  ungranted and missing-claim selectors stay a concealed `404`. The Rust client
  accepts `/values` only on `request.invalid`; Node.js and Python pass it
  through `fieldPath` unchanged.
- Review-status reads add a `handoff` member that reports the submission's
  handoff to the Review provider: `pending`, `accepted`, `failed` with a closed
  `reason`, or `withdrawn` when the submission was closed before the provider
  accepted it. A client previously inferred this from `requestId` and an
  unchanged `result`. The Rust, Node.js and Python clients expose it
  (`BRegProposalReviewHandoff`; `handoff` on the documents), and the generated
  OpenAPI schema lists it. The Rust client rejects unknown response members, so
  update the client together with the server. See
  [Proposals](proposals.md).
- Fix `GET /v1/proposals` returning empty or short pages when the `action` or
  `state` filter matches few Proposals: both filters now narrow the candidate
  query before the per-request scan budget is spent, so the budget goes to
  Proposals that can match. Ordering, cursors and concealment are unchanged,
  and read-audit counts still count only the returned items.
- Proposal documents add `createdAt`, the UTC time the draft was started. It
  stays fixed through submission and application, so clients can order
  attempts on one target chronologically. The generated OpenAPI and Action
  response schemas list it as optional, because a command receipt stored
  before the upgrade replays without it. The Rust client, which rejects
  unknown response members, exposes `createdAt()`; update the client together
  with the server. See [Proposals](proposals.md).
- BREAKING: PublicSchema model-selection diagnostics replace
  `init.selection.entities`, `init.selection.entity-duplicate`, and
  `init.selection.entity-id-collision` with `init.selection.record-types`,
  `init.selection.record-type-duplicate`, and
  `init.selection.record-type-id-collision`. Statistical-dataset validation
  replaces `breg.statistical-dataset.publisher-entity-row-boundary` with
  `breg.statistical-dataset.publisher-record-type-row-boundary`. Update
  automation that matches these diagnostic codes; the retired codes are not
  emitted as aliases.
- BREAKING: a direct Create, direct Batch item, or Patch that moves a visible
  Record outside the selected access profile's row boundary now answers
  `403 write.outside-boundary` with a fixed value-free problem, instead of
  `412 precondition.failed`. Hidden or absent Patch targets and stale
  conditions remain `412`; ingestion items, immediate Action effects, and
  Proposal targets and effects retain their established generic `412`
  refusal. Update code-based error handling and regenerate packages whose
  OpenAPI contract includes row-bounded direct write operations.

## 0.44.0 - 2026-10-27

- Add an optional `eventRecord` descriptor to record types: subjects, occurred
  and effective time (point, span or unknown-precision `within`), sources,
  correction links and source event identity over stored fields. It adds no
  storage, route or grant and is excluded from definition revisions and
  Proposal fingerprints. See `products/breg/event-records.md`.
- Add optional `display.purpose` (`domain`, `processing`, `technical`, and
  `synthetic-seed` for Actions) and `display.group` to record types and
  Actions. Presentation only.
- BREAKING: `bregctl explain model` emits `v1alpha7`, which adds
  `recordTypes[].eventRecord`, `recordTypes[].grouping` and `actions[].grouping`.
  Readers that accept only an earlier version refuse the document.
- Add a caller-filtered `eventRecord` member to record types in `/v1/registry`
  metadata. Members the profile cannot read are omitted; `metadataVersion`
  stays `"2"`.
- Add an event record view to the Rust, Node and Python BReg clients, projecting
  a record, its caller-filtered descriptor and its creation revision into one
  generic document.
- Warn when Manifest generation omits a cross-dataset reference whose field,
  endpoints, and datasets are visible in the publication context. `check`,
  `diff`, and `generate` identify the authored field; the portable format and
  runtime reference are unchanged.
- BREAKING: enforce scalar-only `valueTypes` in modules as well as projects,
  including their authoring schemas. The compiler now applies the same value
  type identifier and bounds validation to modules and projects. Authoring
  diagnostics identify the invalid declaration; package verification keeps the
  generic derivation/build-mismatch refusal. Replace reusable reference,
  `crs84-point`, or structured definitions with direct declarations on each
  field or Action input, then refresh module locks, check, test, and package with
  the current CLI. This release does not upgrade the previous database or
  package in place: apply the package with `--initial` to a fresh database and
  retain the previous database and audit journal for reconciliation. Follow
  [the fresh-baseline procedure](../../docs/site/src/content/docs/operate/breg-changes.mdx#normalize-module-value-types-for-the-fresh-baseline).
- Support up to 4,096 migration statements consistently in packages and the
  PostgreSQL activation ledger. Production checks warn when a full initial
  schema exceeds that bound; successor packages check their actual migration
  plan, including reviewed steps and assertions. Permit manifests up to 8 MiB
  within the existing per-file and total package bounds, and reject oversized
  manifests before publishing them. Data validation, import, and export reuse
  the verified manifest without imposing the smaller checkpoint-file bound.
  On legacy databases, the first successor widens the ledger when maintenance
  begins; later failures retain that change for exact-target retry or recovery
  from a pre-activation backup.
- Preserve the safe package refusal cause and failing stage in schema-test
  diagnostics, including fingerprint-only measurements, and retain runtime
  warnings in native development-session logs.
- Document array-valued target claims with an executable two-reference
  example. Align immediate Action schemas with the runtime's acceptance of an
  empty optional `preconditions` object, and explain which inputs require
  concurrency conditions.
- Revalidate a submitted Proposal's retained task authority on every new
  application attempt, including automatic application and separately authorized
  manual Apply. Preserve completed receipt recovery and owner cancellation.
- Before a successor package activates, require a usable cancellation path for
  pending Proposals: one profile must provide Cancel with Get or List.
- Human-readable access explanations include actor, client and task gates,
  Action and Proposal targets, inputs, attachments, ownership and row reach.
  Omitted ownership and writable-input defaults are explicit.
- Keep related-record disclosure warnings separate from Action target warnings,
  and report unrestricted Proposal targets even when Proposal ownership is
  restricted to the caller.
- Preserve bounded authentication-refusal warnings after a poisoned timestamp
  lock, while retaining their rate limit.
- `bregctl check` and project-backed `explain` read an optional
  `check-acceptances.yaml`. An exact, reasoned acceptance keeps its warning
  visible while allowing `--deny-warnings` to pass; errors remain refusals.
- Name one `ALTER .. OWNER TO <migration>` statement for each registry object
  a split-role runtime role owns when apply refuses that ownership, in place
  of `REASSIGN OWNED BY`, which also moved what the runtime role owns outside
  the registry schemas. Run them as a database administrator, then
  `bregctl apply --package DIR` to reissue the runtime grants.
- Serialize import-run admission so one authority has at most one open or
  blocked run. Successor plan and apply refuse legacy duplicates under a live
  current authority before maintenance while the existing runtime remains
  available for creator-scoped recovery through `bregctl data runs list` and
  `data runs cancel`; historical runs under retired authorities do not block an
  upgrade.
- BREAKING: rename the `409 idempotency.conflict` wire code to
  `idempotency.key-reused`. Update code-based error handling when upgrading;
  older clients treat the renamed code as an unrecognized problem. BReg keeps
  its 256-byte key limit; 128 bytes remains the portable cross-product guidance.
- Allow required Proposal inputs to be completed at Submit. Start, Edit,
  Revise, and Rebase accept incomplete drafts while checking every supplied
  value and its write grant. Immediate Actions still require complete inputs.
- Add `pendingManualApplication=true` to Proposal List. The local current
  submission and unexpired, non-withdrawn approval determine eligibility before
  pagination; listing does not call the Review provider for each Proposal.
- Add optional field-guard `reason` copy keys. Availability and
  `412 action.guard_failed` disclose `guardReason` only when every guard and
  row-boundary fact for the target is readable; commit-time enforcement remains
  authoritative.
- Add value-free Invoke and Submit planner diagnostics and doctor advisories
  for unbound logical Review authorities. An omitted optional authority permits
  startup and unrelated work while its dependent Submit remains unavailable.
- Select free owned development ports when preferred defaults are occupied,
  retain the assignment across restarts, and preserve borrowed issuer endpoints.
  Keep the raw pre-apply doctor report as private evidence outside failure logs.
- BREAKING: diagnose incompatible field options, fixture refusal pairs, and
  directly returned Rhai literal refusal codes and write-slot IDs before
  execution. A package whose handler directly returns an undeclared refusal code
  or write-slot ID now fails `check`, even when that return is unreachable.
  Computed and helper-returned plans retain runtime validation. Executable
  examples cover success, refusal, and exact expected handler failure, including
  complete synthetic Evidence transcripts.
- A plain successor apply verifies its target catalog and reconciles runtime
  grants in the same transaction as its DDL. A fingerprint refusal rolls that
  transaction back and preserves the failed target for inspection and exact
  retry. Reviewed migration checkpoints remain durable; this does not make a
  multi-step migration atomic.
- A package that this compiler cannot rederive reports a package build
  mismatch with rebuild guidance, separately from package integrity refusal.
  A failed initial apply names an already pinned different target and keeps
  it unchanged; recovery requires the exact target or a separate empty database.
- Spatial apply names a missing PostGIS extension before checking its runtime
  role, and still refuses an installed extension with unsuitable role grants.
- ThunderID's initial agent-schema bootstrap retains bounded, redacted
  owner-only logs on a failed command, without automatically retrying it.

- BREAKING: `breg` and `bregctl doctor` refuse a database that still carries
  the attachment verification shape v0.43.0 and earlier installed (a
  `registry_internal.registry_attachment_verification` table with a
  `lease_id` column, or without the
  `registry_internal.registry_attachment_verification_jobs` table), with
  `startup.database.pre-1-0-schema`, before the role and catalog checks that
  reported it as missing grants or as catalog drift to restore from a backup
  carrying the same shape. `bregctl plan` and `bregctl apply` refuse it with
  `apply.database.pre-1-0-schema` before any other database outcome, where
  they reported an active package as ready or already active, and the
  commands that bind the active registry refuse it as
  `<command>.active-registry.pre-1-0-schema`. Migration: create a fresh
  database, rebuild the package with the v0.44.0 `bregctl test` and
  `bregctl package`, because a package an earlier release built records
  that release's schema fingerprint, and run
  `bregctl apply --package DIR --initial`.

- BREAKING: `registry_internal.registry_attachment_verification_jobs` and
  the hook delivery state refuse a `leased` row without a `lease_expires_at`,
  through the corrected shared dispatch job and delivery state shapes, and the
  managed schema fingerprint changes with them. Migration: install the release
  on a fresh database.

- BREAKING: attachment verification audit entries use the schema
  `breg-attachment-verification-audit/v3`, with the same record fields as
  `/v2`. The keyed verification reference is derived under the
  `breg-attachment-verification-v2` domain from the verification id and the
  attempt's lease token, in place of the `breg-attachment-verification-v1`
  domain over the content digest, content type, and lease id, so a reference
  under one domain never matches one under the other for the same
  verification. Migration: a reader joining verification entries across the
  change branches on the schema.
- BREAKING: one 60 second attachment verification attempt covers both the
  storage read and the verifier call, so `breg` refuses at configuration load
  an `attachmentStorage.attemptTimeoutMilliseconds` (S3 storage only) plus
  `attachmentVerification.attemptTimeoutMilliseconds` above 55,000, with
  `breg.runtime.attachment-attempt-budget-exceeded`; the remaining five
  seconds are kept for recording the outcome. Migration: lower either timeout
  so the two add up to at most 55,000.
- BREAKING: attachment verification runs on the shared
  `registry-platform-dispatch` job core. Each pending verdict has one job in
  the `registry_internal.registry_attachment_verification_jobs` table, and
  `registry_internal.registry_attachment_verification` loses its
  `next_attempt_at`, `lease_id`, `lease_expires_at`, and `attempts` columns
  and the `registry_attachment_verification_pending` index, and gains a
  `verification_id` column. A failed attempt is retried after a delay
  drawn with equal jitter, 15 to 30 seconds for the first retry and doubling
  to at most one hour with jitter included, in place of a fixed 30 seconds; an attempt has 60 seconds in place of 180; and a lease a
  stopped worker left behind is retried after that delay and audited as
  `unfinished` by the worker that recovers it. Migration: the tables are not
  converted in place, so install the release on a fresh database. Operator
  queries that read the attempt count or lease from the verdict table read
  `attempt`, `state`, and `lease_expires_at` from the job table, joined on
  `verification_id`. A pending verdict whose job is missing or dead-lettered
  holds back the worker's last success, so
  `breg_worker_last_success_age_seconds` grows while one waits.
- BREAKING: hook destinations move from `eventDestinations` to
  `destinations.hooks` in `runtime.yaml` and in the `bregctl dev` clients file
  `dev-clients.yaml` (CFG-NAME-5). Migration: add a `destinations:` block,
  put a `hooks:` key under it, and move each `eventDestinations` entry under
  `hooks:` unchanged. A file that still writes `eventDestinations` is refused
  with `config.removed-key` naming `destinations.hooks`, and `breg` refuses to
  start on it. The destination binding digest a retained delivery was captured
  under is unchanged, so retained deliveries stay deliverable. `bregctl
  doctor` reports the check as `destinations.hooks`; its diagnostic codes are
  renamed in the hook vocabulary entry below.
- BREAKING: hook delivery audit entries use the schema `breg-hook-audit/v1`
  in place of `breg-webhook-audit/v3`, carry `"event": "breg.hook-delivery"`,
  and derive their keyed event and delivery references under the
  `breg-hook-event-v1` and `breg-hook-delivery-v1` domains. Migration: select
  hook delivery entries by the new schema or event name, and branch on the
  schema when joining references across the upgrade; a reference written
  before the upgrade does not match one written after it for the same
  delivery.
- BREAKING: local Rhai and WASM hook handlers run on the shared
  `registry-platform-hooks` executor, which uses the bare
  `registry-platform-script` engine. Hook programs lose the `join` helper the
  action planner engine carries. Migration: build the string in the program
  itself. A package whose hook calls `join` still compiles and activates,
  because the engine resolves functions when the program runs, and then
  dead-letters every delivery of that hook with the reason
  `handler-execution`. After upgrading, run `bregctl hook list` and look for
  `handler-execution` dead letters; fix the program, then replay them with
  `bregctl hook replay`.
  Action handlers keep `join`. The WASM hook entry point no longer shares the
  action handler module cache.
- BREAKING: the Rust module `registry_breg::webhook` is `registry_breg::hooks`,
  its `Webhook*` types are `Hook*`, and `registry_breg::hook_handler` is
  removed in favour of the executor in `registry-platform-hooks`. Migration:
  rename the imports. BReg runs no hook capability check; every declaration
  it accepted before is still accepted.
- BREAKING: the sending side of event delivery is named hooks throughout,
  with no aliases. Migration: update every script, alert, dashboard, and
  receiver that names the old words:
  - the operator verb `bregctl webhook` is `bregctl hook` (`sample`, `list`,
    `drain`, `replay`, `discard`), and its diagnostics name the artifacts
    `hook-sample` and `hook-operations` and the suggested actions
    `select-hook-event` and `verify-hook-operation`; the offline sample
    request target placeholder is `<configured-hook-request-target>`;
  - the codes `webhook.sample.event-refused`, `webhook.sample.render-refused`,
    `webhook.package.refused`, `webhook.operation.refused`,
    `webhook.claim.*`, and `webhook.worker.*` are `hook.*` with the same
    suffix;
  - `startup.webhook.retained-bindings` is `startup.hook.retained-bindings`,
    and `startup.event-destinations.refused`,
    `apply.event-destinations.refused`,
    `test.event-destinations.inventory-mismatch`, and
    `test.event-destinations.activation-failed` name `hook-destinations` in
    place of `event-destinations`;
  - `breg.event.webhook-projection-too-large`,
    `breg.event.webhook-destination-invalid`,
    `breg.runtime.invalid-event-destination`, and
    `breg.runtime.event-destination-id-collision` are
    `breg.event.hook-projection-too-large`,
    `breg.event.hook-destination-invalid`,
    `breg.runtime.invalid-hook-destination`, and
    `breg.runtime.hook-destination-id-collision`;
  - the operational events `WebhookWorkerIterationFailed` and
    `WebhookStateTransitionFailed` are `HookWorkerIterationFailed` and
    `HookStateTransitionFailed`, and every hook worker log uses the target
    `registry_breg::hooks` in place of `registry_breg::webhook`;
  - the metrics labels `worker="webhook"` and `queue="webhook-delivery"` are
    `worker="hook"` and `queue="hook-delivery"`, and the `bregctl plan`
    and `apply` check `webhook-bindings` is `hook-bindings`;
  - the Rust constants `WEBHOOK_*`, `MAX_WEBHOOK_*`, `MIN_WEBHOOK_*`, and
    `DEFAULT_WEBHOOK_*` are `HOOK_*`, `MAX_HOOK_*`, `MIN_HOOK_*`, and
    `DEFAULT_HOOK_*`;
  - in `registry-breg-client`, `verify_webhook_delivery`,
    `BRegWebhookDelivery`, `BRegVerifiedWebhookDelivery`, and
    `BRegWebhookVerificationError` are `verify_hook_delivery`,
    `BRegHookDelivery`, `BRegVerifiedHookDelivery`, and
    `BRegHookVerificationError`; the Node.js client exports
    `verifyHookDelivery`, `HookDeliveryInput`, `VerifiedHookDelivery`, and
    `HookVerificationRefusalCode`, the Python client exports
    `verify_hook_delivery`, and both report a refused delivery with the error
    kind `hook-verification` in place of `webhook-verification`.
  The signature and idempotency domains (`breg-webhook-signature-v1`,
  `breg-webhook-idempotency-v1`), the delivery tables, the compiled delivery
  identifiers, the destination binding digests, and the CloudEvents request a
  receiver gets are unchanged, so retained deliveries stay deliverable and
  receivers keep verifying.
- BREAKING: `attachmentStorage` and `attachmentVerification` in `runtime.yaml`
  name their destination `url`, not `endpoint` (CFG-VAL-7). Migration: rename
  `endpoint:` to `url:` in both blocks and keep the value. A file that still
  writes `endpoint` under `type: s3` or `type: http` is refused with
  `config.removed-key` at that member, and `breg` refuses to start on it;
  under `type: database` or `type: disabled`, which take no `url` either, it
  is refused as an unknown key. The value is kept exactly as written: no
  whitespace is trimmed, no host is mapped through IDNA, and no backslash is
  rewritten; a value holding whitespace, a control character, or a
  backslash, or a host the URL parser would rewrite, is refused instead. User
  information and a scheme other than `http` or `https` are refused when the
  file is decoded, with `config.invalid-value` at the member and the shared
  URL sentence. The S3 adapter and the verifier transport now
  come from `registry-platform-objectstore`; moving them changes no object
  key, no storage or verification binding digest a registry has pinned, and
  no request. The attempt timeouts, the attempt budget refusal, and the fresh
  database the attachment verification jobs need are the separate entries
  above.

- `bregctl plan` and `bregctl apply` name a refusal that happens before
  maintenance begins instead of reporting `apply.migration.failed` with advice
  to reconcile a migration that never started. A wrong migration role reports
  `apply.database.migration-role-refused`, a missing administrator-installed
  prerequisite `apply.database.prerequisite-missing` naming it, a refused
  catalog `apply.database.catalog-refused`, a refused database setting
  `apply.database-configuration.refused`, and a package id that derives no
  lock key `apply.package.lock-key-refused`. Each says nothing was changed.
- An initial `bregctl plan` or `bregctl apply` of a package whose declared
  schema fingerprint differs from the catalog its DDL installs, as one built
  by another release, is refused with `apply.package.fingerprint-mismatch`
  before maintenance begins. It previously failed after the DDL committed,
  leaving the database pinned in failed maintenance, and plan reported the
  package ready. The same rehearsal refuses, before maintenance and with
  nothing changed, a DDL statement PostgreSQL refuses
  (`apply.package.ddl-refused`, naming the SQLSTATE), a native pattern it
  rejects (`breg.field.pattern-syntax-invalid`), and a managed catalog it
  does not admit (`apply.database.catalog-refused`). Successor activations
  are not rehearsed this way.

- Add `POST /v1/proposals/{proposal_id}/task-grant-context`, a field-limited
  Proposal context read for a service profile that holds a
  `get-task-grant-context` grant and a nonempty `readableContextFields` subset
  of the Action's review-context fields. It binds the expected Action, frozen
  subject identity, context contract, accepted review policy, Casework request
  and task correlation, and requested fields, returns only the requested
  fields under current Record, row-boundary, membership, and consent rules, and
  conceals any mismatch before values are resolved. The grant is refused at
  compile time for a non-service profile or an Action without review context.
  Each read checks the current, non-withdrawn acceptance and the frozen digest
  and fingerprint, and a refusal is audited. The Coordinator reservation-review
  example reads task context through it.
- A manual Proposal Apply that hits a unique constraint rolls back its Record
  effects and durably blocks that application. It returns the same value-free
  `409 mutation.conflict`, disables Apply, and leaves Rebase available to correct
  the input. Stale Record revisions remain `412 precondition.failed` and do not
  create that block. Every package activation keeps that block until Rebase;
  one that changes the Action withdraws its Review round but keeps the refusal.
  Review recovery, `bregctl` and `applicationStatus` report it as
  `application-refused` rather than as a package change.
- Bind Proposal review delivery digests to the configured `review.source`,
  including source namespaces distinct from the registry id. Pending legacy
  submissions recover their acceptance under the same request and idempotency
  key. Handoff logs identify initial delivery, retries and acceptance with a
  hashed Proposal reference, authority and attempt count, without input values.
- Migration review compares Action behavior independently of display text and
  unrelated optional target fields. `migrationReviewRevision` in Action
  inspection exposes this comparison; runtime snapshot revisions remain strict.
  Review-required findings name each affected Action.
- BREAKING: the actions explanation format advances to `v1alpha7`, proposals
  to `v1alpha3`, access to `v1alpha7`, and lifecycle to `v1alpha8`. Actions and
  Proposals expose `migrationReviewRevision`; read-path grants name their target,
  through Record type and route, `rowReach` includes related-record reach, and
  lifecycle transitions name retry recovery reasons. Select the matching schema.
- `bregctl check` retains earlier findings when a Rhai authoring source is
  missing and reports the stopped compiler stage and affected explain subjects.
  Hook, access-profile, extension, vocabulary and manifest-projection findings
  point to the exact authored member and give cause-specific remedies. Journey
  failures name the step, profile and unreadable field, or the Action and missing
  required input.
- Warning findings now include a stable `rank` of `widens-access`, `performance`
  or `hygiene`. A profile that requires both scopes and purposes does not
  report `breg.access.profile-unrestricted-collection` or
  `breg.access.profile-unrestricted-rows`;
  `breg.access.profile-higher-classification` is always reported. Optional
  stored fields that no supported Record grant or Action can fill report
  `breg.record-type.stored-field-unfillable`.
- Add compiler-configured business identifiers on stored string fields. Records
  retain their internal UUID while BReg allocates, inside the write transaction,
  either a `sequence` number (`minimumDigits`, with an optional field-based
  `scope`) or a `random` code (`length`, from a fixed alphabet), each with an
  optional `prefix`. Generated fields and their scope fields must be `public` or
  `internal`, and scope fields cannot be references, because issued values and
  their scopes outlive record erasure.
  Existing fields can adopt generation through a reviewed backfill migration;
  Proposal Submit freezes generated values for Apply and Retry.
- Add the closed `logLevel` runtime setting to BReg, `breg-mcp`, and
  `breg-review`. Each existing product environment variable takes precedence,
  then the runtime file, then `info`; an unknown environment or configuration
  value refuses startup instead of falling back.
- Add optional `writableInputs` to Proposal grants. When present, Start refuses
  a value for any other Action input, and Edit, Revise and Rebase refuse a
  change to one, with `400 request.invalid` located at `/input/<apiName>`.
  Grants without the field behave as before and compile to the same output.

## 0.43.0 - 2026-10-21

- BREAKING: authored display fields reject prohibited Unicode controls and
  checked definition namespaces reject identifiers differing only by `-` versus
  `_`. Equivalent peer labels produce warnings. Run product checks and repair
  the reported locations; see [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).

- Preserve authored display on access profiles, statistical datasets, record and
  Proposal hooks, and derived fields. Model inspection includes native datasets,
  all project access-profile labels, field display, and module origins.
  Workspace metadata for the caller includes authored labels and descriptions
  for readable derived fields. Labels never select an identity or grant authority.
- BREAKING: the model, access, and actions explanation formats advance to
  `v1alpha6`, proposals to `v1alpha2`, and lifecycle to `v1alpha7`. Select the
  matching schemas. Action inputs retain optional authored `display` separately
  from the existing `label` fallback. Lifecycle states report their possible `turns`,
  including the ordered conditions for submitted work, from the runtime rule.
- Model explanation lists each source document's authored JSON Pointers before
  defaults and module composition. Consumers can distinguish a source member
  from a compiled default after resolving the object's source document and ID.
  Index-field, profile read-path, and target-permission diagnostics now retain
  the exact owning item, including its module extension block.
- Rebuild governed packages after upgrading. Dataset and access-profile
  presentation metadata now contributes to the compiled revision and artifact
  bytes.
- Activate display-only successor packages as metadata updates while retaining
  compatible frozen Proposal submissions. Unchanged rebuilds remain empty plans.

- Extend `bregctl explain access` with each Action target's runtime-enforced
  authority, whether the profile also has a direct Record grant, and the
  compiled write or existing-target role of each use. The report identifies
  Action target authority as additional to Record grants.

- BREAKING: enforce active reference integrity in PostgreSQL: active Records cannot
  reference tombstoned targets, and a target cannot be tombstoned while another
  active Record references it. Tombstoned Records and history retain their
  reference IDs. Conflicts remain value-free `409 mutation.conflict` responses.
  Existing deployments must build and apply a successor package against their
  deployed baseline before switching runtimes. `bregctl plan` checks activation
  prerequisites but does not validate live rows. Before live maintenance, apply
  the successor to a representative restored-data copy; repair any active
  references to tombstoned targets through the current package, refresh the
  copy, and repeat that validation before production activation.

## 0.42.0 - 2026-10-20

- Advertise a per-target availability route for immediate Actions with
  reference inputs. The route evaluates disclosed field guards without
  granting mutation authority and returns a closed unknown result when the
  required target facts cannot be disclosed.
- BREAKING: an immediate Action whose declared field guard fails at commit now
  answers `412 action.guard_failed` instead of `412 precondition.failed` when
  current-target admission checks pass and the selected profile can read the
  failed guard's target fields. The code confirms that blocker; it does not
  promise the Action would otherwise succeed. Effect application, proposed-value
  authorization, and database constraints run only after guards pass. An
  earlier refusal retains its normal response, while a stale condition or a
  guard that cannot be disclosed remains `412 precondition.failed`. Clients
  that match `precondition.failed`, for example to offer reload and retry, must
  accept the new code; older Rust clients report it as an unrecognized problem.
- BREAKING: the routes explanation format advances from `v1alpha5` to
  `v1alpha6` and includes the `availability` Action route kind. Consumers must
  select the `v1alpha6` schema.
- Correct generated Action response contracts: Proposal Start advertises its
  `201` Proposal response with `ETag` and `Location`, without immediate guard,
  handler, or Evidence failures. Immediate Invoke includes Evidence failures
  when Evidence is declared only in commit guards.
- Distinguish an explicit Review producer-ID mismatch from uncertain transport
  outcomes, with bounded diagnostics naming both configured IDs.
- BREAKING: when activation blocks submitted work, atomically withdraw its Review
  and close its application jobs. Before activating an incompatible package, check
  affected submitted Proposals and arrange requester recovery. A restoring package
  cannot revive those rounds or jobs; the requester must Cancel, or Rebase and
  Submit for fresh Review. Late results remain evidence, and authorized Get and
  List stay available even when approval arrives before any job exists. Recovery
  names the package-change block, and private metrics count its closed jobs.
- A `409 mutation.conflict` from a direct record create, patch or batch that
  violates a compare, int-range or vocabulary constraint now carries the
  members `recordType`, `constraintId` and `constraintKind` (`compare`,
  `int-range` or `vocabulary`), plus `left` and `right` for a compare
  constraint or `field` otherwise. The server omits all of them when the
  caller cannot read every field the constraint references; unique and
  temporal non-overlap conflicts stay generic. Clients that hold this problem
  to a closed member set must accept these members. The maintained clients
  expose them as the conflict's constraint, and a fixture journey's generic
  `mutation.conflict` expectation accepts them only when they match a declared
  constraint the step's access profile can read.
- Automatically erase expired Action and Proposal Evidence uses under the runtime
  role after their fixed 24-hour window, in bounded, audited batches. Manual
  `bregctl evidence-retention erase-expired` remains available to operators.
- Prune terminal webhook metadata after both the receipt and payload retention
  horizons permit it, preserving active and uncertain work, replay protection,
  and audit records. Dead letters also require completed payload expiry.
  Nonempty ticks report committed deletion counts; failures report a closed,
  value-free reason and any prior committed progress. Idle ticks stay silent.
- Include a closed `refusalReason` in read audit records where the refusal has a
  defined reason, without recording caller selectors or record values.

- BREAKING: request, operator, access-log and webhook audit records now name activation UUIDs
  `activationId`, reserving `packageRevision` for package digests. The affected
  audit schemas advance as documented in [audit identity](contracts/audit-identity.md).
  Import authority records preserve their original binding as `authorityActivationId`.
  Reference-hash inputs and domains are unchanged.
- Expire and audit every webhook delivery after its shared payload expires,
  including siblings whose payload was already erased.
- BREAKING: activation refuses before maintenance with
  `apply.hooks.local-retained` when local hook work still needs the active
  package. `bregctl webhook drain` attempts due local work under that package
  with attempt and time bounds. Apply audits this retained-local guard refusal
  in `breg-activation-audit/v1` with the outcome `refused`, which audit
  consumers have not seen before; an incomplete refusal audit returns
  `apply.audit.refusal-incomplete` with ready state unchanged. Other activation
  failure classifications retain their contracts.
- Let settled URL proposal decisions finish delivery after activation.
  Uncommitted proposals classified under a successor become non-replayable
  `hook.proposal.package_unavailable` dead letters, while committed answers
  retain receipt recovery without applying twice. An interrupted final attempt
  with no recoverable receipt instead becomes `worker-interrupted` without a
  proposal code and may remain eligible for explicit replay to the receiver.
  `webhook list` exposes `proposalCode` and a bounded `proposalSummary` for
  the superseded-activation refusal; it does not expose other handler-authored
  summaries.
- BREAKING: `webhook list` reports `replayEligible` only when the captured
  operator permission and the product proposal policy both allow a replay,
  alongside the state, payload, and binding checks. A dead letter that replay
  would refuse now reads `false`; it read `true` before.
- Classify added events as disclosure widening and removed events as narrowing.
  Changed projections and destinations require disclosure review in diff output;
  event changes remain applicable without reviewed migration SQL.

- BREAKING: this release carries no state migration from 0.41; apply it to a
  fresh database and keep the 0.41 database for reconciliation and rollback.
- Native adopter tests can capture several disclosed Action results from one
  resumable `bregctl examples` invocation and assert an exact unordered set of
  collection member identities plus selected domain field values in journeys.
  Existing single-result examples and count-only journey assertions remain
  valid.
- `bregctl init --from publicschema` derives a bounded `structured` list for
  a multivalued class property when its range class explicitly declares
  `inline_only: true`. Each generated field is a closed object with a required
  `values` array of at most 50 complete flat scalar or enumerated objects and
  a 16384-byte field bound; required value members stay required. Existing
  scalar and enumeration lists retain their 4096-byte bound. This supports
  `ProfessionalLicense.profession_code` as `CodedValue` objects and
  `WaterUseAuthorization.authorized_water_quantity` as `QuantityValue`
  objects. Relationship-valued lists, identifiers, nested class shapes,
  polymorphic ranges, cycles, explicit targets and selected target entities
  remain refused. Existing single-valued projections, Actions, access grants
  and runtime behavior are unchanged.
- BREAKING: generated text columns and indexes use PostgreSQL's built-in
  `pg_catalog.pg_c_utf8` collation, and the managed-catalog fingerprint is
  stable across PostgreSQL 17 and 18. PostgreSQL 17 is now the minimum for
  runtime, spatial provisioning, migration receipts, and schema-test receipts.
  A non-UTF8 database, an unvalidated PostgreSQL 18 NOT NULL constraint, or a
  managed text collation that differs is refused with recovery guidance.
- Immediate Action row policies grow linearly with the number of effects, and
  each distinct target row is loaded and locked once during execution and
  replay authorization. Unchanged policy definitions retain their PostgreSQL
  catalog identity; exact catalog verification still refuses a policy changed
  without updating its compiler marker.
- BREAKING: a Review result from Registry Casework names the policy outcome
  it settled on, and BReg reads it. Upgrade Casework and every review
  producer, including BReg, in the same release. A 0.41 BReg refuses an
  approved result that names an outcome, and this BReg refuses a 0.41
  approved result that names none; either way an approved Proposal stays
  `submitted` until both sides are upgraded.
- BREAKING: an event with no compiled delivery is bounded at 1 MiB, the
  Version 1 signable bound, instead of 2 MiB, and a larger one is refused
  when it is recorded. The runtime logs the envelope size and bound with the
  fix: project fewer or smaller fields into the event.
- The Rust client's `verify_webhook` delegates to the shared hooks receiver.
  Invalid delivery time, duplicate signed header, oversized body, and
  undersized key failures now have distinct codes and messages that name the
  input to fix without rendering it. A signed header that is not visible ASCII
  is refused as `malformed-signature`.
- A Proposal prepared without an optional input serves its review context:
  an `input` field whose input was omitted reads `null`, and so does a
  `record` field whose optional reference input was omitted or whose
  optional Record field is empty, as the published context schema already
  declared. The review-context read refused such a Proposal before.
- The Rust, Node.js and Python clients refuse a Proposal transition whose
  link is unavailable with a message naming the link's `reason` and
  `recovery`, for example `reason pending-review, recovery refresh` for an
  Apply prepared before the Review is decided. The refusal kind stays
  `invalid-request`; only the message changed from the generic "contract or
  attempt is invalid".
- The runtime logs one warning when the review authority refuses a review
  handoff for good and BReg records it `remote-refused`. The warning names
  the authority, the HTTP status and the Problem code, never the Proposal or
  its values, and tells the operator to check the review producer
  configuration and its grant; the Proposal reads `review-ended` with
  recovery `revise`.
- A rejected or applied Proposal keeps its `reviewStatus` link, so a client
  that follows links can still read the retained review result. The link was
  offered only while the Proposal was `submitted`, although the read itself
  served the result after a decision.

- BREAKING: retention windows other than the audit journal's live in a
  top-level `retention` block, the shape Scheduling and Messaging use.
  `idempotency.receiptRetentionDays` becomes `retention.receiptRetentionDays`
  and `eventDelivery.payloadRetentionDays` becomes
  `retention.hookPayloadRetentionDays`, the name Scheduling uses for the same
  hook payload window; defaults and bounds are unchanged, and
  `audit.retentionDays` stays where it is. Each old key, and each old
  `idempotency` or `eventDelivery` block, is refused with `config.removed-key`
  naming the new path. Before:

  ```yaml
  idempotency:
    receiptRetentionDays: 7
  eventDelivery:
    payloadRetentionDays: 7
  ```

  After:

  ```yaml
  retention:
    receiptRetentionDays: 7
    hookPayloadRetentionDays: 7
  ```

  Migration: move both keys into one `retention` block and delete the old
  blocks; the values stay as they are.

- BREAKING: a `taskGrantStatus` entry names its status resource
  `statusResource` (was `caseworkResource`), since any task authority, not
  only Casework, can answer grant status. The old key is refused with
  `config.removed-key` naming `statusResource`. Migration: rename the key;
  the value stays as it is.

- `GET /v1/proposals/{id}/submissions/{version}` reads one submitted
  version of a Proposal under Proposal Get authority: its frozen effect
  digest, its review result, and its application status as separate members,
  with `current` marking the latest version. A profile holding the supplemental
  `get-application-actor` Proposal operation receives the stored keyed
  `appliedBy` pseudonym and `appliedAt` on this read and Proposal Get. Both
  remain absent from Proposal List and from reads without the operation. No
  response carries the raw issuer or subject. Once neither the review result nor the application
  receipt is retained, the read answers 410 `proposal.submission_expired`.
  A non-canonical or unknown version is concealed like an unknown Proposal.
- Published Proposal schemas now reject a decision `publicReason` that is
  whitespace-only or contains control characters, matching the client
  contract for reviewer text.
- BREAKING: the Proposal list takes `limit` (1 to 100, default 50) for its
  page size and refuses `top` with `query.invalid` naming `limit`. An
  ingestion run listing takes `cursor` and answers `nextCursor`, and refuses
  `after` with `query.invalid` naming `cursor`. Both refusals come after the
  caller's authority is checked, so an unauthorized caller still sees
  concealment. Record, metadata, statistics and GIS lists keep `$top` and
  `$skiptoken`. The Rust `BRegProposalQuery.top` field is `limit`;
  `BRegIngestionRunListQuery::after` is `cursor` and
  `BRegIngestionRunPage::next_after` is `next_cursor`; the Node.js and Python
  clients take `cursor` and return `nextCursor`.
- `bregctl dev` pulls the same pinned PostgreSQL image from Docker Hub after
  ECR Public throttled hosted development journeys. Existing owned containers
  at the prior exact ECR reference remain valid.
- BREAKING: projects declare `recordTypes` and Actions. Immediate Actions
  commit their plan in one transaction; durable Proposals freeze the same plan
  for inspection, optional Review, and independently authorized application.
  The old entity-backed change-request model and its routes are removed.
  Build packages from the current project format and apply them to a fresh
  database. This baseline provides no compatibility layer or state migration
  for the removed contracts.
- BREAKING: Rust, Node.js and Python clients use standalone Proposal methods.
  In Node, `immediateActions` and `selectImmediateAction` become `actions` (with
  a declared mode) and `selectAction`; Action `contractFingerprint` becomes
  `revision`, and BReg-owned `Entity` identifiers become `RecordType` identifiers.
  Replace lifecycle methods with `startProposal`, `prepareProposal`,
  `executeProposal` and `recoverProposal`; replace request attachments with
  `uploadProposalAttachment`, `downloadProposalAttachment` and
  `deleteProposalAttachment`. Request history is replaced by explicit
  `getProposal` and `listProposals` observations. Rust and Python expose the
  corresponding snake-case methods. Recovery requires a fresh authorized
  Proposal read. See the [Node client](../../crates/registry-breg-client-node/README.md#standalone-proposals)
  and [Python client](../../crates/registry-breg-client-py/README.md#standalone-proposals)
  for the replacement flows.
- BReg metadata uses version 2 and describes each profile's Proposal operations,
  readable inputs and governed document-slot requirements. The client refuses
  older metadata versions; regenerate packages and update clients together.
- Review context can project a declared supporting document without granting
  ordinary Proposal Get. Downloads use the frozen submission's bytes and
  recheck current context disclosure, verification and retention. Review status
  exposes the accepted provider `requestId` for independently authorized
  history and notes reads; human context does not expose that ID.
- `bregctl dev` seeds and retained example results use `recordType`. Removed
  authoring keys name their replacements, and model inspection includes each
  field's compiled `fieldType`, including fields absent from query projections.
- Review policies select the provider's current policy by ID by default. An
  optional complete version and digest pin requires an exact policy. Once
  accepted, a Review keeps its exact policy and frozen submission identity
  across retries and recovery.
- Filtered, sorted lists use declared indexes under `recordTypes[].indexes`.
  The compiler appends the record ID to each index, so an index accepts at
  most 31 authored fields. Source views allow the PostgreSQL planner to reach
  those indexes while row-level security continues to enforce disclosure.
  Index fields matching equality filters followed by the sort field support
  indexed continuation; a range or `in` filter on a leading field can still
  require a sort for each page.
- `bregctl dev` requests local client tokens for the resource that
  `issuer.clientResources` assigns to that client. Previously, startup requested
  every token for the owner BReg audience, so an owner that registered a client
  for another local product refused its token and could not start.
- `bregctl dev` accepts a development issuer's RS256 verification key only
  when the published key declares `use: sig`, lists `verify` alone if it lists
  `key_ops`, and carries no private member. The pinned ThunderID 1.0.1 issuer
  publishes such keys, so an existing local session starts as before.
- BREAKING: a Proposal lifecycle event's `subject.recordReference` is the
  Proposal's resource path, `/v1/proposals/{id}`, instead of a hashed
  reference. Record events keep their hashed reference. A receiver that
  matched Proposal events by the hashed value matches the path instead.
- BREAKING: `applicationStatus.recovery` is `retry` or `correct-input`.
  The never-emitted `refresh` and `receipt-only` values are removed from the
  schema and from the Rust `BRegApplicationRecoveryHint` and Node.js types;
  a document carrying either is refused as malformed. Apply, Retry and Revise
  link availability keeps both values.
- BREAKING: under required Review, `applicationStatus.state` reads
  `awaiting-review` until an approved result exists, in both application
  modes. `application-refused` now means only that an executor refused the
  frozen effects. A changes-requested or provider-ended Review is reported by
  the `apply` link's availability as `review-changes-requested` or
  `review-ended`, each with the new recovery `revise`. `applicationStatus.recovery` no longer lists the never-emitted
  `terminal`. The Rust, Node.js and Python clients and the generated project
  SDKs accept the new values; update clients with the server.
- BREAKING: a Review that rejects a Proposal's current submission ends the
  Proposal. It moves to the terminal state `rejected` in the transaction that
  records the result, with a `rejected` lifecycle event whose `authorityKind`
  is `review`. Submit, Edit, Revise, Rebase, Apply, Retry and Cancel answer
  409 `proposal.rejected`, including after a package activation changes the
  Action revision, and each command link reads `review-rejected` with
  recovery `receipt-only`. An attachment upload or removal is an Edit and
  answers the same with either attachment storage. The OpenAPI documents
  declare 409 on every Proposal command and attachment write.
  `applicationStatus.state` reads `rejected`. A changes-requested result keeps
  the Proposal `submitted` and revisable and records a `review-returned`
  event. Proposal `state`, event `transition` and `authorityKind`, and the
  Rust, Node.js and Python client types accept the new values. Migration: a
  client that waited for Revise after a rejection starts a new Proposal
  instead; a receiver that switches on `transition` or `authorityKind` adds
  the new values.
- BREAKING: every Proposal document and lifecycle event carries `turn`:
  `party`, `official` or `nobody`, whose move the Proposal waits on, derived
  when it is read and never stored. `turn` is required in the Proposal
  document and Proposal event schemas. `GET /v1/proposals?turn=party` (or `official`, `nobody`) lists only
  Proposals with that turn, and `state=rejected` lists rejected ones; any
  other value is concealed like every malformed list query. A page may hold
  fewer than `limit` items, so keep paging while `nextCursor` is present.
  The Rust `BRegProposalQuery` gains `turn`. Migration: a receiver that
  validates Proposal events against a pinned copy of the schema refreshes it.
- Proposal Get, each Proposal in a list, and the per-version submission read
  carry `decision` once the reviewer decided the submission: `status`,
  `decidedAt` and, when the reviewer wrote one for the subject,
  `publicReason`. It is read through the review protocol's result type, and
  the public reason is the only reviewer text BReg serves. A read that serves
  a public reason records a fixed `proposal-review-public-reason` marker in
  its audit entry, never the text. Lifecycle command responses omit
  `decision`.
- The `apply` link's availability tells the truth about Reviews that cannot
  approve the current submission: an approval past its `availableUntil`, an
  `answered` result, and a review submission that failed for good read
  `review-ended` with recovery `revise` instead of `pending-review` with
  `refresh`. While delivery or result lookup is failing it reads
  `dependency-outage` with recovery `retry`. When Revise is the recovery, the
  Retry link reports the same reason instead of `invalid-input`.
- BREAKING: Apply, Retry and Revise link availability no longer lists the
  never-emitted recovery `terminal`. It is removed from the schema, the Rust
  `BRegRecoveryHint`, and the Node.js and Python types; a document carrying it
  is refused as malformed. Migration: drop any `terminal` branch; a rejected
  Proposal reads `receipt-only`.
- The Rust, Node.js and Python clients read one submitted version with
  `read_proposal_submission` (`readProposalSubmission` in Node.js), which
  follows the Proposal's self link and decodes `decision`, and a lapsed
  version's 410 `proposal.submission_expired` as a Problem. The client
  capability inventory names it and the `limit` and `turn` list options.
- The per-version submission read's 410 audits a result count of zero, not a
  one-record read.
- BREAKING: `bregctl explain lifecycle` answers
  `breg/lifecycle-explanation/v1alpha6`, which adds the `rejected` state, the
  `reject` transition from `submitted`, and its `review-authority-result`
  enforcement. `bregctl explain events` answers
  `breg/events-explanation/v1alpha6`, whose Proposal transition selection adds
  `rejected` and `review-returned`; a Proposal hook may select either.
  Migration: select the `v1alpha6` schema for both formats.
- `bregctl dev` verifies the webhook deliveries it receives with the shared
  hooks receiver, the verifier the clients use, and keeps only its local
  checks of content type, event id, time, generation and attempt.
- Cancel, and Revise or Rebase of a submitted Proposal, close the Proposal's
  queued, applying or blocked automatic application job in the same
  transaction, so the job reads `cancelled` instead of remaining inert queued
  work the worker can never claim. Installation widens the job state check on
  an existing database.
- The Python client exposes `verify_webhook_delivery`, the shared Rust webhook
  verifier the Node client already offers, with keyword-only `method`, `path`,
  `headers`, `body` and `key`. Refusal raises `BaseRegistryClientError` with
  kind `webhook-verification`. The durable receiver example verifies with it
  instead of its own HMAC code.
- BREAKING: `bregctl doctor` names why a database connection was refused:
  `startup.database.unreachable`, `startup.database.capacity-exhausted`,
  `startup.database.tls-refused`,
  `startup.database.authentication-refused`, `startup.database.missing`,
  `startup.database.timeout`, `startup.database.configuration-refused`, or
  `startup.database.secret-refused`, replacing `startup.database.connection-refused`.
  Missing or extra managed schemas, tables, views, sequences, functions, and indexes, and a
  removed unique constraint, required column, or required column's `NOT NULL`
  marker, report `startup.database.catalog-drift` and name up to 64 affected
  identifiers instead of `startup.database.unready`. After each repair, rerun `doctor` to find any
  remaining drift. Automation that matches the earlier codes must match these.
- BREAKING: `bregctl package` and `bregctl check --production` refuse a
  `canonicalBaseIri` in the reserved `.invalid` namespace, such as the one
  `bregctl init --from` writes, as `breg.registry.canonical-base-iri-reserved`
  at `project.project.canonicalBaseIri`. `breg` and `bregctl apply` refuse a
  package that carries one unless its database was initialized for the
  `local` environment, as `bregctl dev` initializes it: `apply` reports
  `apply.package.deployment-identity-refused` and `doctor` reports
  `startup.package.refused`. Point `canonicalBaseIri` at a hostname you
  control, rerun `schema-test`, and rebuild the package.

- `authentication.oidc.allowInsecureHttp: true` permits plain HTTP beyond
  loopback to the configured issuer and to a JWKS URI declared in
  `jwksSource`. Without it, an HTTP issuer or key URI outside loopback is
  refused. While it is set, `breg` logs a startup warning and `bregctl doctor`
  reports the `authentication.insecure-http` warning advisory, in its JSON
  `advisories` too. The doctor report heads its advisories `Advisories:`
  (was `PostgreSQL advisories:`), since they are no longer only PostgreSQL's.

- Unlike the token-verifying runtimes, `breg-review` gains no
  `allowInsecureHttp` setting: it sends its client credentials to the
  issuer's token endpoint, so it signs people in only with an HTTPS issuer,
  or a loopback one under `listener.tlsTermination: development-loopback`.
  `signIn.allowInsecureHttp` is refused as an unknown key, and a plain HTTP
  issuer beyond loopback is refused at `breg-review check` with
  `breg.review-runtime.plain-http-endpoint`.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Base Registry Engine client, requires Python 3.11 or later: its
  `Requires-Python` is `>=3.11` (was `>=3.10`), and its wheels are built
  against the Python 3.11 stable ABI and named `cp311-abi3` (was `cp310-abi3`).
  Python 3.10 is no longer supported. Migration: run Python 3.11 or later.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Base Registry Engine client, requires Node.js 24.11.0 or later:
  its `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.
- BREAKING: revision history no longer reads a revision journaled under an
  immediate action's effect identifier. The detail read of such a revision,
  and any list page that includes it, answer `503 source.unavailable`, whether
  or not the active package still declares that effect. Only v0.38.0 and
  earlier journaled an action's revision this way; every release since
  journals it under the entity's canonical operation identifier, such as
  `records.person.create`, and v0.40.0 serves only a database a v0.40.0 apply
  created. A database v0.40.0 created needs no action. Rows an earlier release
  wrote are not read in place: apply to a new database, as v0.40.0 already
  required.
- BREAKING: a database without the subject access-log storage is no longer
  verified or served. v0.38.0 introduced the storage, and every apply since
  installs it whether or not the package declares `accessLog`; a database
  last applied by an earlier release was served without it, until its next
  apply, as long as its package declared no `accessLog`. Startup now refuses
  such a database before binding a listener and writes nothing: with separate
  roles it answers `the Registry runtime role is missing grants the active
  package gives it`, and with one role `the Registry database is not ready
  for this package`. A database v0.40.0 created holds the storage and needs
  no action. A database last applied before v0.38.0 is not upgraded in place:
  apply to a new database, as v0.40.0 already required.
- Fixed actions accept omitted optional reference inputs on create and patch,
  consistently with optional scalar inputs. Supplied references still require
  an existing authorized target; explicit null and missing required inputs
  remain invalid. Handler reference restrictions are unchanged.
- Rust, Node.js, and Python metadata readers ignore unknown object members
  while retaining duplicate, type, required-member, and resource checks.
  Unsupported `requiredCapabilities` disable the affected executable binding
  without blocking supported operations. Immediate-action descriptors also
  recognize an optional must-understand capability list. Tombstone, batch,
  and lifecycle selection now report `required-capability`, where they
  reported `contract-mismatch`, when no selected operation carries
  capabilities the client understands.
- Well-formed unsupported metadata vocabulary now omits only the affected
  statistical dataset, descriptive change-request capability, selector, or
  spatial capability. An unsupported temporal mode keeps its `temporal`
  descriptor as served, because null already means the collection is not
  temporal. Supported siblings remain usable; malformed known fields,
  bindings, disclosure grants, and execution gates stay strict.
- Rust, Node.js, and Python clients handle valid unknown Problem codes by HTTP
  status and trace ID, with no inferred code or extension semantics. Known
  codes keep their exact validation; additive object members are ignored after
  duplicate checks. Malformed envelopes still refuse as protocol errors.
- The `immutable-identity-corrections` fixture demonstrates a required subject
  reference on creation and later description corrections using separate
  existing access profiles, with no subject-retargeting patch authority.
- `bregctl dev` compiles the captured project whenever it generates the local
  runtime and writes the compiled registry's one principal claim to
  `authentication.authorityClaims.principal`, where it always wrote
  `registry_principal`. A project whose entity profiles and action grants all
  name another claim, such as `principalClaim: sub`, now gets a local runtime
  that agrees with it; before, the engine refused that runtime because the
  configured principal claim was not the one the profiles require. A local
  client's token must carry the claim the project names; for `sub` that is the
  issuer's verified subject. A project with no authenticated grant keeps
  `registry_principal`, and a project whose grants all name
  `registry_principal` gets the same principal claim as before: no action is
  needed. An operated runtime is unchanged and still sets
  `authentication.authorityClaims.principal` itself.
- `bregctl dev` writes `authentication.authorityClaims.purpose`, as
  `registry_purpose`, only when a compiled access profile requires a purpose,
  where it wrote the member for every project. The engine accepts a purpose
  claim exactly when a profile requires one, so a project that requires no
  purpose now gets a local runtime the engine accepts. No action is needed.
- `bregctl dev` checks the generated runtime's authentication against the
  compiled registry before a first start retains the project's `.breg/dev`
  state, and refuses a project it cannot serve under one claim mapping:
  grants that name more than one `principalClaim` (the refusal lists them), a
  `principalClaim` of `scope`, and a `principalClaim` of `registry_purpose` in
  a project that requires a purpose. Each of these projects already failed
  later in the start, when the engine refused the generated runtime's claim
  mapping, so no project that started before is refused now. If affected, give
  every entity profile and action grant, including those a module contributes,
  one `principalClaim` that is neither the scope claim nor the purpose claim.
- BREAKING: the task-grant status check before a governed write, a later
  approval, or an application reports a 401 or 403 from the Casework status
  endpoint as an outage, so the request answers `service.unavailable` (503)
  where it answered `precondition.failed` (412): such an answer refuses the
  engine's own status credential, not the grant. A 404 still refuses the
  grant with `precondition.failed`. The check runs through the shared
  platform transport, which identifies itself with the user agent
  `registry-task-status` (was `registry-breg-task-status`) and bounds the
  whole attempt at ten seconds; the engine's own five-second bound on the
  check still ends it first. Migration: alert on `service.unavailable` for a
  misconfigured or revoked status client, and match the new user agent in
  Casework access logs.
- BREAKING: the runtime checks each `taskGrantStatus` entry when it reads
  the file, and refuses an invalid one as
  `breg.runtime.invalid-task-grant-status` at `/taskGrantStatus`, where only
  activation refused it, as `breg.runtime.invalid-binding`. The members are
  typed: `tokenEndpoint` is a URL; `clientId`, `clientAssertionAudience`,
  and `caseworkResource` are external identifiers (1 to 512 characters, no
  control characters), and `caseworkResource` is an absolute resource URI.
  `sourceIssuer` accepts an absolute URN issuer as well as a URL, since it
  is compared and never fetched. Migration: none for an entry the runtime
  already activated; a script that matched `breg.runtime.invalid-binding`
  for a malformed entry matches the new code.
- A `taskGrantStatus` entry takes the optional members `statusScope` and
  `statusPath`. Omitted, the engine requests the `casework:grants:status`
  scope and calls `/v1/task-grants/{grantId}/status` under `baseUrl`, as
  before. Set them only for a task authority that answers under another
  scope or route: `statusScope` is one scope token, and `statusPath` starts
  with `/` and holds exactly one whole `{grantId}` segment.
- A native `bregctl dev` fixture journey under a `sub` access profile may
  write `claims: {principal: "$localClientSubject"}`. The marker resolves to
  the selected local client's registered subject in the private captured
  project only; the authored journey file is unchanged. The marker is refused
  under any other principal claim and anywhere else in a journey.
- `bregctl dev` binds the Casework task-grant status services a
  `dev-clients.yaml` declares under `taskGrantStatus`, at most eight, each
  with its own status-only client on a numeric loopback endpoint, into the
  generated runtime. A machine client may declare `grants`, at most seven
  audiences each with 1 to 32 scopes that resource declares, to request
  ordinary tokens at other issuer resources; the grants change neither its
  primary scopes, its exported resource, nor its BReg admission. See
  `products/breg/DEV.md`.
- `bregctl dev start` pulls its PostgreSQL image from the Docker Official
  Images mirror `public.ecr.aws/docker/library/postgres` at the same
  digest, and its help names that reference. A session whose schema
  requires PostGIS still pulls `postgis/postgis` from Docker Hub. An egress
  allowlist for local development must admit `public.ecr.aws`. A retained
  session container on the Docker Hub `postgres:17.11` reference at that
  digest is still accepted.

## v0.40.0 - 2026-10-11

- The reviewed migration descriptor schema lists only the three change classes
  its semantic checker accepts. It refuses `compatible-additive` and
  `unsupported`, matching the existing `breg.migration.change-class` refusal;
  compiled package classifications remain unchanged.

v0.40.0 does not upgrade v0.39.0 state in place; apply to a new database.
Fresh installation creates the current schema directly, without conversion
or discard of earlier rows.

- The Rust, Node.js, and Python clients decode the caller-filtered
  `statisticalDatasets` metadata the runtime already publishes. Rust exposes
  `BRegMetadata::statistical_datasets()`, Node.js exposes
  `BRegMetadata.statisticalDatasets`, and Python exposes
  `BRegMetadata.statistical_datasets`. The decoder requires the closed
  dataset, dimension, calendar-period, digest, and operation shapes and
  retains accepted descriptions as inert metadata. It accepts `read-live`,
  `list-releases`, `read-released-series`, `read-latest-release`,
  `read-release-version`, `publish-release`, and `withdraw-release`. A
  release-only reader may receive the metadata with no entity or
  entity-operation authority. Upgrade a client that reads this metadata;
  no configuration or database migration is required.
- Record and GeoJSON continuation requests, responses, clients, and generated
  OpenAPI use the authenticated cursor codec's exact 10,978-byte ceiling. The
  previously shared 4,096-byte opaque-value bound could reject a valid
  server-issued cursor, including the observed 4,720-byte regression.
  Snapshot tokens retain their separate 4,096-byte limit, and a cursor of
  10,979 bytes is refused. Authenticated encryption, expiry, query binding,
  caller binding, and cursor encoding are unchanged. Rebuild and repin
  v0.40.0 packages because the generated OpenAPI change moves their revisions;
  DDL hashes and action and change-request fingerprints do not move.

- BREAKING: `bregctl` report `artifact`, `suggestedAction`, and baseline
  assurance words use kebab-case, such as `registry-project`,
  `correct-authoring-source`, and `runtime-bound`. Update report consumers;
  the selected artifact, corrective action, and assurance level are unchanged.
- BREAKING: `bregctl` operation and usage diagnostic codes use kebab-case
  segments, including closed codes copied from clients or planners. For
  example, `verify.runtime_config.path_invalid` becomes
  `verify.runtime-config.path-invalid`. Update code comparisons. HTTP Problem
  codes and decoded error classifications are unchanged.
- BREAKING: the migration ledger and `bregctl` status/reconcile reports write
  `compiled-additive` and `metadata-only`, where they wrote
  `compiled_additive` and `metadata_only`. The fresh ledger's constraints use
  these words; stored rows are not converted. Use a fresh database.
- BREAKING: the seven statistical operation names use kebab-case in generated
  OpenAPI, registry metadata, `/v1/registry`, and audit `operationId` values.
  For example, `read_live` becomes `read-live` and `publish_release` becomes
  `publish-release`. Rebuild packages and update metadata and audit consumers.
- BREAKING: a standing agent profile, one with `actorKind: agent` and no
  `taskGrant`, is refused when it holds `publish` on a statistical dataset,
  with `breg.access-profile.standing-agent-publish-forbidden`. Publishing and
  withdrawing a release commit at once, with no draft for a person to
  confirm. The unit entity profile of the publisher's id, which both
  operations are authorized through, meets the same rule when a module
  contributes it. Move `publish` to a profile a person or a service uses
  directly and rebuild the package: the runtime refuses to load one built
  with a standing agent publisher. `read-live` and `read-releases` stay
  available to a standing agent. No alias is provided.
- BREAKING: a governed action handler declares one ABI,
  `registry.action-handler/v1`. `registry.action-handler/v2` is no longer an
  accepted value. The action's own `evidence` declaration, and no longer the
  ABI identifier, is what lets a Rhai handler call `evidence::resolve` and
  what selects Evidence evaluation outside PostgreSQL, provider activation,
  the Evidence deadline, and the `503 action.evidence_failed` response in
  generated OpenAPI. To migrate, replace `abi: registry.action-handler/v2`
  with `abi: registry.action-handler/v1` in each action `handler`, keep the
  action's `evidence` block as written, and rebuild the package. A file that
  still declares `registry.action-handler/v2` is refused with
  `breg.action.handler-abi-invalid` at `actions[<id>].handler.abi`, and the
  message names the accepted identifier.
  `breg.action.handler-wasm-abi-unsupported` is removed, because a WASM
  handler has no second ABI to declare. `breg.action.handler-helper-contract`
  now reports an `evidence::` call in a handler whose action declares no
  `evidence`, and `breg.action.evidence-ceiling-invalid` now reports
  `evidence` on an action whose handler is not Rhai. A
  `registry.action-handler/v2` handler on an action with no `evidence` ran as
  an Evidence action with a zero-call ceiling; it is now an ordinary
  input-only action. Consuming Evidence from an action remains a trial.

- Runtime file flags use the help text "Runtime configuration file" and
  show `ABSOLUTE_FILE` wherever an absolute input path is required.

- BREAKING: the Rust, Node.js, and Python clients write eight error words in
  kebab-case (CFG-NAME-2): kind `invalid-request` (was `invalid_request`);
  the `protocol` codes `header-bounds`, `trace-context`, and `media-type`
  (were `header_bounds`, `trace_context`, `media_type`); the transport kind
  `response-too-large`; the token kinds `invalid-credential` and
  `scope-narrowed`; and the refused-token code `unregistered-error-code`.
  The codes RFC 6749 section 5.2 registers keep the specification's
  spelling. Migration: change what a consumer of a client error compares.
  No file an adopter writes changes.
- BREAKING: the Rust, Node.js, and Python clients write their own remaining
  eighteen words in kebab-case (CFG-NAME-2): the kinds `not-found`,
  `metadata-selection`, `lifecycle-promotion`, and `webhook-verification`;
  the `protocol` codes `entity-tag`, `profile-link`, `cache-policy`, and
  `representation-digest`; the `metadata-selection` codes `not-found`,
  `unbound-source`, `profile-mismatch`, `unsupported-operation`,
  `required-capability`, and `contract-mismatch`; the webhook verification
  codes `missing-header`, `malformed-signature`, `signature-mismatch`, and
  `unsupported-version`; and the attachment slot value kind `not-selected`.
  Each was the same word with an underscore. The Problem `code` the registry
  answers (`resource.not_found` among them) is unchanged. Migration: change
  what a consumer of a client error, a webhook verification refusal, or an
  attachment slot value compares. No file an adopter writes changes.
- BREAKING: `registry.yaml` opens with
  `apiVersion: id.registrystack.org/formats/breg/project/v1alpha1` and
  `kind: BRegProject`, and names the registry in a top-level `project` block
  (was `registry.registrystack.org/v1alpha1`, `RegistryProject`, and the
  `registry` block). The earlier header and block are refused by name.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: `module.yaml` opens with
  `apiVersion: id.registrystack.org/formats/breg/module/v1alpha1` and
  `kind: BRegModule` (it had no header). A module without them is refused with
  `config.missing-envelope`. Module digests are unchanged. Migration steps are
  in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `runtime.yaml` writes
  `apiVersion: id.registrystack.org/formats/breg/runtime/v1alpha1` (was
  `registry.registrystack.org/breg-runtime/v1alpha1`). The earlier value is
  refused with `config.retired-api-version`. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: each `bregctl explain` payload carries its own `apiVersion`,
  `id.registrystack.org/formats/breg/<format>/v1alpha4`, and a kind that opens
  with `BReg`, such as `BRegAccessExplanation` (all nine shared
  `registry.registrystack.org/breg-explain/v1alpha4` and wrote kinds such as
  `AccessExplanation`). The table of values is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- Every `bregctl --format json` report opens with
  `apiVersion: id.registrystack.org/formats/breg/ctl-report/v1alpha1` and
  `kind: BRegCtlReport`, ahead of `ok` and `command`. The change is additive:
  the members a command already wrote are unchanged.
- BREAKING: a consent record states the longest a give lasts as
  `consentRecord.validity.maximumDurationDays`, a whole number of days from 1
  to 3652 (was `maxDuration`, an ISO 8601 duration text such as `P365D`), in
  `registry.yaml`, in `module.yaml`, in the compiled package, and in
  `bregctl explain access`. `maxDuration` is refused with
  `config.removed-key`. A duration in years, months, or weeks is written as
  the days it stands for, and the smallest duration is one day. Lock the
  project and rebuild the package after the edit. A package the previous
  release built states `maxDuration` and is refused, as a current package and
  as a predecessor. No stored row is rewritten. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: a vocabulary under `manifestProjection.vocabularies` names the
  page that publishes it as `externalReference` (was `externalRef`), in
  `registry.yaml` and in the compiled package. `externalRef` is refused with
  `config.removed-key`. The rendered Registry Manifest keeps its own
  `external_ref`. Rebuild the package after the edit; no stored row changes.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: a client listed under `authentication.oidc.assertionIssuers` in
  `runtime.yaml` names at least one issuer. `assertionIssuers: {kiosk: []}`
  is refused with `config.invalid-value` at
  `/authentication/oidc/assertionIssuers/kiosk`: remove the client, which
  then may exchange from no authority as before, or list its issuers.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: `authentication.oidc.deniedKids` in `runtime.yaml` names at
  least one key or is left out. `deniedKids: []` is refused with
  `config.invalid-value`, and the refusal says to delete the member. A file
  with no `deniedKids` denies no key, as `[]` did. `bregctl init` and
  `bregctl dev` no longer write the empty list. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `attachmentStorage`, `attachmentVerification`, and
  `fieldEncryption.provider` in `runtime.yaml` name their variant in `type`
  (was `kind`), and the field encryption variant `localFile` is written
  `local-file`. The `kind` member is refused with `config.removed-key`, and
  `type: localFile` with `config.unknown-variant`. The other variant words
  are unchanged. Nothing stored changes.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: the issuer key source names its variant in `type` (was `kind`):
  `authentication.oidc.jwksSource.type` in the engine's `runtime.yaml` and
  `resourceServer.jwksSource.type` in the `breg-mcp` runtime file. The words
  `discovery`, `uri`, and `static` are unchanged. The `kind` member is
  refused with `config.removed-key`, naming `type`. Nothing stored changes.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: `runtime.yaml` reads the keys of `eventDestinations` as local
  identifiers and the client keys of `assertionIssuers` and `trustedActors`
  as external identifiers, and refuses a key that is not one with
  `config.invalid-value` at the key. No event destination key that was read
  before is refused. A client key that carries a control character is newly
  refused; an OAuth client identifier never does. Nothing stored changes.
  Details are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable
  move".
- BREAKING: an access profile that writes no `principalClaim` is refused
  with `config.missing-key` when `registry.yaml` or `module.yaml` is read.
  The compiler already refused it, so no accepted project changes. The
  compiler keeps `breg.access-profile.principal-claim-required` for a claim
  written empty and no longer reports `breg.import.principal-required` or
  `breg.access.membership-authentication`. The published project schema
  lists `principalClaim` as required. Details are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- An `entities` list that writes one `id` twice in a `registry.yaml` or a
  `module.yaml` is refused when the file is read, with `config.duplicate-id`
  at the `id` of the second item (was `breg.entity.id-duplicate` at the list,
  from the compiler). `breg.entity.id-duplicate` stays for an entity that
  more than one file contributes. No accepted project changes.
- `bregctl init` opens `registry.yaml`, `modules/record-notes/module.yaml`,
  and `runtime.example.yaml` with a `# yaml-language-server: $schema=` line
  naming the published schema of the file, so an editor checks the file with
  no setup. The line is a comment: the reader, module digests, and package
  digests do not see it, and an existing project needs no edit.
- BREAKING: `bregctl test --baseline-package`, `bregctl package
  --baseline-package`, and `bregctl diff` do not read a deployed package the
  previous release built as a baseline. It carries the retired package
  `apiVersion` and the retired spellings, and is refused before its sources
  are read, with `package.baseline.retired-api-version` or
  `diff.baseline.retired-api-version`, and `bregctl plan` and `bregctl
  apply` refuse the package as a predecessor. A history descriptor a database
  retained under the earlier bound names is refused when it is read. Build
  the package with this release and apply it to a new database.
- BREAKING: a field type writes its bounds as `minimumLength`,
  `maximumLength`, and `maximumBytes` (were `minLength`, `maxLength`, and
  `maxBytes`) in `registry.yaml`, in `module.yaml`, in the compiled package,
  in the registry metadata document, and in `bregctl explain` output. An
  earlier name in a project or module is refused with `config.removed-key`.
  JSON Schema keywords inside a structured field's `schema` and in the
  generated OpenAPI document are unchanged. Lock the project and rebuild the
  package after the edit. Action and change-request contract fingerprints,
  statistical dataset definition digests, and the Evidence export
  `behaviorRevision` hash the bounds under the names a project writes, and a
  fingerprint no longer hashes the `anonymous` member a permission once
  carried: every action and change-request fingerprint changes, with the row
  policies in the generated DDL that state it, and a consumer that pinned a
  `behaviorRevision` generates its Evidence source export again. No SQL
  migration runs. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `runtime.yaml` writes the event destination profile words in
  kebab-case: `networkProfile` is `production-https` or
  `loopback-development-http`, and `dnsFamily` is `dual-stack-strict` or
  `ipv4-only`. An earlier word is refused with `config.unknown-variant`. The
  stored binding digest of a destination is unchanged. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `runtime.yaml` renames eleven members to the shared spellings:
  `database.pool.maxSize` to `maximumConnections`,
  `authentication.oidc.maxTokenLifetimeSeconds` to
  `maximumTokenLifetimeSeconds`, `jwksCache.maxDocumentBytes` to
  `maximumDocumentBytes`, `jwksCache.requestTimeoutMilliseconds` to
  `attemptTimeoutMilliseconds`, `audit.retainDays` to `retentionDays`,
  `cursor.maxAgeSeconds` to `maximumAgeSeconds`, `wasmExecution.maxModuleBytes`
  and `maxGuestMemoryBytes` to `maximumModuleBytes` and
  `maximumGuestMemoryBytes`, and `timeoutMilliseconds` to
  `attemptTimeoutMilliseconds` under `fieldEncryption.provider`,
  `attachmentStorage`, and `attachmentVerification`. Values are unchanged. An
  earlier key is refused with `config.removed-key`. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `bregctl --format json explain lifecycle` spells the `id` of each
  of its twenty-one enforcement layers in lowercase kebab-case, such as
  `caller-authentication` (was `caller_authentication`). The table of values
  is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- The `bregctl explain` contract schemas type the module, action, effect,
  consent organization, consent group, and lifecycle `id` members as
  `$defs/LocalId`. The registry project already holds these identifiers to that
  grammar, so no output changes.
- BREAKING: `bregctl --format json explain actions` and `explain routes` tag
  every union with `type` (was `kind`): a target `source`, an effect target
  `binding`, an effect field mutation and its `value`, and each entry of
  `routes[]`. An effect field value reads `from-input` or `from-effect` (was
  `from_input`, `from_effect`). The table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `bregctl --format json explain actions` spells what it states
  about a handler, its evidence, and a requirement in lowercase kebab-case,
  such as `reads: supplied-inputs-only` (was `supplied_inputs_only`). The
  eleven values are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: `bregctl --format json explain queries` names each of the eight
  members of `operations[].bounds` `maximum<Thing>`, such as `maximumPageSize`
  (was `maxPageSize`). The table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `bregctl --format json explain actions` reports how long an
  accepted Evidence assertion is retained as `evidence.retentionDays: 1` (was
  `retentionSeconds: 86400`). The retention itself is unchanged.
- BREAKING: `bregctl --format json explain access` spells its own constants
  in lowercase kebab-case: each of the seven `claimContractError` values, such
  as `principal-claim-missing` (was `principal_claim_missing`), and, with
  `--scenario`, `mode: offline-synthetic` and `recordAccess: not-evaluated`
  (were `offline_synthetic`, `not_evaluated`). The table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `bregctl --format json explain change-requests` tags six unions
  with `type` (was `kind`): a `planner`, its `declaringOrigin`, the `target`
  of each of its `possibleWrites`, an effect target `binding`, an effect field
  mutation, and its `value`. It writes `reserved-create`, `from-field`, and
  `from-effect` (were `reserved_create`, `from_field`, `from_effect`).
  `requests[].review` is unchanged. A Casework source imported from this
  output is imported again with the same release's `caseworkctl source add`.
  The table is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable
  move".
- BREAKING: the access profiles a module writes on an entity
  (`module.yaml` `/entities/*/accessProfiles` and
  `/extendEntities/*/accessProfiles`) are read with the same rules as a
  project profile: `requiredScopes` is required (`unrestricted` or a list of
  at least one scope), `rowBoundaries`, `applyTargets`, and `requestPresence`
  take `unrestricted` or a non-empty list, and `[]` is refused. The published
  module schema states the member, and the project access findings
  `breg.access.profile-subsumes-narrower` and
  `breg.access.wildcard-spelled-item` also report a module profile. Migration
  steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: an action permission in an access profile no longer accepts
  `rowBoundaries` (an action has no rows; the row reach of its targets is
  written on each target), and a statistical dataset permission must name its
  `dataset` as an identifier. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- `bregctl check --format json` reports `status` (`complete`, `domain-refusal`,
  or `operational-failure`) beside `ok` and `command`, and `bregctl dev grant`
  JSON carries an empty `diagnostics` list. Both are additive.
- `runtime.yaml` `database` embeds the shared database block, so it accepts
  `trustedRootCertificateRef` (a secret reference to PEM root certificates that
  both the runtime and the migration connection trust in place of the platform
  roots) and `testOnlyPlaintext` (refused outside test builds as
  `breg.runtime.plaintext-database`, with the fix named). A malformed secret
  reference in `database` is now refused as `breg.runtime.invalid-database` at
  `/database` rather than as `config.invalid-value` at the member.
- BREAKING: `dev-clients.yaml` has a published JSON Schema, and `bregctl dev`
  decodes its identifiers, issuer and Evidence provider URLs, and mapping keys
  through the shared types. `issuer.exchangeIssuers[].mapping` is spelled
  `institutional-grant` or `first-party` (was `institutional_grant` and
  `first_party`), an identifier that starts with a digit is refused, and an
  issuer or `baseUrl` must be an absolute `http` or `https` URL. Migration
  steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- `editors/configure.py` maps the JSON formats `*-binding.json` and
  `examples/scenarios.json` beside the YAML formats for VS Code and Zed.
- A reviewed migration descriptor has a published JSON Schema generated from
  the types its reader decodes,
  `products/breg/generated/tools/migration-descriptor.v1alpha1.schema.json`,
  and `editors/configure.py` maps `modules/*/migrations/*/descriptor.json`
  anywhere below the project directory to it for VS Code and Zed.
- BREAKING: `registry.yaml` and `module.yaml` are read by the shared
  configuration reader. A file that writes null, an unquoted number where text
  is expected (`version: 1`), an ambiguous number, or a YAML anchor, alias,
  merge key, or tag is refused, and source refusals carry the reader's codes
  in place of `source.yaml.invalid` and `source.environment_expression`. A
  package whose sealed sources carry such a shape must be rebuilt from a
  corrected source. A comparison literal (`equals`, `afterEquals`,
  `beforeEquals`) still accepts `null` as a record value; a list or a mapping
  there is refused by the reader as `config.invalid-type` rather than at
  compile time. Migration steps and the code table are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: `runtime.yaml` is decoded by the shared reader. `breg` and every
  `bregctl` command that reads it report every problem in the file with the
  reader's code, path, line, column, and fix, and `breg` prints those
  diagnostics on stderr when it refuses to start. Runtime refusal codes the
  reader now decides (`runtime_config.document`,
  `runtime_config.governed_member`, `runtime_config.env_expansion`, and the
  file, envelope, and substitution codes) become reader codes, and
  `database.url`, `database.password`, and `database.plaintext` are refused as
  `config.removed-key`. The runtime file may be up to 1 MiB. The code table
  and migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: `runtime.yaml` secret references and URLs are typed by the shared
  reader. A `*Ref` member that is not `secret:file/NAME` or `secret:env/NAME`,
  and a `publicOrigin`, Evidence provider `baseUrl`, or task-grant status
  `baseUrl` or `sourceIssuer` that is not an absolute `http` or `https` URL,
  is refused as `config.invalid-value` at the member. A task-grant status
  `sourceIssuer` written as a `urn:` was accepted and is refused, and
  `authentication.oidc.assertionIssuers: {}` is refused: delete the member to
  apply no assertion-issuer rule. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: every integer member of `runtime.yaml` is refused outside the
  minimum and maximum the runtime schema states when the file is read, as
  `config.out-of-range` at the member, rather than after decoding as
  `runtime_config.invalid_bounds`, `invalid_oidc`, `invalid_oidc_leeway`,
  `invalid_audit`, `invalid_wasm_execution`, `invalid_binding`,
  `invalid_event_destination`, `invalid_attachment_storage`,
  `invalid_attachment_verification`, or `invalid_field_encryption` at the
  enclosing block. No value that was accepted is refused. A problem inside an
  `attachmentStorage`, `attachmentVerification`, or `fieldEncryption.provider`
  form is reported at its own member. The code table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: `registry.yaml` URLs and module digests are typed by the shared
  reader. A module lock `digest` that is not `sha256:` and 64 lowercase hex
  digits, and a `taskGrant.sourceIssuer` that is not an absolute URL, are
  refused at read as `config.invalid-value` rather than at compile as
  `module.lock.digest_invalid` and `access_profile.task_grant.invalid`. A
  Manifest projection `baseUrl`, `endpointUrl`, `accessUrl`, or `downloadUrl`
  that is not an absolute `http` or `https` URL without user information, or
  that is empty, is refused as `config.invalid-value`. The code table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: every integer member of `registry.yaml` and `module.yaml` states
  its minimum and maximum in the published schemas, and a value outside them
  is refused at read as `config.out-of-range` (or `config.invalid-value` at
  the field, for a string `maxLength` above 1000000, a decimal `precision` of
  0, and a CRS84 `precision` above 9) rather than at compile under a field,
  batch, attachment, statistical disclosure, or action evidence code. No
  value that compiled before is refused. The code table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: a list member of `registry.yaml` and `module.yaml` that is a set
  (access profile scopes, purposes, clients, operations, and field lists,
  read paths, access requirements, trusted intermediaries, change-control
  operations, effect `clear` lists, and hook projections and conditions)
  refuses a repeated item as `config.duplicate-item` instead of collapsing
  it. Delete the repeat to migrate. The member list is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: `provenanceFields` on a permission or an entity access profile is
  read as a set: a repeated item is refused with `config.duplicate-item`
  where the file is read (was `breg.access-profile.provenance-fields-invalid`
  at compile). Delete the repeat to migrate. Its words are unchanged, the
  published schemas mark them as member names, and the project schema now
  lists the member on an entity permission. A module profile's
  `taskGrant.sourceIssuer` is read as a URL, as a project profile's is.
- BREAKING: every configuration diagnostic code is named
  `breg.<area>.<condition>` in kebab segments, such as
  `breg.access.profile-unrestricted-collection` for
  `access.profile.unrestricted_collection`. A runtime rule decided after
  `runtime.yaml` is read is reported as `breg.runtime.<condition>` by every
  command, with no `startup.`, `verify.`, or other command prefix, and
  `bregctl check` reports a refused package as `breg.package.<cause>` rather
  than `check.package.<cause>`. Codes that name a `bregctl` operation, HTTP
  problem codes, and the reader's `config.*` and `yaml.*` codes are
  unchanged. Replace each code a script or alert matches; the old-to-new
  table is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: `bregctl check` reports in the diagnostic shape every Registry
  Stack check command shares. Its JSON report lists every error and warning
  under `diagnostics[]`, each with `severity`, a JSON Pointer `path`, a
  `source` naming the file, line, and column, and a `suggestedAction`
  sentence, in place of `findings[]` and `entities[id=...]` paths, and its
  human report prints `severity[code] file:line:column path` lines. A finding
  is a `warning`, `--deny-findings` is `--deny-warnings`, and a project,
  package, or runtime file the command cannot read exits 3 instead of 1.
  `bregctl check --runtime-config FILE` also checks a `runtime.yaml` offline.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: a package's `package.json` declares `apiVersion:
  id.registrystack.org/formats/breg/package/v2` and `kind: BRegPackage`.
  `breg` and every `bregctl` command refuse a package with the retired
  `registry.registrystack.org/package/v2` header, as a current package and as
  the predecessor `--baseline-package` or a runtime file names, and the
  refusal names the current apiVersion. Rebuild the package from the migrated
  project with this release and apply it to a new database with `bregctl
  apply --initial`. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: experimental statistical datasets in `registry.yaml` tag their
  period with `type: flow` or `type: stock` in place of `kind`, and a
  dataset `id` outside the local identifier grammar is refused when the
  project is read, as `config.invalid-value`, rather than by the compiler.
  Rename `period.kind` to `period.type`. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- The project, module, and runtime JSON Schemas admit `null` only in a
  comparison literal, as the reader does, and declare no `default: null`. The
  project schema states its `apiVersion` and `kind` as constants, an embedded
  `schema` member carries `x-registry-foreign: json-schema-2020-12`, and the
  project and module schemas are published as
  `https://id.registrystack.org/schemas/breg/project/project.v1alpha1.schema.json`
  and `https://id.registrystack.org/schemas/breg/module/module.v1alpha1.schema.json`.
- BREAKING: the files `bregctl` reads and writes beside a registry project
  (fixture journeys, reviewed migration documents, backup bindings, and the
  other tool formats) follow the Registry Stack configuration conventions: a
  current header, kebab-case values, and the shared reader's refusals. A
  package carrying a reviewed migration that an earlier release built no
  longer loads; migrate its documents and rebuild it. An Evidence source
  export an earlier release generated is refused by `evidencectl source`;
  generate it again. Every change and its migration step is in the "BReg
  tool and output formats" section of
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: the words that name a change between two compiled registries are
  written in kebab-case (CFG-NAME-2) in a reviewed migration `descriptor.json`
  (`changeClass`, `covers[].code`, `covers[].target.kind`, `recovery`), in a
  compiled package's `migrationPlan.changes`, and in the JSON and human
  output of `bregctl diff`, `plan`, `apply`, and `migration explain`:
  `data-backfill-required`, `access-or-disclosure-change`,
  `field-added-required`, `access-profile`, `exact-target-resume`,
  `lock-or-rewrite-risk`, `review-required`, `compatible-additive`,
  `role-change`, and the others, with the `checks` of `bregctl plan`
  (`migration-role`, `history-coverage`, and eight more). A descriptor in
  snake_case is refused with `config.unknown-variant` at the word, naming the
  kebab-case word. Rewrite the words in each descriptor, recompute the
  `planDigest` of its `rehearsal.json`, build the package again, and update
  what reads the commands' output. No stored word changes. The tables of
  every word are in the "BReg tool and output formats" section of
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md).
- BREAKING: a `${...}` substitution expression in a file `bregctl` reads as
  written (fixture journeys, schema-test credentials, model selection,
  development clients, example scenarios, migration descriptors, backup
  bindings) is refused with `config.substitution-not-allowed`; an earlier
  release kept it as literal text. Write the value, or in the credentials
  and development clients a secret reference, in its place. The same
  fragment section has the details.
- BREAKING: the nine `bregctl explain` output schemas take identifiers from
  the Registry Stack identifier catalog in place of their
  `registrystack.org/breg-explain/v1alpha3/<Kind>.schema.json` identifiers; a
  consumer that resolves them by `$id` replaces each old identifier with the
  new one the same fragment section lists. The schemas also state bounds,
  set uniqueness, and the digest pattern for what `bregctl` already writes;
  the output and its `apiVersion` are unchanged.
- `bregctl check --file <FILE>` checks one BReg tool file offline, chosen by
  its `kind`, without reading a secret, database, or network. It exits 1 on
  a refusal, or on a warning under `--deny-warnings`, 2 on a usage error, and
  3 when the file cannot be read.
- BREAKING: governed read routes refuse `HEAD` (#1902). axum answered `HEAD`
  on every `GET` route by running the whole read, writing a subject access log
  row, and journaling a `GET` the caller did not send. A `HEAD` now receives
  the concealed 404 a method the route does not accept already receives; under
  `/v1/statistics/` an authenticated caller's `HEAD` is journaled as a `HEAD`
  refusal. `/health`, `/healthz`, and `/ready` still answer `HEAD`. A client
  that sent `HEAD` to a record, history, statistics, attachment, GIS,
  ingestion-run, or discovery route must send `GET`.
- BREAKING: idempotency keys are per caller (#1912). A spent key is found by
  the configured OIDC issuer, the verified principal, and the key, in one
  scope every ordinary write shares, not per operation: a caller reusing a
  key on a different write route answers `409 idempotency.conflict`. Its
  request binding is an unkeyed SHA-256 digest, so rotating
  `audit.hashKeyRef` changes audit pseudonyms only: an exact retry after a
  rotation still replays and never executes again. The same key sent by
  another principal is that principal's own fresh request. A replay with an
  identical body but a different package, access profile, or claims still
  answers `409 idempotency.conflict`. Only successful responses are held, for
  the new `idempotency.receiptRetentionDays` (default 7, at most 365). An
  exact retry past that horizon answers the new `410 idempotency.expired` and
  is never executed. The new `bregctl idempotency-retention erase-expired
  --runtime-config PATH --before RFC3339` drops held responses past their
  horizon, with the raw issuer, principal, and key the spent-key table stores
  until then, and keeps each key spent by its digest: the same caller's exact
  retry still answers `410 idempotency.expired` and a changed retry `409
  idempotency.conflict`. The spent rows themselves are kept indefinitely; see
  `SECURITY-REVIEW-NOTES.md`.
- BREAKING: the caller-keyed idempotency store is a new engine capability, so
  a package an earlier release built no longer loads. Rebuild it with this
  release and apply it to a new database with `bregctl apply --initial`.
- The new database holds no idempotency record: a request the earlier
  release committed and a caller retries against this one executes again.
- Ingestion runs belong to the verified caller that created them, not to its
  audit pseudonym (#1930). A run stores the configured OIDC issuer and the
  verified principal, and listing, reading, chunk submission, receipt
  recovery, and cancellation compare those; the run's bound claim context is
  an unkeyed SHA-256 digest. Rotating `audit.hashKeyRef` no longer hides an
  open run from its creator, and another principal still finds none of it.
- BREAKING: no stored ingestion run is carried across, since a run the
  earlier release stored names no verified creator and this release starts
  on a new database. A `bregctl data import` checkpoint written against the
  earlier registry refuses to resume; import the data again under a fresh
  checkpoint path.
- BREAKING: `breg-mcp` and `breg-review` read `runtime.yaml` through the
  shared configuration reader, as
  `id.registrystack.org/formats/breg/mcp-runtime/v1alpha1` and
  `id.registrystack.org/formats/breg/review-runtime/v1alpha1`; the previous
  `apiVersion` is refused with its replacement named. In `breg-mcp`,
  `maxTokenLifetimeSeconds` becomes `maximumTokenLifetimeSeconds` (now at
  most 86400), `registry.requestTimeoutMilliseconds` becomes
  `attemptTimeoutMilliseconds`, `limits.maxRequestBodyBytes` becomes
  `maximumRequestBytes`, and `audit.retainDays` becomes `retentionDays`; in
  `breg-review`, `limits` becomes `rateLimits` and `audit.retainDays` becomes
  `retentionDays`. Each old key is refused naming its replacement. `check`
  reads no secret, takes `--format json` and `--deny-warnings`, and exits 0,
  1, 2, or 3. Migration steps and the code table are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md), section "BReg citizen services".
- BREAKING: a registry serves authenticated callers only. `anonymous` on an
  access profile in `registry.yaml` or `module.yaml` is refused when the file
  is read as `config.removed-key`, naming the fix, and every route except the
  probes and the review completion receiver refuses a request without a
  verified bearer token with `401 authentication.refused` before any profile,
  query, or record is read; such a request used to reach the route and could
  be served by an anonymous profile or answered `404`. The OpenAPI document
  lists `bearerAuth` only, the `breg_anonymous_refusals_total` metric is
  removed, the schema-test credentials file refuses `type: anonymous`,
  `bregctl explain` reports `breg-explain/v1alpha4` without the anonymous
  members, fifteen anonymous-only diagnostic codes are no longer reported,
  and a baseline package that granted unauthenticated access is refused.
  Migration steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md), section
  "BReg access".
- BREAKING: an access profile in `registry.yaml` says `unrestricted` or names
  what it restricts, and an empty list is refused when the file is read.
  `requiredScopes` is required on every profile and takes `unrestricted` or a
  list of at least one scope; `rowBoundaries` on an entity permission, an
  action target, an `applyTargets` entry, and a `requestPresence` entry takes
  `unrestricted` or a list of at least one row boundary. `requiredPurposes`,
  `requesterClients`, and the members of `accessRequirements` only narrow:
  omit one to apply no restriction, and `[]` or `unrestricted` there is
  refused naming that fix. Enforcement does not change and a rewritten
  project keeps its compiled revision. The findings
  `breg.access.profile-no-required-scope` and
  `breg.access.action-no-required-scope` are removed;
  `breg.access.profile-subsumes-narrower` and
  `breg.access.wildcard-spelled-item` are added. A module that declares
  `accessRequirements` without all three members gets a new digest. Migration
  steps are in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md), section "BReg
  access".
- BREAKING: `authentication.oidc.allowedClients` in `runtime.yaml` is
  required and takes `unrestricted` or a list of at least one OAuth client.
  A runtime file that omits the member is refused at startup as
  `config.missing-key`, and `allowedClients: []` is refused as
  `config.invalid-value`; both used to accept a token from every client of
  the issuer, which is now written `allowedClients: unrestricted`. Token
  verification does not change. Migration steps are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md), section "BReg access".
- BREAKING: access to a statistical dataset is granted in each access
  profile's `permissions`, as `{dataset, operations}` with the operations
  `read-live`, `publish`, and `read-releases`. `live` and `releases` on a
  `statisticalDatasets` entry are refused when the file is read as
  `config.removed-key`, naming the new home. Exactly one profile may hold
  `publish` on a dataset, and the publisher and every `read-live` profile of
  a published dataset also write `read-releases`, which the release routes
  already served them. `breg.access-profile.permission-dataset-unknown`,
  `breg.statistical-dataset.publisher-multiple`,
  `breg.statistical-dataset.publisher-missing`, and
  `breg.statistical-dataset.read-releases-required` are added;
  `breg.statistical-dataset.profile-unknown` and
  `breg.statistical-dataset.releases-readers-empty` are removed. Enforcement
  does not change and a rewritten project keeps its compiled revision.
  `bregctl explain access` gains `statisticalDatasets`, the profiles holding
  each operation per dataset, in `breg-explain/v1alpha4`. Migration steps are
  in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md), section "BReg access".

- `registry-breg-client` resends an idempotency-keyed mutation whose outcome
  is unknown, a timeout or broken exchange after sending or a 5xx answer, up
  to 2 times by default, with the same key, headers, and body. A caller that
  must not resend sets `with_max_mutation_retries(0)`. A call can now take up
  to three request timeouts plus the waits between them (250 ms, then 500 ms,
  or a `Retry-After` of at most 5 seconds). `is_outcome_unknown()` tells a
  caller whether a returned error may still have taken effect, in which case
  the recovery is the same request under the same key. The engine's
  `action.handler_failed` and `statistical_dataset.domain_violation` answers
  are rolled back before commit, so they are known outcomes and are not
  resent; neither is any answer with a 4xx status line.
- BREAKING: the hook delivery, review result, and attachment verification
  words the engine stores, audits, and reports are written in kebab-case:
  `bregctl webhook list` reports `dead-lettered` (was `dead_lettered`) and
  kebab-case dead letter reasons, the audit journal writes webhook outcomes
  such as `http-non-success` and dispositions `retry-pending`,
  `dead-lettered`, and `replay-pending`, and stored rows hold
  `hmac-sha256-v1`, `after-commit`, `dead-lettered`, and `changes-requested`.
  A database written by an earlier release is not migrated in place; start on
  a new database. The table is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md)
  under "Stable move".
- BREAKING: every enumerated word is written in kebab-case, in `registry.yaml`
  and module files and in everything the engine writes: `submit-request`,
  `revise-request`, `cancel-request`, `apply-request`, `create-only`,
  `operator-erase`, `on-or-after`, `less-than`, `int-range`,
  `request-lifecycle`, `verified-claim`, `field-is-null`, `valid-from`,
  `as-of`, `is-null`, `from-field`, `reserved-create`, and the others. A
  snake_case or camelCase word is refused where the file is read. The HTTP
  metadata document and `x-registry-queryProfile` name the query bounds
  `maximumPageSize`, `maximumFilterClauses`, and `maximumInValues`, and the
  Rust client fields follow. `bregctl access preview` writes its refusal
  reasons in kebab-case. Rewrite the words, run `bregctl project lock`, build
  the package again, and apply it to a new database: a package or a database
  written by an earlier release is refused. Both tables of words are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: an `id` outside `^[a-z][a-z0-9_-]{0,63}$`, and a mapping key
  outside the grammar of its position, is refused when `registry.yaml`, a
  module file, or `runtime.yaml` is read, as `config.invalid-value` at the
  line of the identifier (was `breg.identifier.invalid` from the compiler).
  The grammar is unchanged, so a project that passed `bregctl check` still
  passes. The published schemas type each `id` as `LocalId` and name the keys
  of each mapping. The table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: a union of `registry.yaml` and of a module file is tagged by
  `type`: a constraint, a predicate of a unique constraint, and an event
  condition (were tagged by `kind`), a selector of a change request Evidence
  subject (was tagged by `source`), and the review of a change request, which
  is `{type: required, authority, policyId}` or `{type: none}` (was
  `{authority, policyId}` or `{mode: none}`). The earlier form is refused with
  `config.missing-key` naming `type`. The review is written the same way in
  the package, the `x-registry-changeRequest` extension, the metadata
  document, a change request record, `bregctl explain change-requests`, and
  the Node.js and Python clients. Module digests and proposal digests change:
  run `bregctl project lock`, build the package again, and apply it to a new
  database. The table is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under
  "Stable move".
- BREAKING: an access profile in `registry.yaml` groups its `permissions` by
  what each names (CFG-ID-7, CFG-SCHEMA-8): `permissions` is a mapping of
  three lists, `entities`, `actions`, and `datasets`, where it was one list
  whose entries were told apart by the member each carried. The members of a
  permission are unchanged. A list at `permissions`, `[]` among them, is
  refused when the file is read, with `config.invalid-value` naming the three
  groups, and a member that belongs to another kind of permission is refused
  with `config.unknown-key` where it is written. Five compiler diagnostics
  that refused a permission naming both an entity and an action, or neither,
  are removed with the shape they refused. The compiled model does not
  change: the registry revision, every `bregctl explain` report, and every
  generated output are the ones the list compiled to. A module file is not
  affected. Move each permission under its group, and build the package
  again: its digest changes. The tables are in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: the handler of an entity hook and of a governed action is tagged
  by `type` (CFG-ID-7), where it was tagged by `kind`:
  `handler: {type: url, destinationId: <id>}`, `type: rhai`, `type: wasm`, in
  `registry.yaml` and in a module file. A handler written with `kind` is
  refused when the file is read, with `config.removed-key` naming `type`, and
  the compiler refusals that pointed at `handler.kind` point at
  `handler.type` under their unchanged codes. The planner of a change
  request, the compiled handler in the package and in `bregctl explain
  actions`, and the stored `handler_kind` of a hook delivery keep `kind`.
  Rename the member, run `bregctl project lock` for a module you changed, and
  build the package again: its digest changes. The table is in
  [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: `null` is no longer a comparison value in `registry.yaml` or a
  module file. A change request precondition predicate and an action
  requirement state an unset value with `isNull: true` (was `equals: null`),
  and an event condition lists the field in `beforeIsNull` or `afterIsNull`
  (was `beforeEquals: {field: null}` or `afterEquals: {field: null}`). A
  `null` comparison is refused when the file is read, with
  `config.null-value`; `isNull: false` is refused with `config.invalid-value`.
  The compiled predicate is the one `equals: null` compiled to, and a module
  that never compared with `null` keeps its digest. Replace each `null`
  comparison, run `bregctl project lock` for a module you changed, and build
  the package again.
- BREAKING: the metric label values the registry defines are spelled in
  kebab-case. The `status` label of `breg_http_requests_total` and
  `breg_http_request_duration_seconds` is `client-error` or `server-error`
  in place of `client_error` or `server_error`, and so is the `status` field
  of the structured request log. The `state` label of
  `breg_pool_connections` reports `maximum-size` (was `max_size`), the `worker`
  label of `breg_worker_last_success_age_seconds` reports
  `attachment-verification` and `subject-access-log-retention`, and the
  `queue` label of `breg_queue_oldest_pending_age_seconds` reports
  `webhook-delivery`, `review-submission`, and `review-application`. Metric
  names and label names are unchanged. Migration: respell the label values
  in every dashboard query, recording rule, alert rule, and log filter. The
  table is in [`release/notes/config-conventions/breg.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/breg.md) under "Stable move".
- BREAKING: the thirteen webhook audit words that still carried an
  underscore are written in kebab-case. In a webhook delivery record of the
  audit journal, the `outcome` words `attempt_started`,
  `destination_resolution_refused`, `destination_transport_unavailable`,
  `payload_expired`, `replay_requested`, `replay_committed`,
  `replay_refused`, `replay_unfinished`, `discard_requested`,
  `discard_committed`, `discard_refused`, and `discard_unfinished`, and the
  `disposition` word `discard_pending`, are now spelled with hyphens
  (`attempt-started`, `discard-pending`). Records already written keep their
  spelling and nothing stored changes. Migration: a query, alert, or report
  that matches one of these words matches the new spelling for records
  written from this release on.

## v0.39.0 - 2026-10-06

- BREAKING: `bregctl dev` takes PostgreSQL loopback port 15432 on a first
  start, where it took 55432. On Linux an outgoing loopback connection could
  take 55432 as its own source port, and a first start then refused the port as
  occupied although nothing listened on it (#1870). A session that already
  started keeps the port it retained. Anything that connects to a new session's
  database by the old default needs the new port, or `--database-port 55432` on
  the first start.

- BREAKING: before 1.0, a release reads only the state its immediate
  predecessor wrote. This release reads state written by v0.38.0 and nothing
  older. If you run an older release, upgrade one release at a time and finish
  each release's upgrade steps before starting the next. The entries below
  remove what served only releases before v0.38.0.
  - `release/scripts/rehearse-upgrade.py` refuses to start from any release
    before v0.38.0.
  - Building the Base Registry Engine release image fails when no `bregctl` is
    staged beside the runtime.
  - Installing the webhook delivery tables (`registry_outbox`,
    `registry_webhook_deliveries`, `registry_webhook_delivery_state`) no
    longer upgrades tables written by builds older than v0.38.0. It no longer
    backfills `payload_expires_at`, `handler_kind`, `data_schema`, or the
    proposal columns, no longer replaces the legacy answer constraint, and no
    longer refuses pre-Version 1 webhook history with `pre-V1 webhook history
    requires explicit operator migration`. It still adds the dead-letter
    reason column and its constraint to a delivery-state table created without
    them. Registry Scheduling installs these tables once, on an empty schema,
    and is not affected.
  - Schema install no longer refuses or drops legacy review data
    (`registry_request_decisions`, and the request states `approved`,
    `needs_changes`, `rejected`, `canceled`). A database still holding such a
    state fails reads with the generic unavailable problem.
  - Schema install no longer upgrades review submissions that have no
    producer, or text feed-checkpoint cursors.
  - Schema install no longer upgrades revision, idempotency, request, review,
    attachment, ingestion-run, or field-encryption flip tables created before
    v0.38.0.
  - `bregctl project migrate` is removed. Declare the projection by hand as
    `manifestProjection.datasets[]` and `manifestProjection.dataServices[]`,
    each with an `id`, and point every entity's `primaryDataset` at one of
    them.
  - The retired package flags `--database-id`, `--baseline-runtime-config`,
    `--signature-threshold`, `--signature-key-id`, and `--signatures` are
    refused as unknown arguments (exit status 2) instead of with a removal
    message. Remove them from scripts.
  - `bregctl field-encryption keygen --out` is no longer accepted. Use
    `--output`.
  - `bregctl dev start --clients` is no longer accepted. Use `--clients-file`.
  - `bregctl dev start --mint-port` and `--mint-bin` are unknown arguments.
    Dev state version 1 is refused as invalid retained dev state and kept for
    inspection. Stop it with the release that wrote it, or move it aside, then
    start a fresh session.
  - Dev state that lacks `requiresPostgis`, `seedImportAuthorities`,
    `seedImportIntents`, or `binaries` is refused as invalid. Start a fresh
    session.
  - A `bregctl-data/v1` import sidecar is reported as
    `data.import.checkpoint.refused`, where it was
    `data.import.checkpoint.legacy`. Start the import again with a fresh
    checkpoint path.
  - A database that holds registry tables but no activation ledger is no
    longer adopted. Startup, `bregctl status`, `bregctl plan`, and `bregctl
    apply` refuse it with one generic refusal and change nothing. The codes
    are `startup.database.unrecognized`, `status.database.unrecognized`, and
    `apply.database.unrecognized`. The maintenance commands that bind the
    active registry refuse it as `<prefix>.active_registry.unrecognized`,
    where the suffix was `pre_ledger`. The codes
    `startup.database.pre_ledger`, `status.database.pre_ledger`,
    `apply.database.pre_ledger`, `apply.adoption.not_ready`, and
    `apply.adoption.fingerprint_mismatch` are removed, and `plan` and `apply`
    no longer report `adopted` as an `activation`. Upgrade the database one
    release at a time through v0.38.0 first. A database that v0.38.0 or an
    earlier release already adopted is unaffected.
  - `bregctl apply --acknowledge-retired-audit-discard` and the refusal code
    `apply.audit.retired_rows_present` are removed. Schema install has dropped
    the retired audit tables since v0.35.0, so a v0.38.0 database no longer
    holds them.
  - A `package/v1` package is refused like any other package this release
    cannot read: `plan` and `apply` report `apply.package.refused`, and the
    commands that inspect a package report `*.package.integrity_refused`. The
    dedicated `legacy_format` refusal that named `bregctl package` is gone.
    So is the physical-column catalog fingerprint that only those packages
    carried: catalog verification computes the named-column fingerprint
    only. Rebuild the package with a current `bregctl package`.
  - The removed project keys no longer have dedicated `*.removed`
    diagnostics. They are refused as `source.shape.invalid` (JSON) or
    `source.yaml.invalid` (YAML), naming the unknown field. The keys are
    `package.environment`, `package.instanceId`, `package.sequence`,
    `manifestProjection.dataset`, `manifestProjection.dataService`,
    `accessProfiles[].grants`, `entities[].events`, and
    `extendEntities[].events`.
  - The removed runtime configuration keys `package.trustAnchorPath`,
    `activeRevision`, `activeSequence`, and `compilerSourceRevision` are
    refused as `runtime_config.document`, naming the unknown field, where they
    were `runtime_config.package_key_removed`. A `${VAR}` reference in one of
    them is substituted before the refusal, so a reference to an unset
    variable is refused first as `runtime_config.env_expansion`, which names
    neither the key nor the variable.
  - `breg --config FILE` fails with the standard unexpected-argument error
    (exit status 2). Use `--runtime-config`.
  - `breg-mcp` refuses `resourceServer.jwks` and `audit.maximumFileBytes` with
    the generic unknown-field error and no longer names their replacements.
  - A package whose compiled action permission target lacks `operation` or
    `source` is refused when it is read. v0.38.0 writes both on every target.
  - `BRegPreparedLifecycle::from_slice` refuses version 1 prepared lifecycle
    evidence. Prepare the lifecycle again with a current client.
  - The Base Registry Engine client refuses served metadata whose operation
    omits `readableRequestFields`, where it treated that as an empty grant.
  - A package whose compiled model or query inventory serializes a temporal
    `scopeFields` is refused on a strict load. No release since v0.36.0 writes
    one. The authored `temporal.scopeFields` key stays accepted and deprecated
    in this release.
  - A predecessor package whose query temporal bindings lack `valueKind`, or
    whose compiled model or query inventory carries a temporal `scopeFields`,
    is refused with a derivation error. Rebuild and activate it with v0.38.0
    before you upgrade.
- BREAKING: statistical datasets add engine-owned immutable release storage
  to every package, changing every schema fingerprint. Rebuild the package
  with the active baseline and apply it once before starting the upgraded
  runtime. Root projects may declare count datasets with live read profiles,
  one publisher, and separate released-data readers. The API serves exact live
  counts and disclosure-controlled immutable JSON/CSV releases, with
  idempotent publication and atomic withdrawal. A withdrawn version's header
  omits `contentDigest`. Publication remains available after history erasure
  with an explicitly null snapshot bookmark until history is rebaselined. See
  `STATISTICS.md` for disclosure risks, definition series, and the seven HTTP
  operations.
- Derived SQL now accepts only explicitly reviewed raw PostgreSQL grammar
  nodes (#1841). `JSON_VALUE` and `JSON_EXISTS` remain available for scalar
  structured-field access; `JSON_QUERY`, `JSON_TABLE`, `XMLTABLE`, SQL/JSON
  aggregates and constructors, and XML functions are refused. Expressions
  inside accepted SQL/JSON functions receive the same relation, function, and
  encrypted-column checks as other derived SQL.
  Implicit `NATURAL`/`USING` joins and source/join column alias lists are refused
  because they can evade explicit column-reference checks.
  Cast targets are limited to reviewed built-in scalar types, and column names
  resolve against the compiler-known output of the exact source, CTE, or
  subquery range in each SELECT scope. Whole-row references, row constructors,
  attribute-notation function calls, arrays, catalog reference types, XML,
  money, and timestamp-with-time-zone casts are refused (#1855).
- Derived strings, decimals, and integers no longer silently truncate or round
  to their declared type (#1842). Generated views enforce string minimum and
  maximum length, text maximum length, decimal scale, precision and range,
  integer integrality and range, and vocabulary membership before casting.
  An invalid value raises a stable, value-free database error identifying its
  entity and field; API reads return the existing `503 source.unavailable`.
- BREAKING: derived-view wrappers are compiled DDL and belong to the managed
  catalog fingerprint. A project with these derived fields compiles to a new
  `registryRevision`; its earlier package fails artifact rederivation with the
  upgraded runtime. Starting the runtime changes no catalog or activation
  binding. Before switching the runtime, rebuild and test the authored project
  with the deployed package as `--baseline-package`, then package, plan, and
  apply its successor with the matching `bregctl`. Rehearsal may report
  `migration.rehearsal.baseline_fingerprint_drift` when reconstructing the
  predecessor with the new compiler. Successor activation replaces every
  retained compatible derived view, even when its authored SQL is unchanged,
  verifies the exact target fingerprint, and records the successor binding
  atomically. Existing import/export continuations keep their earlier package
  and fingerprint binding and must not resume under the successor. A project
  whose SQL uses newly refused constructs must revise that SQL before rebuilding.

- Immediate actions now advance the shared history commit head in the same
  transaction as their effects (#1856). Each distinct changed record joins
  one commit, including aliased patch effects. Latest snapshots and coverage
  rebaselines can therefore observe action writes. Replays and rolled-back
  actions allocate no commit. Existing unindexed action revisions are not backfilled by this fix and
  still cause coverage rebaselining to refuse. Rebuild affected pre-1.0
  development databases before using history snapshots or coverage rebaselining.

- Review-completion callback authentication refusals now return the registered
  `401 authentication.refused` problem and its catalogue type, title, and
  detail instead of the undocumented
  `review_completion.authentication_refused` code.
- BREAKING: a reviewed migration's `rehearsal.json` no longer carries
  `proofs`. Its `lockTimeout`, `chunkResume`, and `destructiveResume`
  booleans were written by the author and accepted only when they equalled
  values the descriptor already fixed, so they proved no lock-timeout or
  resume behavior. `test` and `package` refuse a receipt that still carries
  the member with `migration.review.receipt_proofs_retired`; remove it and
  regenerate the receipt. A package the previous release built with such a
  receipt is still read as the predecessor of the upgrade apply, and its
  `proofs` values are ignored; like every package the previous release built,
  it no longer loads as the active package. That acceptance is removed in the
  next release.
- `test` rehearses a reviewed migration's assertions and transactional steps
  under the lock and statement timeouts its descriptor declares, and a
  backfill step under its own, as activation does. The rehearsal used a
  fixed 5 second lock and 300 second statement timeout for every reviewed
  statement, so a migration activation would cancel could pass it.
- `bregctl test --fingerprint-only --runtime-config <file>` measures the
  schema fingerprint a fresh install of the candidate produces, the value a
  reviewed migration's `finalSchemaFingerprint` declares, and rolls back
  without running fixtures or writing a receipt, so `--credentials` and
  `--output` are not needed for it. Measuring the target used to take a full
  schema test on a separate disposable database. The
  `migration.review.fingerprint_mismatch` refusal names both the declared and
  the measured fingerprint.
- BREAKING: a background worker (webhook delivery, attachment verification,
  review, or subject access log retention) or the metrics listener that
  panics or returns before shutdown is requested ends `breg`: the process
  stops serving, drains within the shutdown grace, logs
  `Base Registry Engine stopped` with a closed
  `<task>.panicked` or `<task>.returned` code, and exits with status 1.
  Earlier releases kept serving without the task. `GET /ready` still does
  not reflect the workers. Run `breg` under a supervisor that restarts it on
  failure, such as an orchestrator's restart policy, systemd
  `Restart=on-failure`, or Docker `--restart on-failure`.
- A failed review worker iteration writes a warning with the closed code
  `review.worker.iteration_failed` instead of being discarded as an idle
  pass. The review result lookup outage warning carries the closed code
  `review.result_lookups.unavailable` and no longer carries an unavailable
  count.
- The attachment verification worker claims the next due job as soon as it
  finishes one, rather than waiting a second after every job, so a backlog
  drains at the verifier's pace. It still waits a second after a pass that
  found no due job or failed.
- The metrics listener publishes `breg_worker_last_success_age_seconds` by
  `worker`, `breg_queue_oldest_pending_age_seconds` by `queue` for webhook
  deliveries, review submissions, and application jobs, and
  `breg_active_package_info` with the `package_digest` this process verified
  at startup. A webhook delivery or review submission whose lease expired
  counts as waiting from the moment its lease expired. The attachment verification worker's age
  keeps growing while a job whose content read or verifier request failed
  waits for its retry. A scrape that cannot read the queues omits every
  queue sample and writes `metrics.queue_sample.failed`. Anyone who reaches the metrics
  listener can read the package digest.
- A migration lock another session holds is reported as an activation in
  progress, never as an unreachable database. `migration reconcile` reads the
  active identity without the lock, so its assessment reports `in_progress`
  where it refused with `migration.reconcile.active_registry.unavailable`, and
  `--execute` refuses with `migration.reconcile.outcome.in_progress`. `apply`
  and `plan` name the held lock instead of `database.migrationUrlRef`, under
  the code the next entry gives. `history erase`,
  `history rebaseline`, `field-encryption preflight`, and
  `field-encryption erase-history` report a lock held while they read the
  active identity as `<prefix>.active_registry.in_progress`, for example
  `history.erase.active_registry.in_progress`, with the suggested action
  `retry_after_migration_lock_releases`. An assessment opens no audit
  writer, so it answers when the audit destination cannot be written;
  `--execute` still refuses with `migration.reconcile.audit.unavailable`.
- BREAKING: `apply` and `plan` report a migration lock another session held
  past the lock timeout as `apply.database.in_progress`, with the suggested
  action `retry_after_migration_lock_releases`, where they reported
  `apply.database.unavailable`. Automation that matches
  `apply.database.unavailable` to detect contention must match
  `apply.database.in_progress`. A database that cannot be reached keeps
  `apply.database.unavailable`. `history erase`, `history rebaseline`, and
  `field-encryption erase-history` report a lock held when their maintenance
  transaction takes it as `history.erase.in_progress`,
  `history.rebaseline.in_progress`, and
  `field_encryption.erase_history.in_progress`, with the same suggested
  action, where they reported `history.erase.unavailable`,
  `history.rebaseline.unavailable`, and
  `field_encryption.erase_history.unavailable`. `evidence-retention
  erase-expired`, the `request-retention` commands, `import-authority open`,
  `close`, and `close-expired`, and `instance-claim adopt` report the same
  held lock as `evidence_retention.in_progress`,
  `request_retention.in_progress`, `import_authority.in_progress`, and
  `instance_claim.in_progress`, where they reported
  `evidence_retention.unavailable`, `request_retention.operation.refused`,
  `import_authority.unavailable`, and `instance_claim.unavailable`.
  Automation that retries those unavailable codes on contention must match
  the `in_progress` codes.
- `bregctl apply` and `bregctl plan` take `--expected-digest`, the
  `sha256:` package digest `plan` and `package` print. A package at
  `--package` with another digest is refused with
  `apply.package.digest_mismatch`, naming both digests, before any database
  contact, and nothing changes. A malformed value is a usage error. Without
  the flag, both commands behave as before.
- A configured active package that `package.expectedDigest` does not pin is
  refused with the sentence `verify` already gives, naming the pinned and the
  found package digests, by `apply`, `plan`, `migration reconcile`,
  `history erase`, `history rebaseline`, `field-encryption preflight`, and
  `field-encryption erase-history`. Each keeps its code, for example
  `apply.package.refused` at `package.root`; the message named neither
  digest before.
- BREAKING: `webhook list`, `replay`, and `discard`, the `request-retention`
  commands, the `import-authority` commands, and `evidence-retention
  erase-expired` refuse that package with the same sentence under
  `webhook.package.refused`, `request_retention.package.refused`,
  `import_authority.package.refused`, and
  `evidence_retention.package.refused` at `package`, where they reported
  `webhook.operation.refused`, `request_retention.operation.refused`,
  `import_authority.unavailable`, and `evidence_retention.unavailable` and
  named neither digest.

- An immediate action whose selected effects write fields that a locale
  collation orders differently from byte order, such as `award-number` and
  `awarded-by` under `en_US.utf8`, no longer answers
  `503 service.unavailable` (#1820). The generated row policy orders the
  written-field set with the `"C"` collation, so it matches the set the
  runtime binds on every database collation. The set of fields an action may
  write is unchanged.
- BREAKING: the policy is part of the compiled DDL, so a project that declares
  immediate actions compiles to a new `registryRevision`, and a package an
  earlier release built for it no longer loads. Action contract fingerprints
  are unchanged, so retained idempotent retries still match. Rebuild the
  package unchanged with this `bregctl package --baseline-package <deployed
  package>` and apply it; activation replaces the policy. A Registry Casework
  BReg source pins the old `registryRevision` and Casework startup refuses
  it: repin with `caseworkctl source add BREG_PROJECT --project PROJECT
  --source-id ID --apply`, then package, plan, and apply the Casework project
  once.
- A Registry that declares immediate actions indexes its stored action
  results by target entity, record, and revision, so revision history finds
  the action that wrote a revision without scanning every result under the
  2-second history statement timeout. The index is part of the managed
  catalog, so such a project's package records a new schema fingerprint. The
  rebuild with `bregctl package --baseline-package <deployed package>` that
  the `"C"`-collation entry above already requires picks it up: `bregctl
  test` reports the advisory `migration.rehearsal.baseline_fingerprint_drift`
  finding for it, and the apply installs the index. No extra step is
  needed. Until that apply, an upgraded runtime keeps verifying and serving
  the earlier catalog. A project that declares no immediate actions is unchanged, and
  removing a project's last immediate action removes the index.

- A hook proposal whose action commits effects at different revisions, such
  as a create beside a patch, records the same resulting revision on its
  delivery row on every database collation (#1836). The revision comes from the
  effect whose identifier sorts first under the `"C"` collation, so effect
  identifiers that a locale collation orders differently from byte order,
  such as `followup` and `follow-up-tally` under `en_US.utf8`, no longer
  change it, on the first application or on receipt recovery. Stored action
  results, the compiled DDL, and the managed catalog are unchanged, so no
  package rebuild is needed.

- `manifestProjection.vocabularies[].concepts` may label every code that any
  visible field of the vocabulary admits. Previously the compiler checked
  labels against only the last visible field it visited, so a field narrowed
  to fewer codes, such as a change-request field, refused labels for the
  vocabulary's other codes with
  `manifest_projection.vocabulary.concept_invalid`. The generated Registry
  Manifest codelist likewise carries the union of the codes its projected
  fields admit, in first-seen order, instead of the last field's codes. A
  label for a code that no visible field admits is still refused.
- BREAKING: when projected fields of one vocabulary admit different codes,
  the generated `generated/manifest/registry-manifest.json` changes, so the
  project compiles to a new `registryRevision` and a package an earlier
  release built for it no longer loads. Rebuild the package unchanged with
  this `bregctl package --baseline-package <deployed package>` and apply it. A Registry Casework BReg source pins the
  old `registryRevision` and Casework startup refuses it: repin with
  `caseworkctl source add BREG_PROJECT --project PROJECT --source-id ID
  --apply`, then package, plan, and apply the Casework project once.

- Authorized revision-history list and detail reads no longer answer
  `503 source.unavailable` for a record an immediate action created or
  changed. An action's revision is journaled under the entity's canonical
  operation identifier, such as `records.person.create`. A revision an earlier
  release journaled under the action's effect identifier stays readable, and
  keeps reporting that identifier, while the action that wrote it, as its
  stored action result records, still declares that effect against the same
  entity with the same operation. Another action declaring the same effect
  identifier does not keep it readable.
  Such revisions are not backfilled to the canonical identifier and no
  migration rewrites them: once a later package removes or renames that
  action or effect, or changes the effect's operation, that revision's detail
  read and any list page that includes it answer `503 source.unavailable`.
- BREAKING: `bregctl dev` pins a session on what it runs, not on how its
  files are spelled: the compiled registry revision, the package
  `sourceRevision`, and the canonical JSON form of `tests/journeys.yaml` and
  the clients file. A comment, blank line or key-order edit to a YAML file
  no longer counts as a changed input, so `dev start`, `dev examples run` and
  `dev prepare-source` accept it while the session holds records. Any edit
  to a Rhai script or WASM module, a comment included, still counts, because
  the compiled revision carries the digest of the exact bytes it ships. A
  `.breg/dev` session started by an earlier release holds the earlier pin and
  reads as changed inputs: with records retained, `dev start`,
  `dev examples run` and `dev prepare-source` refuse it, and `dev start` names
  `dev stop --remove`; after `--remove`, `dev start` replaces the session as
  for any edited project. Run `bregctl dev stop --remove` on such a session
  before starting it with this release; no command carries its records
  across.

- A record, list, lookup, relationship, attachment, access-log, revision, or
  snapshot read abandoned at the request deadline (`504 request.timeout`) now
  cancels its in-flight PostgreSQL statement and discards its session, as
  governed request actions already did. Previously the abandoned backend kept
  running while the pool opened a replacement, so under overload the number of
  runtime sessions rose past the pool's `maxSize`. The cancelled session now
  keeps its pool slot until PostgreSQL has stopped the statement, so the
  session count stays within `maxSize`. The read's audit attempt is still
  answered by exactly one `unfinished` response, and nothing the read
  collected is released.
- The review worker backs off a review authority's result feed after a failed
  fetch, waiting 1 second and doubling up to 60 seconds, and fetches it on
  every pass again after the first successful page. It warns once when a feed
  becomes unavailable and once when it recovers, and logs repeated failures at
  debug. Previously an unavailable authority was asked for its feed, and
  `BReg review result feeds are temporarily unavailable` was logged, about
  once a second.

- Correction to the v0.36.0 notes: `bregctl dev` does keep a package
  sequence, in that release and since. Its state starts the sequence at 1 for
  the first package and advances it by one each time
  `bregctl dev prepare-source` prepares a successor, and its reports carry it
  as `packageSequence` beside `packageDigest`.
- BREAKING: the WebAssembly executor builds Wasmtime without its default
  features, so a WASM action or hook handler module that uses GC types,
  exception handling, or `externref` is refused at compile time with
  `action.handler.module_invalid` or `hook.handler.module_invalid`. Modules
  that use linear memory, funcref tables, and indirect calls are admitted as
  before. Rebuild a guest that needs one of those proposals without it.
  Release binaries no longer link `wasmtime-internal-cache`, whose build
  script embedded the source commit.
- BREAKING: a build without the `wasm` feature refuses a WASM hook handler
  at compile time with `hook.handler.wasm_build_unsupported` at
  `entities[].hooks[].handler.kind`, as it already refuses a WASM action
  handler. Such a build compiled the hook and loaded its package, and the
  hook failed each time it fired. Package loading rederives through the
  compiler, so the build now refuses that package at load. Deploy a package
  with WASM hooks only on a build with the `wasm` feature, which default
  builds carry.
- A package whose project declares a change-request `planner` is accepted as
  a predecessor (#1814). Its packaged effective model records where the
  planner was declared as `declaringOrigin`, and the predecessor reader
  refused that member, so `bregctl test` and `bregctl package` refused the
  package under `--baseline-package` with
  `package.baseline.integrity_refused`, and `bregctl plan` and
  `bregctl apply` refused a database it was active on with
  `apply.package.refused`. No successor of such a package could be built or
  applied. The package format is unchanged, so packages already published
  need no rebuild.
- BREAKING: the `contains` and `prefix` text-search operators (`contains` and
  `startswith` in `$filter`) match without regard to case on string, text,
  and vocabulary-code fields, on current and snapshot reads (#1849). They
  matched case-sensitively. Matching follows PostgreSQL's locale rules,
  treats `%`, `_`, and backslash literally, and does not fold accents or rank
  results. An operand may be shorter than a string's `minLength` or name only
  part of a vocabulary code; it keeps the query literal size bound and the
  string or text `maxLength`, and a control character is refused. An empty
  term matches every non-null value the caller's read profile permits.
  `equals` and `in` keep exact, case-sensitive matching. A caller that relied
  on case-sensitive `contains` or `prefix` results must filter them itself.
- `bregctl check` names each unresolved field with its entity and its profile
  or constraint under `access_profile.field.unknown`, and reports the finding
  `access.profile.create_required_field_not_writable` at
  `entities[id=..].accessProfiles[id=..].writableFields[field=..]` when a
  direct `create` or `import` grant omits a required writable stored field,
  which no request through that grant can supply. Add the field to
  `writableFields` or remove the operation from the permission. The finding
  fails a check only under `--deny-findings` (#1849).
- A missing or malformed `Idempotency-Key` on an immediate action answers
  `400 request.invalid` naming the header in `fieldPath`, where it carried no
  `fieldPath`. The Rust, Node.js, and Python BReg clients expose the
  validated `fieldPath` of an accepted problem (`field_path` in Rust and
  Python), so a caller can identify the field or header that needs attention
  (#1850).
- The WebAssembly executor runs Wasmtime 48.0.5, which carries the fixes for
  RUSTSEC-2026-0325, RUSTSEC-2026-0326, and RUSTSEC-2026-0327 (#1853).
  Handler capabilities and the fuel and memory limits are unchanged.

## v0.38.0 - 2026-10-01

- Automatic review executors can renew credentials with `privateKeyJwt`.
  `bregctl review-recovery retry-application` requeues an `executor-denied`
  job after credentials or grants are corrected, while retaining its exact
  current approved proposal and idempotency key. Application conflicts and
  precondition refusals retry with a delay of 5 seconds up to 5 minutes.
- `bregctl dev` accepts explicit service-client `reviewExecutors` bindings for
  automatically applied requests and uses renewing local issuer credentials.
- Webhook destination validation refuses `localhost` and `*.localhost` under
  production and private-service profiles before startup. Dead letters retain
  a closed, value-free failure reason for operator inspection.
- `bregctl webhook list` remains available when retained work names a
  superseded binding. Operators can restore the exact binding or use the new
  audited, generation-bound `webhook discard` command to close eligible work
  without replaying it under the replacement binding.

- An entity may declare `accessLog` to keep a subject-facing log of reads of
  its records, stored apart from the operational audit. The record subject
  reads it at `GET /v1/records/{route}/{id}/access-log` under a profile that
  currently grants `get` for the record and whose verified principal equals
  the stored `subjectField`. `retentionDays` defaults to 90 and accepts 1
  through 3650. `trustedIntermediaries`, at most 64 verified client IDs, may
  forward the original requester and purpose in the
  `Registry-Access-Requester` and `Registry-Access-Purpose` headers, and
  `exemptions` delay a documented entry for a named profile without omitting
  it. A failed log insert refuses the read, and an access-logged entity
  cannot grant an anonymous profile any read. `bregctl generate
  evidence-source` writes protocol `breg-evidence-lookup-v2`, which changes
  the `behaviorRevision` of a regenerated source, and enables forwarded
  attribution for an access-logged entity. See
  [subject-facing access logs](ACCESS-LOG.md).
- An upgraded runtime and `bregctl` keep verifying and serving a database a
  release before subject access-log storage activated, without an apply. The
  next successor apply installs the storage.

- Publish `breg-mcp` and its paired `breg-review` service as release binaries
  and Docker images from v0.38.0.

- BREAKING: a direct create, patch, or batch item whose resulting row falls
  outside the caller's row boundary answers `412 precondition.failed` before
  any write, where it answered `503 service.unavailable` (#1771). The body is
  the same value-free problem a stale `If-Match` answers, retrying the
  unchanged request cannot succeed, and the refusal is audited as a refusal.
  A batch carrying one such item commits none of them, and an import item is
  refused as an item. A genuine PostgreSQL privilege failure still answers
  `503`. Handle a `412` on a create as a boundary refusal, not a retryable
  outage.
- BREAKING: the generated OpenAPI document lists `412 precondition.failed`
  on every create and batch operation reachable through a profile with
  `rowBoundaries`. The document is a packaged, byte-bound artifact that feeds
  `registryRevision`, so such a project compiles to a new `registryRevision`
  and a package an earlier release built for it no longer loads. Rebuild it
  unchanged with this `bregctl`: run `bregctl test PROJECT --baseline-package
  DEPLOYED --runtime-config FILE --credentials FILE --output RECEIPT`, then
  `bregctl package PROJECT --baseline-package DEPLOYED --test-receipt RECEIPT
  --output BUILD`, where `DEPLOYED` is the absolute directory of the deployed
  package, and apply `BUILD/package` with `bregctl plan` and `bregctl apply`.
  A Registry Casework BReg source pins the old
  `registryRevision` and Casework startup refuses it: repin with `caseworkctl
  source add BREG_PROJECT --project PROJECT --source-id ID --apply`, then
  package, plan, and apply the Casework project once.
- `bregctl dev` clients may declare `registry_purpose` as a list of the
  purposes that one client may use; the first stays the purpose of its
  ordinary dev token. Each authenticated journey step names an exact scope
  subset and, for a multi-purpose client, one declared `purpose`, and gets
  its own short-lived token under the same OAuth client. An undeclared scope
  or purpose is refused before `schema test`. When the clients file is read,
  dev refuses multi-purpose clients whose distinct token claims together,
  counting `registry_actor_kind`, `registry_purpose`, and `scope`, exceed
  16, and a multi-purpose client also listed on any authored exchange
  connection, `first_party` or `institutional_grant` (#1772).
- `bregctl dev` seeds and `schema test` journeys can load rows through an
  Import route with `operation: import`. Dev opens an exact one-item import
  authority bound to the item's digest, drives the production ingestion run,
  and closes the authority. An interrupted start resumes the same run, and
  one interrupted before it journaled the authority it opened recovers that
  exact one-item, zero-progress authority only when it opened no earlier
  than the intent dev saved before asking; any other open authority on the
  entity is refused by name and left to `bregctl import-authority close`
  (#1772).

## v0.37.0 - 2026-09-29

- BREAKING: a record or query `400` names the member or parameter at fault
  in `fieldPath`, where it carried none before. `detail` and `code` are
  unchanged. A create body names `/data` for a field the grant does not let
  the caller write, known or not, and `/data/<apiName>` for a missing
  required field or a wrong value of a writable one; a JSON Patch document
  names `/<n>`, `/<n>/op`, `/<n>/path`, or `/<n>/value`; a batch body names
  `/items`, `/changeContext`, `/items/<n>` and its fixed members, and the
  create and patch forms under them; a malformed `Idempotency-Key` names the
  header, and so does an `If-Match` header sent on a batch; and a
  `query.invalid` refusal names the parameter, such as `$select`, including
  the first read query option sent to a revision route, which takes none.
  An unknown and a withheld name answer the same problem and are
  never echoed. A client that rejects an unfamiliar problem member accepts
  `fieldPath` on `request.invalid` and `query.invalid`; the Rust, Node.js,
  and Python BReg clients do in this release, and a client that pins exact
  problem bodies drops `fieldPath` before comparing.
- BREAKING: a JSON Patch `test` of a field the grant does not let the caller
  read answers `400 request.invalid` at `/<n>/path` before the record is
  read, exactly like a `test` of an unknown field. It was refused only after
  the record was read, so a missing record answered
  `404 resource.not_found` and a stale `If-Match` answered
  `412 precondition.failed` first. Test only fields the grant lists in
  `readableFields` (`GET /v1/registry?accessProfile=<id>`), and handle a
  `400` on such a patch as a malformed document, not as a missing record or
  a stale revision.
- BREAKING: BReg refuses to compile a standing agent profile, one with
  `actorKind: agent` and no `taskGrant`, that holds `submit_request`,
  `revise_request`, `cancel_request`, or `apply_request`, with
  `access_profile.standing_agent.operation_forbidden`, or that holds
  `create` or `patch` on an entity without a `changeRequest`, or
  `import`, `tombstone`, or `batch` on any entity, with
  `access_profile.standing_agent.direct_mutation_forbidden`. A standing
  agent carries no human approval, so it may read and author
  change-request drafts while a human submits them; move the lifecycle
  operations to a profile the person uses directly.
- BREAKING: BReg refuses to compile a standing agent profile that holds an
  immediate-action permission, with
  `access_profile.standing_agent.action_forbidden`. An immediate action
  commits its effects at once, with no draft for the person to confirm, so
  a token carrying a trusted `act` no longer reaches any immediate action.
  Move the action permission to a profile the person uses directly.
- BREAKING: BReg refuses to compile a module that contributes an access
  profile declaring a `taskGrant`, whether on an entity it adds or on one it
  extends, with `access_profile.task_grant.module_forbidden`. Task-grant
  ceilings are checked only where grants are authored, in project
  `accessProfiles`; declare the task-grant profile there.
- BREAKING: BReg accepts an `act` claim of exactly `{sub, iss}` when `iss`
  equals the verified token issuer, as a token exchange writes it, beside
  exactly `{sub}`. A token whose `act.sub` is the trusted actor for its
  client is an agent token whatever its `registry_actor_kind` claim says,
  so it no longer satisfies a profile that declares `actorKind: human`.
- BREAKING: BReg admits a token carrying a trusted `act` only on an access
  profile that declares `actorKind: agent`. A profile that declares no
  `actorKind` refuses such a token, so a delegated caller cannot borrow the
  operations of a profile written for people using BReg directly. Tokens
  without `act` are admitted as before.

- A read path answers when the caller's profile holds no permission entry
  for the path's target entity. It returns the records the path grant and
  the generated target policy authorize, the same answer as a target
  permission without `get` or `list`, where it answered
  `503 source.unavailable` before. A profile that does not declare the path
  is still refused as `404 resource.not_found`, like an unknown path.
- The audit journal records the agent behind a delegated request. A
  request carrying a trusted `act` writes the shared `authorization` object
  on its refusal, mutation, and request lifecycle records, with actor kind
  `agent` and a keyed `actorPseudonym` scoped to the package revision beside
  the principal and client pseudonyms. The raw actor identifier is never
  stored, and task-grant records without `act` are unchanged.
- The audit journal records delegated authority on reads. A read's
  terminal record, for records, lists, lookups, revisions, history, and
  snapshots, now carries the `authorization` object for a task-grant or
  delegated token. Direct tokens record no such object, as before.

- Align the citizen MCP gateway and review page with the shared runtime
  configuration and audit primitives before their first release. Listener
  binds are explicit; configuration uses the bounded shared YAML loader,
  secret providers, and audit key block. Gateway key sets use `jwksSource`.
  File audit streams rotate at 100 MiB and retain sealed files for 90 days
  by default; archive draft chained files and start on a fresh path.
  Admitted operations record a request before protected I/O and a response
  before result release. That includes every refused callback for a pending
  sign-in whose state and issuer match, and every sign-out a live session
  confirms with its CSRF token. A callback refused for its sign-in cookie,
  query, state, issuer, or rate limit opens no operation and is not
  journaled, and neither is a sign-out without a live session.
  A lost submit response can be retried from the same live review session
  with its retained action and idempotency key; gateway stale-update retries
  remain refused. Import is included in the standing-agent direct-write
  ceiling.

## v0.36.0 - 2026-09-29

- BREAKING: package signing is removed. Upgrade to v0.35.0 before this
  release: a deployment on v0.34.0 or earlier must pass through v0.35.0,
  because this release no longer reads a predecessor package that has no
  `SHA256SUMS` envelope.
  - A package is unsigned and named by its package digest, the SHA-256 of
    its `SHA256SUMS`. `bregctl package` seals and publishes it in one step
    into `<output>/package`, with no signing input, signature document, or
    `awaiting_signatures` state, and refuses an output directory that
    already holds a published package.
  - `bregctl test` and `package` refuse `--signature-threshold`,
    `--signature-key-id`, and `--database-id`, `package` refuses
    `--signatures`, and both take the active package directory as
    `--baseline-package` instead of `--baseline-runtime-config`. Each
    refusal says what to do instead.
  - The runtime `package` block holds `root` and an optional
    `expectedDigest`. `trustAnchorPath`, `activeRevision`, and
    `activeSequence` are refused, and the trust anchor file is gone.
  - The project `package` block holds only `sourceRevision`.
    `environment`, `instanceId`, and `sequence` are refused as
    `package.environment.removed`, `package.instance_id.removed`, and
    `package.sequence.removed`; the environment and instance belong in the
    runtime file's `identity`.
  - The legacy-predecessor fallback v0.35.0 added is gone: `diff`, `test`,
    `package`, `apply`, and the field-encryption preflight no longer read a
    predecessor without `SHA256SUMS` through its BReg signature, and
    `package.digest_pin_unverifiable` is gone. The migration rehearsal still
    reports `migration.rehearsal.baseline_fingerprint_drift` as a finding.
  - With no signature to check, the database decides what follows what.
    `bregctl apply` refuses a package whose package id differs from the
    active one or whose `migrationPlan.fromPackageDigest` is not the active
    package digest as `apply.package.refused`, which covers the previous or
    an older package; the active package itself as
    `apply.package.already_active`, naming `bregctl status`; and a runtime
    file whose `identity.databaseId` is not the one the database recorded as
    `apply.database.identity_mismatch`. `bregctl plan` reports the same
    refusals without changing anything.
  - Rebuild every package an earlier release built with this release's
    `bregctl package`: its `package/v1` manifest is refused and its schema
    fingerprint has changed. For the upgrade, rebuild the deployed project
    unchanged, then build each successor from that package.
  - The first `bregctl apply --package DIR` on a database an earlier release
    installed, without `--initial`, adopts it into the activation ledger;
    `bregctl plan` reports that activation as `adopted`. The ledger history
    that release kept is dropped, and the adoption becomes ledger row 1.
    Every ingestion run the earlier release opened against the running
    package is rebound to the adopted package and stays writable; a run
    bound to any other package stays retired. Adoption records its own
    activation id on every import authority a pre-ledger release had already
    closed, because the revision each was opened under has no activation in
    the ledger, so those authorities' activation id names the adoption rather
    than the activation they were opened under.
  - An apply that resumes an unfinished activation must use the database
    roles that activation started with. A runtime file whose
    `database.roles` now name other roles, such as one edited for one role
    while the upgrade's first apply was unfinished, is refused as
    `apply.resume.roles_differ`, naming the role mode and runtime role the
    activation started with, and nothing changes. Rerun the apply with those
    roles, or, for a new package, assess the activation with
    `bregctl migration reconcile`. A role change is not assessed by
    reconciliation: fix the cause of its failure and rerun the same apply,
    which resumes it.
  - A successor package activates with the database roles the active
    activation serves with. A runtime file whose `database.roles` name other
    roles is refused as `apply.successor.roles_differ` before maintenance,
    naming the role mode and runtime role the active activation records, and
    nothing changes. Apply the active package under the new roles first,
    which records a `role_change` activation, then apply the successor.
  - A Casework deployment repins each BReg source whose project declares a
    `package` block: that project's `registryRevision` changes (see below),
    so Casework treats the source's records as moved until the source
    description pins the upgraded value. Repeat `caseworkctl source add
    --apply` against the upgraded registry and follow the recovery its
    refusal prints.
  - An Evidence deployment re-imports each BReg source once: the export names
    `provenance.registryRevision` instead of `provenance.packageRevision`, so
    `evidencectl` reports changed provenance on the first import after the
    upgrade.
  - With separate migration and runtime roles, a trigger an operator added to
    a registry table, such as a local audit trigger, blocks startup:
    `breg` refuses as `startup.runtime_role.can_write` and `bregctl apply`
    and `bregctl plan` as `apply.runtime_role.can_write`, naming the exact
    `DROP TRIGGER` to run. Drop it, then rerun the refused command.
  - An import authority's `activationRevision` is `activationId` in its audit
    record and in the `bregctl import-authority` report.

- BREAKING: the database records every activation, the initial one included,
  as one row of `registry_internal.registry_migrations`, keyed by a UUID
  activation id and ordered by `apply_order`. Each row names the package
  digest, its predecessor digest, the `registryRevision`, the plan and
  migration kinds, the role mode, and the runtime role.
  - `registry_internal.registry_state` records the active package digest
    and the active activation id instead of a package revision, an
    environment, an instance id, and a package sequence, and holds the
    instance claim. The `registry_internal.registry_instance_claim` table is
    gone.
  - Records, the revision journal, captured outbox and delivery rows, audit
    entries, and import authorities name the activation that wrote them by
    its activation id wherever they named a package revision. Webhook event
    data and ingestion runs keep naming the active package by its digest as
    `packageRevision`, since a client knows the package it holds, not the
    activation the database recorded for it.
  - `bregctl apply` reports `activationId` instead of `packageSequence`.
  - A destructive activation records each backup it was bound to in the
    row's `backup_references`: the binding path, the backup file, its SHA-256
    digest, its byte length, and when it was taken. The ledger keeps the
    reference, never the backup.
  - An import authority records the activation it was opened under as the
    UUID `activation_id` instead of the text `activation_revision`. Its
    `breg-import-authority-audit/v1` record and the `bregctl
    import-authority` JSON report name it as `activationId` instead of
    `activationRevision`. A successful activation supersedes every open
    import authority in the transaction that makes it active and records
    each supersession once that transaction commits; a failed activation
    supersedes none. Open a new authority after the activation.
  - Reconciliation audits under `breg-migration-reconcile-audit/v3`, naming
    `packageDigest`, `targetPackageDigest`, and `activationId` instead of
    `packageRevision`, `targetPackageRevision`, and `packageSequence`.
  - `bregctl migration reconcile` reports `maintenanceTargetPackageDigest`,
    `activePackageDigest`, and `targetPackageDigest` instead of
    `maintenanceTargetRevision`, `activePackageRevision`, and
    `targetPackageRevision`.
  - Webhook events take their `source` from the runtime `identity.instanceId`.
    Startup refuses a changed `identity.instanceId` while pending or leased
    deliveries were captured under the previous one, naming the stored source
    and the configured instance id, because the delivery worker would
    dead-letter each of them. Keep the previous `identity.instanceId` until
    they drain, then change it. Delivered and dead-lettered work does not
    hold the change back.
  - `breg` refuses to start on a database that records no activated package,
    naming `bregctl apply --package DIR --initial`, and on a database that
    predates the activation ledger, naming `bregctl apply --package DIR`. It
    checks the package pin and the physical instance claim before it reads the
    recorded identity, and `bregctl instance-claim` refuses a package root the
    runtime `package.expectedDigest` does not pin before it connects.

- BREAKING: a database a release before the activation ledger installed is
  adopted into the ledger once, by `bregctl apply --package DIR` without
  `--initial`, where DIR and `package.root` both name the deployed project
  packaged with this release's `bregctl package`. Under the apply lock and in
  one transaction the kernel tables take this release's shapes, the live
  managed schema fingerprint must equal the package's `schemaFingerprint`,
  and the adoption becomes ledger row 1 with plan kind `adopted`; no model
  DDL runs, and `bregctl apply` reports the activation `adopted`. The ledger
  history of the release that installed the database is dropped. The
  instance claim that release recorded is kept, and every open import
  authority is superseded. A fingerprint mismatch is refused as
  `apply.adoption.fingerprint_mismatch`, naming both fingerprints, and a
  database that release left in maintenance as `apply.adoption.not_ready`;
  either refusal changes nothing. Any other apply of a pre-ledger database is
  refused as `apply.database.pre_ledger`, naming `bregctl apply --package
  DIR`.

- `bregctl plan --runtime-config FILE --package DIR` makes the checks
  `bregctl apply` makes before it changes anything, under the same apply lock
  and in transactions it rolls back, and changes nothing. It reports whether
  an activation is pending and its kind (`initial`, `successor`,
  `role_change`, `adopted`, or `none`), the package and active package
  digests, the `registryRevision`, the role mode, the activation a retry
  would resume, and the backup bindings apply requires. It refuses what apply
  would refuse, with the same `apply.*` codes, and runs no migration
  statement; `bregctl test` rehearsed those. With `--backup
  BINDING_PATH=BINDING_FILE` it checks each binding as apply would.

- `bregctl status --runtime-config FILE` reads the activation ledger under the
  migration credential and reports the package id, the database id, the
  active package digest and activation id, the `registryRevision`, the role
  mode, the schema fingerprint, the maintenance status and target, and every
  ledger row with its package and predecessor digests, plan and migration
  kinds, outcome, and times.

- `bregctl apply` of the active package under other configured database
  roles, such as a separate runtime role in place of one role for both, is its
  own activation: it records a ledger row with the same package digest and the
  role mode and runtime role it serves with, grants the runtime role, revokes
  what the retired runtime role held as the runtime, and reports the
  activation `role_change`. Under the roles the database already serves with,
  it is refused as `apply.package.already_active`, naming `bregctl status`.

- BREAKING: the role mode is `single` when `database.roles.migration` and
  `database.roles.runtime` name one role and `split` otherwise, and each mode's
  privileges are asserted. In split mode `breg` and `bregctl apply` refuse a
  runtime role that can write the activation ledger or the registry state: a
  superuser, a member of the migration role, an owner of any registry schema,
  table, sequence, view, or function or a member of its owner, a holder of
  CREATE on a registry schema, of TRIGGER on a registry table or view, or of a
  write privilege on the ledger or state tables, directly or through PUBLIC,
  and a table carrying a trigger the migrations never created. `bregctl
  apply` refuses as `apply.runtime_role.can_write`, naming the object and the
  fix: `REASSIGN OWNED BY` then `bregctl apply --package DIR`, or the exact
  `REVOKE` or `DROP TRIGGER` then rerunning the refused command. `breg`
  refuses as `startup.runtime_role.can_write`, naming `bregctl apply
  --package DIR`, and refuses a runtime role missing the grants the active
  package gives it as `startup.runtime_role.grants_missing`; the apply of the
  active package reissues them. A one-role runtime file over a database
  activated for a separate runtime role is refused as
  `startup.role_mode.changed` until `bregctl apply --package DIR` activates it
  for one role. `breg` logs the role mode at startup, and `bregctl doctor`
  reports it as `roleMode`; in single mode both say the activation ledger
  check catches mistakes but not someone holding that credential.

- `bregctl dev` and the quickstart serve the local registry with one database
  role, the migration role; the schema-test rehearsal keeps a separate runtime
  role. A local session retained from an earlier release keeps its split
  runtime file, which `bregctl dev stop --remove` does not replace; remove the
  project's `.breg/dev` directory to start one that serves with one role.

- `bregctl apply --operator-reference TEXT` binds an operator's change
  reference to the activation. The text must be 1 to 512 bytes without control
  characters, and the audit profile must be keyed: the ledger row records only
  its keyed hash, scoped to the activation id, never the text.

- Every activation, adoption included, is audited as
  `breg-activation-audit/v1`, correlated by its activation id. The request
  entry is written before the activation changes any state and names the
  activation and prior activation ids, the package and predecessor digests,
  the `registryRevision`, the plan kind, the database id, environment,
  instance id, role mode, and the operator reference's keyed hash. The
  response follows the commit as `applied`, or durable state that shows the
  target did not become active as `failed`; an attempt whose end that state
  cannot show is answered `unfinished`. An audit destination that refuses
  the request entry refuses the apply as `apply.audit.unavailable`, and
  nothing changes.

- An activation records the instance claim when the database has never
  recorded one, as a registry upgraded from a release before the claim, so an
  in-place upgrade starts after `bregctl apply` without `bregctl
  instance-claim adopt --acknowledge-original-retired`. A recorded claim is
  kept, so a restored copy still refuses to serve until it is adopted.

- `bregctl instance-claim adopt` also runs on a database the instance claim
  already names, as after a point-in-time recovery, a snapshot, or a base
  backup, which keep the claim matching and reopen every import authority
  closed after the backup point. It claims the database again with a raised
  epoch and supersedes every open import authority in one transaction,
  audited under `breg-instance-claim-audit/v1` with the event `reclaimed`.
  Run it once after any restore, before the database serves. The
  `instance_claim.already_current` refusal is gone.

- A runtime file refused as `runtime_config.document` says which field is
  wrong and why, such as an unknown `audit.destination` and the destinations
  it accepts, without repeating the refused value, in `bregctl doctor`,
  `bregctl verify`, and every other command that reports it. A
  removed package key is refused before any environment expression in its
  value is substituted, and the runtime file is read through the shared
  runtime configuration loader.

- BREAKING: an Evidence source export names the compiled model it came from
  as `provenance.registryRevision` instead of `provenance.packageRevision`,
  so `evidencectl` reports changed provenance for every BReg source on its
  next import.

- A runtime file may name one role as both `database.roles.migration` and
  `database.roles.runtime`, and then one reference as both
  `database.runtimeUrlRef` and `database.migrationUrlRef`. Two distinct roles
  still need two distinct references. With one role, `bregctl apply` grants
  that role nothing beyond the ownership it already holds and revokes only
  from `PUBLIC`, and `breg` serves as the owner of the registry schema.

- BREAKING: the schema fingerprint no longer measures the runtime role's
  grants, so one package fits a database served with one role or with two.
  Every package's schema fingerprint changes; rebuild each package with this
  `bregctl package`.

- BREAKING: `registryRevision` is a function of the compiled model only. The
  project's `package` block no longer appears in
  `compiled/effective-model.json`, so a project that declares a package
  identity compiles to a different `registryRevision` than it did before, and
  two projects that differ only in their package identity compile to the same
  one.

- BREAKING: a Registry Casework BReg source pins the `registryRevision` it
  was imported from, and Casework startup refuses a pin the registry no
  longer serves. After upgrading BReg, run `caseworkctl check PROJECT
  --against-breg-package DIR --source-id ID`, repin with `caseworkctl source
  add BREG_PROJECT --project PROJECT --source-id ID --apply`, then package,
  plan, and apply the Casework project once. See
  `products/casework/CHANGELOG.md`.

- BREAKING: a package is environment neutral and unsigned. One package built
  by `bregctl package` is the unit an operator promotes through every
  environment, and its identity is its package digest, the SHA-256 of its
  `SHA256SUMS`.
  - A project's `package.environment`, `package.instanceId`, and
    `package.sequence` are refused with `package.environment.removed`,
    `package.instance_id.removed`, and `package.sequence.removed`. Move the
    environment and the instance id to the runtime file's `identity`, and
    delete the sequence: a package names its predecessor through
    `migrationPlan.fromPackageDigest`. `package.sourceRevision` stays.
  - The manifest is `package/v2`. It no longer carries `packageRevision`,
    `environment`, `instanceId`, `databaseId`, `sequence`, `priorRevision`,
    `signaturePolicy`, or signatures, and `migrationPlan.fromRevision` is
    `fromPackageDigest`. A `package/v1` package is refused; rebuild it with
    `bregctl package`.
  - Trust anchors, package signatures, and the signing input are gone. A
    runtime file's `package.trustAnchorPath`, `package.activeRevision`,
    `package.activeSequence`, and `package.compilerSourceRevision` are refused
    with `runtime_config.package_key_removed`, naming what to do instead.
    `package.root` and `package.expectedDigest` stay.
  - A runtime file's `identity.instanceId` follows the grammar the project's
    `package.instanceId` had, a lowercase letter then at most 63 lowercase
    letters, digits, `-`, or `_`, and is refused otherwise with
    `runtime_config.invalid_instance_id`. `identity.environment` must equal
    `identity.databaseInitializationEnvironment`, or the file is refused with
    `runtime_config.environment_identity_conflict`.
  - A package without `SHA256SUMS`, built by an earlier `bregctl`, is no
    longer read as a predecessor through its signature. Rebuild it with this
    `bregctl`.
  - `bregctl package` and `bregctl test` drop `--database-id`,
    `--signature-threshold`, `--signature-key-id`, and `--signatures`, and
    `--baseline-runtime-config` is `--baseline-package DIR`, the predecessor
    package directory. Each retired flag exits 2 and names its replacement.
    `bregctl package` writes the package with its sum file and prints the
    package digest.
  - The schema-test receipt is `breg-schema-test-receipt/v2`. It drops the
    environment, instance id, database id, sequence, candidate revision, and
    signing input digest, and names the predecessor by `priorPackageDigest`.
    Its source closure also binds each reviewed migration file by path and
    digest, so a changed descriptor, statement, or rehearsal file makes the
    receipt stale. `bregctl test` no longer compares the runtime identity
    with the candidate.
  - A reviewed migration file outside the package layout, such as a backup
    binding, is refused when the package is built. The backup binding is an
    apply input only (`bregctl apply --backup`).
  - Reports name packages by `packageDigest` instead of a package revision,
    including `bregctl dev status`. `bregctl dev` keeps no package sequence,
    writes no trust anchor or active-package keys, and takes its event source
    from the runtime `identity.instanceId`.
  - The database records the active package digest. An initial apply accepts
    a package that names a predecessor. Applying a package that does not
    follow the active one is refused as `apply.package.refused`, which also
    covers a package older than the active one. An empty migration plan is
    refused before database authority, and `migration reconcile` refuses the
    active package as its target before database authority.
- The BReg image carries `bregctl` at `/usr/local/bin/bregctl` beside the
  runtime. The entrypoint stays `breg`; run `plan`, `apply`, and `status` from
  the image by overriding the entrypoint.

- A `bregctl` usage error, in human and JSON output, names the refused
  argument and its error kind but never repeats a rejected token, so a
  mistyped `--operator-reference` value no longer reaches the terminal or a
  captured log in clear. A reason one of the value parsers gives is kept
  while it does not repeat the value. The diagnostic code stays
  `usage.invalid` and the exit status 2.

## v0.35.0 - 2026-09-28

- Upgrade a registry whose active package the previous `bregctl` release
  built. A package without the shared `SHA256SUMS` envelope is read as the
  predecessor by `diff --runtime-config`, `test --baseline-runtime-config`,
  `package --baseline-runtime-config`, `apply`, and the field-encryption
  preflight,
  verified from its signed manifest: the BReg signature against the trust
  anchor, every file's digest, and a closure that refuses any file the
  manifest does not list, including a stray `SHA256SUMS` or `REVISION`. Test,
  package, and apply a successor with this `bregctl`; do not rebuild the
  active package, which changes its revision and schema fingerprint.
  - `breg` startup, `verify`, and `migration explain` still refuse a
    package without `SHA256SUMS`, and say to apply a successor with this
    `bregctl`.
  - A runtime configuration that pins `package.expectedDigest` on such a
    predecessor is refused with `package.digest_pin_unverifiable`; remove the
    pin until the successor is active.
  - The migration rehearsal in `test` no longer refuses when the predecessor
    schema this compiler installs measures differently from its signed
    fingerprint, which a predecessor built by an earlier release always does.
    The test report carries the finding
    `migration.rehearsal.baseline_fingerprint_drift` with both fingerprints.
    A predecessor schema that cannot be installed is still refused with
    `migration.rehearsal.baseline_not_reproducible`, and the rehearsed
    migration must still reach the candidate fingerprint.
  - The migration rehearsal installs the predecessor schema the successor
    plan was computed from, so a successor of a package built before
    compiler-owned reference indexes no longer fails its rehearsal with
    `migration.rehearsal.compiler_statement_failed` on the index it adds.
  - `diff --runtime-config` classifies changes against the running package's
    signed migration baseline, so it reports an index the successor plan
    creates, such as a compiler-owned reference index, as a lock risk.
  - A registry activated by an earlier release records no instance claim, so
    `breg` refuses to serve it after the first successor apply on this
    release until the operator runs `bregctl instance-claim adopt
    --acknowledge-original-retired` once against its runtime configuration.

- Answer every audited request entry. A read, mutation, action, or request
  action that ends after its attempt without a terminal or refusal entry,
  because it failed, timed out, or its caller went away, writes a response
  with the phase `unfinished` under the same correlation. A read that fails
  after its rows were read writes the Refused terminal, and a terminal the
  destination refuses is logged instead of discarded.
  - A reviewed change-request apply records its attempt before the receipt
    preflight's reads and the review authority, and holds it through the
    action.
  - `migration reconcile` answers a transition that fails after its request
    entry with a `failed` response.
  - `request-retention erase` answers a refused or failed erasure with a
    `refused` or `failed` response, deletes the external attachment objects
    before it records a committed erasure, and records how many objects still
    wait for deletion. An erasure that committed without its response entry
    reports `request_retention.erasure.unaudited`. `request-retention
    cleanup-attachments` answers a failed cleanup with a `failed` response.
  - `history rebaseline`, a standalone `history erase`, and a
    field-encryption erase-and-rebaseline run answer their request entry with
    an `unfinished` response when they are refused or fail before their
    terminal entry, as does an attachment verification job that stops early.
  - `evidence-retention erase-expired` is audited under
    `breg-evidence-retention-audit/v1`: a request entry naming the cutoff
    before the erasure, and a response with the erased count or `failed`.
  - An ingestion run creation, cancellation, chunk replay, or receipt
    recovery refused after its `breg-ingestion-audit/v1` request entry is
    answered in that schema with a `refused` response, and not recorded again
    as a general refusal. A transition whose commit returned an error is
    answered `unfinished`, since that error does not prove a rollback.
  - Event delivery records a terminal outcome and a payload expiry only after
    the delivery state commits. An attempt whose lease commit fails is
    answered with `worker_interrupted`. A terminal outcome whose commit
    failed and cannot be read back is answered `worker_interrupted` with
    disposition `unknown`, which claims no delivery state. An operator replay writes a
    `replay_requested` request before the reset and a `replay_committed` or
    `replay_refused` response after it, or `replay_unfinished` when the
    reset's commit failed and its fate cannot be read back.

- BREAKING: write audit through the platform audit writer instead of a
  hash-chained journal in PostgreSQL. Each process opens one writer at
  startup and writes JSON Lines entries `{schema, correlation, phase, time,
  record}` to a file or to standard output. Nothing audit-related is stored
  in PostgreSQL any more.
  - The runtime configuration's `audit` section gains `destination` (`file`,
    the default, or `stdout`), `path` (required for `file`, absolute),
    `rotateBytes` (default 100 MiB) and `retainDays` (default 90).
    `hashKeyRef` still names the key that derives keyed references, and
    reference derivation is unchanged. A runtime configuration without
    `audit.path` is refused at startup.
  - A request writes a `request` entry before protected I/O and a `response`
    entry sharing its correlation before any disclosure. A mutation writes its
    response entry after its transaction commits; if the writer refuses it,
    the effect stays committed, the caller receives the audit-unavailable
    refusal, and a retry with the same idempotency key replays the stored
    result as an audited replay.
  - Audit schemas move to `breg-audit/v2`, `breg-webhook-audit/v2`,
    `breg-history-erasure-audit/v2`, `breg-history-rebaseline-audit/v2`,
    `breg-migration-reconcile-audit/v2` and
    `breg-field-encryption-audit/v2`. Attachment verification, attachment
    cleanup and ingestion-run records, which had no schema of their own, are
    `breg-attachment-verification-audit/v1`,
    `breg-attachment-cleanup-audit/v1` and `breg-ingestion-audit/v1`.
  - `bregctl` lifecycle commands that audit (`history erase`, `history
    rebaseline`, `field-encryption erase-history` and `migration reconcile`)
    write to their own sibling file beside the runtime's `path`, named
    `<stem>.bregctl.<extension>` (`audit.bregctl.jsonl` for `audit.jsonl`),
    and report `*.audit.unavailable` when it cannot be opened.
  - `bregctl audit verify`, `audit export` and `audit prune` are removed,
    with their `audit.*` diagnostics. Rotation and retention of the audit
    files replace pruning; ship or verify them with the log tooling that
    already reads your other JSON Lines files.
  - The `registry_internal.registry_audit` and `registry_audit_head` tables
    leave the managed catalog. The next `bregctl apply` against an existing
    database refuses while either table still holds rows, naming them and
    asking the operator to archive the rows first; passing
    `--acknowledge-retired-audit-discard` acknowledges discarding them and lets
    the apply drop the tables. The history-erasure coverage a successor
    package relies on, and field-encryption erase progress, are recorded in
    `registry_internal` state tables instead of being read back from audit.
    The managed catalog fingerprint changes, so every package must be rebuilt
    and signed again.
  - `bregctl doctor` checks that the audit destination is writable without
    opening it, so it runs beside a serving process. Two processes cannot
    share one audit file: a second runtime needs its own `path`.
  - To migrate, export the old journal with the previous release's `bregctl
    audit export` if you must retain it, add `audit.path` to each runtime
    configuration, then rebuild, sign and `bregctl apply` the package. If the
    database still carries rows in `registry_audit` or `registry_audit_head`,
    archive them first (for example with `psql` or `pg_dump --table`), then
    apply with `--acknowledge-retired-audit-discard`.
