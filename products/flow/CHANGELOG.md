# Registry Flow changelog

## Unreleased

- BREAKING: `flow export` refuses an office mapping that cannot report a
  decision of the selected policy, or that declares a status code no decision
  can give. The finding names the decision and the member to change. Add the
  code, route it in the process and export again.
- BREAKING: An exported immediate register action must declare the status code
  `committed`, and can add only `refused` and `conflict`. `flow export` and
  `flow check` refuse any other code. The host refused such a contract before,
  at installation. Remove the code and its route, then export the contract
  again and have it approved.
- BREAKING: `flow export` and `flow check` refuse an exported register read
  that declares more than one status code. The host reports one code for a read by ID and for a
  list, and refused such a contract at installation. Keep one code, or export
  a search for one record, and have the contract approved again.
- A process can find one record by the value of its fields. Select the fields
  under `inputs` of a `read-record` mapping. The step ends in `one`, `none` or
  `several`, and only `one` gives the record's ID, revision and fields. A
  later step can change the found record. The operator selects `lookup` in the
  installation. The access profile needs `list` and the compared fields under
  `filterableFields`, and `get` when a later step changes the record. Text is
  compared exactly.
- A process can give a refused register action its own path. Add `refused` or
  `conflict` to the status codes, use by-key settlement and give every other
  output `on: [committed]`. The host reports a refusal only after the register
  confirms that nothing was saved. The business key stays spent. Without the
  code, a refusal still stops the run.
- Fixed: the host refused an exported proposal step that takes a reference to a
  record, because the contract did not name the type of the record.
  `flow export` now writes the type into the proposal step and into the step
  that the reference comes from. It refuses a source with another type. Export
  the register's contract again.
- `flow check` accepts a reference with a stated type for an input that states
  none. It names the missing type when only the input states one.
- A process can return a decision that rests on a proposed value, such as an
  answer in a form. The author marks the result: `flow:publish="true"` on the
  column of a decision table, `publish: true` on an output of a script, or
  `publish="true"` on a `flow:count` or `flow:any`. Without the mark nothing
  more goes out than before. `flow review` names the fields that each returned
  result rests on.
- The status of a run carries `proposed` beside `output`: the names of the
  returned fields that rest on a value nobody confirmed. Migration 13 adds the
  column that keeps them. Run `registry-flow migrate` before you start this
  version.
- A step whose business key another step holds, in another run or in the same
  one, takes the `conflict` path of the process, if the action declares
  `conflict`. Nothing is sent to the
  register. The run stopped for an operator before. Without the path it still
  stops with `duplicate-business-key`.
- `apply` answers `flow.deployment.open-runs` when open runs need a version that
  was not given with `--prior`. It answered `flow.request.conflict` before. The
  plan lists these versions under `openRunVersions`, each with its package
  digest, its binding revision and its runs.
- `flow check` warns when a register action can be refused or meet a conflict and
  the process has no path for that, because a person then has to end the run.
  The warning names the step and its position in the file. It also warns when
  `evidenceSeconds` is longer than the 7 days for which a register keeps its
  answer by default. A project can keep these warnings, and `--deny-warnings`
  does not fail on them.
- A changed label in the register no longer stops the flows that use it. The
  revision of the whole register is not a condition. Each step checks what it
  uses: its fields with their types, the right to filter by them, and the
  definition of its action. The host refuses a changed one with
  `flow.register.contract-changed` and names the field or the action. An added
  optional question of an action does not stop a flow either, if the register
  lists the earlier action in `continuesFrom`. The step leaves the question open.
- A register action also takes its `conflict` path when somebody else changed
  the record after the run read it. Nothing is sent and the business key stays
  free. Without the path the run stops with `condition-refused`. It stopped
  with `binding-invalid` before.
- A command with an unknown `reasonCode` is refused with the name of the field
  and the four reasons. The OpenAPI document lists them.
- `flow export` names the owner command that creates the report it needs, when it
  gets the report of another command. It said before that the report describes
  another project.
- `exclusiveKey` of a register action is optional. Without it, a second run can
  change the register for the same case. A repeat of one step still changes it
  once. An action that rests on an office's decision and an action for each
  item of a list keep the key.
- A register action can change a record that an earlier register action of the
  run created or changed, without a `read-record` step in between. The host
  refused such a process before, at installation.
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
- The planned `flow` component installs `flow`, `flow-host` and `flow-runtime`
  together. Check the release manifest before using `rstack install flow`.
  The checker and both hosts now report the same build identity.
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
- The project schema states the form of a process `file`:
  `processes/<name>.bpmn`.
- `POST /v1/flows/{flow}/runs` now returns HTTP 400 with
  `idempotency.key-invalid` for a missing or invalid `Idempotency-Key`.
  Send the header once with 1 to 256 visible ASCII characters and no spaces.
  Malformed JSON still returns `flow.request.malformed`. The Rust client
  distinguishes invalid keys with `Error::IdempotencyKeyInvalid`.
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
