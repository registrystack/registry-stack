# Registry Flow changelog

## Unreleased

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
