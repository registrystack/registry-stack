# Registry Platform Activation

`registry-platform-activation` is the single PostgreSQL implementation of the
package activation ledger and its runtime-role boundary for the stateful
Registry Stack products. Activation and runtime checks require PostgreSQL 17
or newer, matching the maintained database support floor. The crate exports
the floor as `MINIMUM_SERVER_VERSION_NUM` (`170_000`). The one technical
reason found for it is BReg's: its closed-catalog check expects every managed
table to grant the `MAINTAIN` privilege, which PostgreSQL introduced in
version 17 (`registry-breg/src/postgres/schema.rs`).

The crate owns the product-neutral parts of activation: ledger reads and
appends, deployment database identity checks, active-package startup checks,
schema-version observations, effective single- or split-role analysis,
runtime grants, refusal of indirect write authority, and activation read-back
after a lost commit acknowledgement. A product supplies a small, trusted
`Layout` naming the relations and object prefix its migrations own.

Products retain their package model, migration SQL and destructive-migration
guards, lock order, audit vocabulary, and semantic activation work. Those
steps run in the product's one activation transaction around these primitives.
The shared crate does not interpret a Casework policy, a Scheduling policy, a
Messaging package, or any product authorization rule.

Every plan and every split-role apply asks `stray_authority` which statements
would take the runtime role's stray authority away, and refuses while it
answers any, so the two give one answer. Scheduling and Coordinator word that
refusal themselves, so each calls `default_trigger_grant` in both places
instead. After that check, a split-role apply performs its product migrations
and hooks, calls `grant_runtime_role`, then observes the effective
role before appending the ledger row. Runtime startup must compare both the
configured database identity and verified package digest through
`check_active_package` before serving requests.

The optional `schema` feature derives descriptions of the public ledger and
role-observation types for product report generators. It adds no runtime I/O.
