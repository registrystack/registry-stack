# Registry Platform Dispatch

`registry-platform-dispatch` is the shared Registry Stack implementation of
at-least-once dispatch: handing a job to something outside the product's own
transaction (a webhook destination, a remote service) under a fenced
PostgreSQL lease. It carries no product vocabulary. The product owns the job
table's schema and name, the policy and payload rows the claim reads, the
  audit lifecycle around every transition, and the send itself.

The pure half is always compiled:

- `idempotency_key(domain, parts)` is the idempotency-key recipe: `sha256:`
  and the lowercase hex SHA-256 of the product's domain bytes followed by
  every part as an unsigned 64-bit big-endian length and its bytes. The
  product supplies its own domain, so two products never share a key space.
- `JobPolicy` is the policy frozen with each job: an attempt timeout, a
  maximum attempt count, a `RetrySchedule` (`Frozen` delays used exactly, or
  an exponential `Backoff` with optional equal `Jitter` that honours a
  receiver's `Retry-After` up to its maximum), an `UncertainOutcome` (`Retry`
  or `Hold`), and an optional expiry instant. A claim that finds the job past
  its expiry expires it instead of leasing it, and a retry that would fall at
  or after the expiry expires the job instead.
- `AttemptTimeoutBound` is the range of attempt timeouts one consumer accepts,
  at most `MAX_ATTEMPT_TIMEOUT` (60 seconds). `for_long_calls` allows
  `MAX_LONG_ATTEMPT_TIMEOUT` (130 seconds) to the consumers that
  `tests/long_calls.rs` names, which keep lanes free beside a slow service and
  stop only after their longest attempt. A claimed job whose captured
  timeout falls outside it is refused before it is leased.
- `SendOutcome` is what a transport reports: `Accepted` with an optional
  receiver reference of at most 128 bytes, `Transient` with an optional pause
  hint, `Permanent` with a failure code of at most 64 bytes, or `MaybeSent`
  when the attempt's fate is unknown.

The opt-in `postgres` feature adds the lease machine in `postgres`:

- `JobTable` names the product's table and key columns. Every name is checked
  once as a plain lowercase SQL identifier, so no name ever comes from request
  input, and `create_statements` returns the DDL for a product that does not
  already own an equivalent table. `enqueue` inserts one pending job inside the
  product's own transaction, due at the later of the transaction timestamp and
  an optional not-before instant. `cancel_unattempted` moves one pending job
  that was never attempted to `cancelled` inside the product's own
  transaction and reports whether it did; a job with an attempt behind it, a
  leased job, and a terminal one are left alone, so `cancelled` still means
  never sent in that generation.
- `DispatchStore` is the product's seam: it lends a connection, verifies the
  transaction's identity, decodes the product columns its `DispatchSql` joins
  into each read, keeps product relational writes in the transition
  transaction, writes audit directly before and after that transaction, and
  adds its own columns to terminal writes. `DispatchTransport` is the send:
  `send(&LeasedJob) -> Sent`. The default `verify_finish_transaction` uses the
  ordinary identity check. A consumer may override it to record a settled result
  after its deployment changes. Only raw `Accepted` and `Permanent` outcomes
  use that override. `MaybeSent` and `Transient` retain `verify_transaction`,
  even when policy would make the next state terminal. Claim, material reads,
  recovery, and operator transitions also retain the ordinary check.
  Completion retains the same lease
  CAS, relational writes, audit ordering, and commit-fate recovery.
- `Dispatcher` runs every transition. A direct `claim` runs a maintenance
  transaction that recovers up to 64 lapsed leases and expires up to 64 jobs
  past their expiry, then leases the next due job in a fresh transaction with
  `FOR UPDATE SKIP LOCKED`, accepts the attempt request before commit, and
  commits the lease before the transport runs. `claim_with_maintenance` and
  `dispatch_once_with_maintenance` accept `ClaimMaintenance::Skip` so tight
  worker loops can skip lapsed-lease recovery and expiry sweeps between
  periodic maintenance runs while still expiring any due job whose own
  captured policy has expired. `claim_with_values` also hands a list of texts to
  the product's claim predicate, which reads it as `$1::text[]`, so a product
  can leave out jobs by what its worker is doing at the moment. A lease lasts the captured attempt timeout plus
  `LEASE_FINALIZATION_ALLOWANCE` (5 seconds). Every later write carries the
  lease's `Fence` (key, generation, attempt, and lease token), so a worker that
  lost its lease matches no row. A lapsed lease is decided by the job's
  `UncertainOutcome`: retried as a transient failure, or held in `unknown`.
  `replay` restarts a terminal job the consumer marks replayable at a new
  generation and attempt zero, so a product that puts the generation in its
  idempotency key sends the replay under a new key. `cancel` withdraws a job
  no worker has claimed; a claim and a cancel of the same job never both win.
- `finish_or_reason` records an outcome like `finish`, and says why it could not:
  `Unavailable` (the database did not answer, so the same outcome may be
  recorded again), `FenceLost` (the lease was recovered or taken), `Refused` (the
  product refused the outcome) or `Unaudited` (the outcome is recorded, and its
  audit line is not).
- `DispatchWorker` runs `dispatch_once_with_maintenance` on a bounded number of
  lanes until no job is due, then polls, until shutdown is signalled. A shared
  `MaintenanceCadence` (defaulting to `DEFAULT_MAINTENANCE_INTERVAL`, 2 seconds)
  runs lapsed-lease recovery and expiry sweeps on the first claim and then at
  most once per interval across all lanes.

Quarantine is a consumer opt-in. By default a row whose lease recovery,
expiry, or claim decoding fails fails the whole claim, and because the claim
selects in a fixed order, that row stalls every row behind it until an
operator repairs it. A store whose `quarantines` returns `true` has the core
run each selected row's step inside a savepoint instead: a failing step is
rolled back to it, including a statement PostgreSQL aborted, and the store's
`quarantine` moves the row to a terminal state of its choosing and audits it
in the same transaction. The core then checks the row is `dead-lettered`,
`expired`, `unknown`, or `cancelled` and outside the expiry sweep, reports
`DispatchEvent::JobQuarantined` with the failing step once the transaction
commits, and goes on to the next row. Whether an operator may replay a
quarantined row is the consumer's `replayable` set. A quarantine that fails,
or leaves the row selectable, fails the claim as it would have without one.

Hooks does not opt in. Its delivery table's shape check admits
`dead-lettered` only after an attempt, so a never-attempted row has no
dead-letter state to land in; its expiry sweep takes `dead-lettered` rows, so
that state is not outside the sweep until expiry stamps it; and recovery of a
lapsed final attempt first recovers any committed proposal receipt, which a
quarantine that skipped recovery would hide behind an empty proposal
disposition. A refused hook row therefore still fails its claim and is
reported as a transition failure.

The core writes no audit of its own. It calls a store's direct request hook
before a protected commit and its response hook only after the commit is
known. A refused request rolls the database transition back. When PostgreSQL
returns an uncertain COMMIT result, the core makes a bounded set of fresh
reads and records only the fate that observation proves for this invocation.
A lease carrying this claim's unique token proves the claim committed. A
worker transition whose fresh read finds the unchanged pre-state is recorded as
a rollback, although a session that ended while it committed can still make
that commit visible later. A matching target state or replay generation can
belong to another invocation, so it remains `unfinished`. An operator replay or cancellation reads nothing back: a commit the server
refused at `ERROR` severity rolled back and is recorded `refused`, and any
other failed commit is `unfinished`, because a session that ended while it
committed may have committed first and become visible after the read. An
unreadable lease request is answered with an `unknown` disposition and is
never sent. Claim, finish, replay, and cancellation run as owned tasks, so
cancelling their caller does not strand a transition between its durable
database state and its direct audit response. Consumer attempt rows, advisory
locks, and other relational effects remain in the transaction through
`write_attempt`, `write_transition` and `write_replay`. The replay hook runs
after the core resets a terminal job, before the same transaction commits.
Its default is a no-op; consumers may preserve their own scheduling or relational
state there. A refusal rolls back the reset and consumer writes together.

The store owns audit correlation. Each invocation must receive a fresh
correlation while its request and response keep the same value. An attempt can
use its unique lease token because claim and finish carry that token together;
operator and maintenance transitions use context captured once before their
owned task starts.

Registry Platform Hooks is the first consumer: its notification delivery
worker runs on this core over the product's
`registry_webhook_delivery_state` table, with frozen retry delays, `Retry` on
an uncertain outcome, and attempt timeouts from 100 milliseconds to 10 seconds.
See `crates/registry-platform-hooks/src/delivery/store.rs`.

Registry Casework delivers review completion wake-ups on this core over its
`casework_review_completion_outbox` table, with a frozen schedule of one
constant retry delay, `Retry` on an uncertain outcome, the row's retention
time as its expiry, quarantine of rows a claim cannot take, and attempt
timeouts from 100 milliseconds to 30 seconds. See
`crates/registry-casework/src/runtime/completion.rs`.

Registry Scheduling delivers confirmation, change, cancellation, and reminder
intents on this core over its `scheduling_outbox` table, with a frozen
doubling schedule from 30 seconds, eight attempts, `Retry` on an uncertain
outcome, no expiry, quarantine of rows a claim cannot take, and a fixed
5-second attempt timeout. See `crates/registry-scheduling/src/runtime/intents.rs`.

Base Registry Engine verifies uploaded attachments on this core over its
`registry_internal.registry_attachment_verification_jobs` table, one job per
pending verdict row enqueued in the upload transaction, with a frozen backoff
from 30 seconds doubling to one hour under equal jitter, `i16::MAX` attempts,
`Retry` on an uncertain outcome, no expiry, no quarantine, no replay, and a
fixed 60-second attempt timeout of which the storage read and the verifier
call share at most 55 seconds. See
`crates/registry-breg/src/attachment_verification_worker.rs`.

Registry Document Store verifies finalized content on this core over its
`documents_verification_jobs` table, one job per version and verifier
binding, with a frozen backoff from 30 seconds doubling to one hour under
equal jitter, 231 attempts (about seven days), `Retry` on an uncertain
outcome, no expiry, no quarantine, operator replay of dead-lettered jobs, and
a 60-second attempt timeout whose storage read and verifier call are cut to
the attempt budget that remains. See `crates/registry-documents/src/verification.rs`.

Registry Document Store erases due content on this core over its
`documents_erasure_jobs` table, one job per version, with the same frozen
backoff, attempt count, uncertain-outcome policy, expiry, replay and attempt
timeout as its verification jobs. See `crates/registry-documents/src/erasure.rs`.

Registry Messaging dispatches accepted messages on this core over its
`messaging_dispatch_jobs` table, with each message's policy captured at
acceptance: its attempt count and its backoff bounds doubling under equal
jitter, `Hold` or retry-then-hold on an uncertain outcome, the message's
`expiresAt` as its expiry, quarantine of rows a claim cannot take, operator
replay of dead-lettered and unknown jobs, and the provider's timeout as the
attempt timeout, from 1 to 60 seconds. See `crates/registry-messaging/src/dispatch.rs`.

Registry Coordinator runs process steps on this core over the `jobs` table of
its `coordinator_` namespace, with a frozen backoff from 1 second doubling to
five minutes under equal jitter, ten attempts, `Hold` on an uncertain outcome,
the run deadline as the expiry of every step that calls a product, no
quarantine, operator replay of dead-lettered and unknown jobs, and a fixed
10-second attempt timeout. See `crates/registry-coordinator/src/store.rs`.

The `postgres-test` feature enables the PostgreSQL test consumer in
`tests/postgres_dispatch.rs`. Its tests require `DISPATCH_TEST_DATABASE_URL`,
naming a disposable database, and fail when it is absent.


### Terminal metadata retention

`postgres::prune_terminal` accepts at most 256 product-selected job keys and
a product-owned cutoff inside the caller's transaction. It rechecks state and
timestamps, preserving pending, leased, unknown, and unexpired dead-letter jobs.
Dead letters age from `dead_lettered_at` and require completed expiry; a later
expiry timestamp does not restart their metadata horizon. The consumer must
also establish payload erasure before selecting expired dead letters.
It returns only deleted keys, leaving dependent cleanup, parent-record retention,
replay policy, and audit retention with the consumer. The caller must roll back
on any error. A failure is a `RetentionError` naming a value-free cause: the
refused bound or the server's SQLSTATE, never a row value or server message. Hooks uses this primitive after locking eligible deliveries and
shared events; Messaging retains its existing parent-record cascade so reads
and spent-key guarantees remain intact.
