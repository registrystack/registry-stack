# Registry Platform Hooks

`registry-platform-hooks` is the shared hook contract for Registry Stack. Every
product declares hooks the same way and runs them through the same mechanism. A
hook binds a product-owned trigger to a handler (Rhai or a remote URL),
and every kind has the same shape: envelope in, message out. The product decides
what the message means and applies it through its own authorization and audit
path.

The crate is mechanism, not policy. It never defines a trigger, never validates
a trigger's vocabulary or a `when` condition, and never applies a proposal.
Trigger vocabularies, condition languages, projections, and proposal meanings
stay with the owning product.

## What the crate holds

- Declaration types: ordered hook declarations where every hook has an explicit
  `id`, a `phase` (`before` or `after`), a product trigger, opaque `when` and
  `projection` fields, and exactly one handler source kind (`rhai` requires
  `script`, `url` requires `destinationId`, and
  nothing else). Nothing registers implicitly; declaration order is the
  execution order among hooks on one trigger.
- Compile-time (load-time) rules in the "refuse what cannot run" style:
  `phase: before` with a `url` handler is refused, kind and source pairing is
  enforced in both directions, the handler `abi` is a closed set
  (`registry.hook-handler/v1` in version one, required on `rhai`,
  forbidden on `url`), and duplicate hook ids are refused. Every refusal
  carries a pinned, machine-readable code.
- The envelope: one canonical JSON document (RFC 8785 through
  `registry-platform-canonical-json`) with `id`, `type`, `source`, `time`,
  `subject`, `dataschema`, `data`, and `causation` (`root`, `parent`, `hop`).
  `id`, `causation.root`, and
  `causation.parent` are UUIDs and the closed subject is either
  `{recordReference, recordRevision}` or `{proposalReference,
  proposalRevision}`, with its revision greater than zero, refused on both
  encode and decode; `time` is normalized to UTC at whole
  milliseconds on encode, so equal instants produce identical bytes, and decode
  refuses any other spelling of it; decode requires the bytes to equal their own
  canonicalization, so a decoded envelope re-encodes to the bytes it arrived as.
- Causation and the hop guard: `hop` is 0 for a root event and parent hop + 1
  otherwise, the library ceiling is 8, and producing a child beyond the ceiling
  is refused with an error that names the ceiling so the worker can record a
  dead-letter reason instead of dropping the chain silently.
- The handler message: exactly one of `proposal` (a product-typed document the
  library checks only for size and canonical-JSON well-formedness), `none`, or
  `refusal` (a bounded code and summary). The named bounds are enforced, not
  decorative.
- The error taxonomy: the five run-time failure categories (Deadline, Resource,
  Execution, Source, Unavailable) with the per-kind mapping documentation.

## Budgets

- The envelope carries the 1 MiB delivery signature bound (1,048,576 bytes,
  the delivery signature's `MAX_BODY_BYTES`), so every envelope can be signed
  and verified. The delivery store's 2 MiB payload column is a looser outer
  bound. A per-delivery bound can only tighten it:
  `EnvelopeLimits::tightened_to` clamps a wider request back to
  `MAX_ENVELOPE_BYTES`.
- A handler's returned message carries the executor output ceiling,
  `MAX_OUTPUT_BYTES`, mirroring `registry-platform-script`'s 1 MiB
  `max_output_bytes` default. The operator configures the per-run ceiling, and a
  per-run ceiling can only tighten it: `HandlerOutputLimits::tightened_to`
  clamps a wider request back to `MAX_OUTPUT_BYTES`.
- Every configurable budget carries a flip test at a non-default value. A
  budget without one is treated as not enforced.
- Every diagnostic renders untrusted text bounded and escaped: 128 bytes per
  quoted token and 512 bytes per deserializer message, with unexpected values
  dropped and control characters escaped, so no value can put a newline, a
  terminal escape sequence, or a NUL into a log line.

## Out of scope in version one

- In-request decision hooks (a synchronous remote call inside a request).
- Phase `before` on plain writes (`created`, `patched`).
- Orchestration: fan-in, compensation, whole-flow visibility.
- Folding a product's existing notification path into the handler path.

## The PostgreSQL delivery half

The delivery tables' DDL lives here behind the opt-in `postgres` feature
(`delivery_schema`): the product's kernel install includes those statements into
its own migration, and `object_names` names the objects it creates for a product
that inventories its database. Installing them installs no ACL; the product owns
the `GRANT` and `REVOKE` on those objects. The notification delivery worker lives
here too, behind the same feature (`delivery`): it runs on the product's seams,
so the audit journal, operational vocabulary, and identity preflight stay the
product's decision. The pieces every product's seams are built from live here
as well: the signing URL destination (`UrlDestination`, `SharedUrlDestination`),
the audit entry builder
parameterised by the product's audit schema and event name
(`hook_audit_entry`, where the event is `<product>.hook-delivery`), the retry
schedule (`exponential_retry_delays_ms`), and the identity preflight
(`verify_active_package`), which reads the `registry-platform-activation`
record inside the delivery transaction and refuses unless it names the
database and package the worker was started with. The lease state machine under it (claim, fencing,
lease-expiry recovery, retry, dead letter, payload expiry, and replay) is
`registry-platform-dispatch`, run over the delivery state table: the worker keeps
the frozen retry delays the delivery was captured with, retries every failed or
interrupted attempt until its attempts are spent, and accepts attempt timeouts
from 100 milliseconds to 10 seconds. A product may override the default identity
check only for recording a settled URL proposal: an accepted send with an applied
or refused proposal, or a permanent failure with a dead-lettered proposal.
`DeliverySeams::verify_proposal_completion` defaults to the ordinary preflight.
Local, transient, uncertain, and non-proposal outcomes keep that preflight, as do
claims, material reads, recovery, and operator transitions. Dispatch still fences
the completion by its exact lease. Dead letters retain a closed, value-free
failure reason. The operator surface can
list work captured under a superseded binding and explicitly discard pending
work, a dead letter, or an expired lease under its exact generation. Discard
never rebinds or sends the work, refuses a live lease or recovered proposal
receipt, and preserves the shared envelope while another delivery needs it.
A discard whose commit fails is recorded `discard-refused` only when the
server refused the commit at `ERROR` severity, `discard-committed` only when a
read finds the delivery expired at the next generation, and
`discard-unfinished` otherwise, because a commit whose session ended may
become visible after the read.

The worker checks the exact configured source on each envelope. A product
that changed its source can use `DeliverySeams::expected_delivery_source`
to select one source for the same deployment using the schema recorded on
the leased delivery. The envelope cannot select its own source. By default
the configured source is required. The worker still verifies the stored digest,
event ID, type, time, source and schema before sending the original bytes.

A URL delivery posts the canonical envelope with `accept: application/json`,
`content-type: application/json`, `webhook-id`, `webhook-timestamp`, and
`webhook-signature`. The envelope id stays the same across retries and operator
replays and is the receiver's idempotency key. The timestamp is the attempt's
lease time in Unix seconds from the database clock. Database clock skew
counts against the receiver's freshness window. The signature covers the id,
timestamp, and exact body bytes, joined by periods. It carries one `v1,<base64>` HMAC-SHA256 entry
per active signing key, current first, separated by a single space. Each key
contains 32 to 64 exact secret bytes. Activation of a shared URL destination
inventory refuses key reuse across current and previous keys. Adding or
removing the previous key leaves the binding digest intact. To rotate,
keep the current reference `hmacSha256KeyRef` unchanged and write the new
bytes behind it. Store the old bytes separately and set
`previousHmacSha256KeyRef` to that secret. Changing the current reference
changes the binding digest and prevents delivery of work retained under
the earlier binding.

A deployment change does not strand open deliveries. A retained delivery is
pinned to its recipient: the destination id, the URL, its transport and private
ranges, and the signing key reference. The attempt timeout and attempt count are
in the binding digest but do not name a recipient, so
`HookDestination::accepts` compares a delivery against the digest the active
destination has under the delivery's own captured budget. A changed budget
applies to later captures, and a delivery already captured keeps the one it was
captured with. When the recipient itself changed, the delivery is blocked. The
claim refuses it before taking a lease, so it stays pending, spends no attempt
and is sent nowhere, while deliveries for other recipients continue. It
continues when a deployment has that recipient again. It still expires with its
payload, and an operator can discard it.

`DeliveryService::blocked_deliveries` reports the blocked deliveries, grouped by
captured binding, with a reason. `destination-binding-refused` means that no
active destination is the captured recipient. `handler-binding-refused` means
that no active program is the captured local handler: those deliveries are not
held back at the claim and would be dead-lettered, so a product that runs local
handlers settles or refuses them before it starts a worker. A product that runs
none calls `blocked_destinations` at startup and logs each entry with
`BlockedDeliveries::warn`. A pending delivery
in `list` carries the same reason as `blocked_reason`, and the worker logs
`hooks.delivery.destination_binding_blocked` once per binding it refuses. A
product that must decide inside its own transaction calls
`blocked_deliveries_in_transaction` with its candidate destinations. A product
that computes its own binding digest gives its destinations
`UrlDestination::with_digest_for_budget`; until it does, its destinations accept
only their exact binding, budget included.

With the `receiver` feature, `verify_hook_delivery` checks that each required
header occurs once, requires the JSON content type, verifies the signature,
and decodes the canonical envelope. It requires the envelope id to
match `webhook-id`. Freshness is checked under `DeliveryFreshness::Within`,
with a default window of 300 seconds in either direction. Callers using
`CallerEnforced` check the timestamp themselves. Receivers deduplicate on
`webhook-id` per endpoint and own source trust and handler effects.

The simple URL hook destination block, `UrlHookDestinationConfig`, defines
`url`, an optional `transport`, `allowedPrivateCidrs`, `hmacSha256KeyRef`,
optional `previousHmacSha256KeyRef`, and a delivery budget. It is defined in
`registry-platform-config` and re-exported from `delivery`.
`activate_url_hook_destinations` turns a map of them into signing destinations
through the shared destination selector and records the binding digest. Live
senders pass their declared peer policy. Production refuses a response
containing the exact lowercase `development` token in any comma-separated
`Registry-Posture` field after header bounds are checked. Development applies
the usual acknowledgement rules to those responses. The signed bytes and
binding digest stay the same across postures. A refusal is recorded as
`destination-policy-refused` and follows the captured attempt and replay rules.
The receiver may already have accepted the event, so deduplicate by event ID.

A destination is https, http on a loopback host, or http inside the declared
ranges under `transport: private-network-plaintext`, always without a client
certificate. A refused URL, transport or private range is
`UrlHookActivationError::DestinationRefused`, which carries the code and the
member (such as `url` or `allowedPrivateCidrs/0`) that
`check_url_hook_destination` reports for the same destination, so startup and
`check` name the same refusal. `pointer_under("/destinations/hooks")` gives
its JSON pointer, with the destination id escaped. An https URL to a loopback
address literal (`127.0.0.0/8`, `[::1]`, or an IPv4-mapped loopback such as
`[::ffff:127.0.0.1]`) or the exact name `localhost` is
admitted in every posture and pinned to loopback addresses as an http URL on a
loopback host is: a literal is dialled as written, and `localhost` only when
every address it resolves to is loopback. An https URL that names a name under
`localhost` or the absolute name `localhost.`, or port zero, passes the
selector and is refused by the fixed destination policy, as
`config.invalid-value` at the destination's `url`. To move such a destination, write the receiver as
`https://localhost:<port>` or a loopback literal such as
`https://127.0.0.1:<port>` when it runs on the same host, or as a name outside
the `localhost` namespace when it does not, and give the URL a port other than
0, or leave the port out to use 443.
`check_url_hook_destination`, or `check_url_hook_destination_file` for an
offline file check, reports every one of these refusals with its code and
pointer, so a product's `check` that calls it refuses them before startup.
The check also validates the fixed request path used by the signed event
template. Activation prepares that template before loading either signing key.
Booking and Document Store share that block, and their offline checks call
`check_url_hook_destination_file` for each bound destination at
`/destinations/hooks/<id>`, keeping their own code where they already refuse
the same member. Their startup reports a refused destination with the same
code and pointer, and a member they refuse themselves is refused when the
runtime file is loaded, before activation, with their own code. The Base
Registry Engine configures the full outbound policy instead, because its
destinations may present a client certificate for mTLS.

Nothing above this section is behind the feature:
the contract half has no database dependency, so a product that only declares and
validates hooks takes the crate with default features and links no PostgreSQL
client.

## Capability sets

A product states the parts of the declaration it executes as a
`HookCapabilities` set: handler kinds, `when` conditions, and `principal`.
`HookCapabilities::URL_ONLY` admits a bare `url` hook. A declaration outside the set is refused at load
time with the one shared diagnostic `hook.capability.unsupported`, naming the
part, so products carry no refusal code of their own.

## The local handler executor

The `rhai` feature enables the executor for local handlers. A product
hands each reviewed program over as a `LocalHookProgram`, admitted only when
its recorded digest covers its bytes and it speaks `registry.hook-handler/v1`,
and registers the admitted programs in a `LocalHookHandlers` set under the
package revision it runs. A delivery runs a program only when its compiled
delivery id, package revision, handler kind, and handler digest all match. The
program receives the envelope JSON as its one argument and returns the
handler message. The Rhai engine is the bare `registry-platform-script` engine
on its deterministic base, with no product helpers, so no native call reads the
clock or holds the thread past the attempt timeout.

### Terminal delivery metadata

Products call `delivery::prune_terminal_deliveries` inside their retention
transaction with their metadata cutoff. Each call prunes at most 256 deliveries,
locking state and shared events with `SKIP LOCKED`. Pending and leased rows
remain. Dead letters require completed payload expiry and erasure before their
metadata ages out. State rows are deleted before delivery metadata, and an event
is deleted only after its last delivery is gone. A failure returns the shared
`RetentionError`, whose cause is the refused bound or the server's SQLSTATE. Audit retention remains the
product's responsibility; metadata cleanup never substitutes for expiry audits.

Dead-letter metadata ages from the dead-letter transition and becomes eligible
only after payload expiry and erasure complete. Later expiry does not restart
the metadata horizon. Explicit discard likewise uses its completed terminal
transition, without waiting for the original scheduled payload deadline.

## Security model

The crate enforces:

- The identity preflight takes no advisory or row lock: an activation holds
  its own exclusive lock and verifies retained deliveries on a second
  connection, so a shared lock here could deadlock against it. A transaction
  `lock_timeout` bounds the read, and any mismatch, missing activation, or
  read failure is `DeliveryError::Unavailable` with no reason carried.
- The executor adds no authority: a program's message is a proposal the
  product applies through its own seam.

The consuming product must:

- Own `apply_proposal` and every effect it has. The crate never applies a
  proposal itself.

Capability refusals are tested once, in `capability.rs`.
