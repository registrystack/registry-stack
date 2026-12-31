# Registry Notifications Python binding

This internal PyO3 binding is not published separately. Beginning with Registry
Stack v0.38.0, its namespace and native extension ship inside the public
`registry-stack-client` wheel. Built on its own, it is used like this:

```python
import registry_notifications_client as notifications

client = notifications.NotificationsClient("https://notifications.example.invalid/")
receipt = client.submit(
    token,
    "reminder-2026-09-25-0001",
    {
        "senderProfile": "reminders-sms",
        "to": {"phone": "+15550100"},
        "template": {"id": "appointment-reminder", "version": "1"},
        "locale": "en",
        "data": {"time": "10:00"},
    },
)
view = client.message(token, receipt["value"]["id"])
cancelled = client.cancel(token, receipt["value"]["id"])
preview = client.preview(
    token,
    "appointment-reminder",
    "1",
    {"locale": "en", "data": {"time": "10:00"}},
)
```

The client keeps service configuration, but never a bearer token. Supply it
explicitly on each call; `health` and `ready` take none. A submission requires
the idempotency key chosen by the caller, 1 to 256 visible ASCII characters;
the binding refuses any other key before a request is sent, never invents or
replaces a key, and never resends a cancellation. A message
identifier, template identifier, or version outside the runtime's grammar is
refused before a request is sent. Results use the canonical Rust
client's camel-case wire DTOs inside a
`{"kind": "complete", "value": ..., "trace_id": ...}` envelope.

`NotificationsClientError` preserves the problem code, its pinned title and
detail, the status, and trace context, so a caller handles a reused or
expired idempotency key, a cancellation that lost the race to dispatch, and a
template refusal explicitly. A submission over its access profile's request
rate, daily limit or daily limit for one address answers `rate-limit.exceeded`,
`quota.exceeded` or `recipient-quota.exceeded` with status 429, and
`retry_after_seconds` carries the wait the runtime asked for, at most one day;
it is `None` on every other failure. The client never waits on a 429 or retries
it. Send `"fixedRecipient": True` when `to` stands in your own configuration,
such as the mailbox of an office: the limit for one address does not count that
message. Leave it out for the address of a person.

A submission whose outcome is unknown (a timeout or broken exchange after it
was sent, an unusable answer, or a 5xx) is resent identically under the same
key up to `maximum_mutation_retries` times: 0 to 2, default 2, and 0 sends it
once. When the returned `NotificationsClientError` still reports
`outcome_unknown`, the submission may have been accepted: recover by sending it
again under the same key, because a new key could send the message twice.
`outcome_unknown` is false for a configuration or request defect, a connection
never established, and every 4xx refusal. It is false for
`410 idempotency.expired` too, but there an earlier submission under the key
was accepted and its message may have been sent: reconcile that submission
before choosing a new key.

This crate is private and does not publish a standalone Python distribution.

`message_receipt` observes a retained original success using the original request and
caller-chosen key with a current token. It makes one receipt request, never
replays the mutation and never retries. `receipt.unresolved` leaves the
original effect unknown; a missing or expired receipt does not prove absence.
The error's `outcome_unknown` describes this read, not the original effect.

The client accepts development-marked responses by default. Set `refuse_development_peer=True` when constructing the client to reject them.
