# Synthetic inspection booking

This disposable fixture runs the ordinary Adapter HTTP component and its
PostgreSQL write custody. The test harness provides loopback addresses,
synthetic authentication and a fresh schema. No runtime secrets are included.

The pack maps one reviewed creation route, receipt query and settlement
route to a single partner. Each invocation has a one-call budget. Flow owns
retries. The partner accepts the full SHA-256 key in the body and
`Idempotency-Key`. A path segment carries its 64 lowercase hex digits
because the transport refuses colons. The partner also accepts the full
key in the path for direct HTTP tests.

| Partner request | Authenticated result |
| --- | --- |
| `POST /visits` with `applicationRef` and `requestKey` | 201 with `id`, `requestKey` and SHA-256 `requestDigest` of the exact JSON bytes |
| `GET /visits/by-request/{key}` | 200 with the saved receipt or 404 with `requestKey` |
| `POST /visits/by-request/{key}/settle` with `requestDigest` and `requestKey` | 200 with the same receipt or 410 with correlated `key_retired` |

The facade returns the upstream status in `receipt.source_status`. Its
outer HTTP status describes facade processing only. In particular a 201
can wrap a source conflict and a lookup can return 200 with only a source
404. No generic asynchronous response proves acceptance or a booking.

Run `python3 partner.py` with `EXPECTED_AUTHORIZATION` set to the exact
synthetic Authorization header. It prints its numeric loopback origin.
Keep stdin open and send `counts` followed by a newline for aggregate counts.
Set `INSPECTION_LEDGER` to a new file under a private temporary directory
to test a crash and restart. Use a single process per ledger. The default
uses an in-memory database. Only receipts and a one-shot lookup fault
are saved. Request counters reset on restart and booking and retirement
counts reflect the reopened ledger.

A reference of `lost` commits before dropping the reply and missing the
first lookup. A reference of `taken` produces a correlated 409 with
`slot_taken`. Only the first dispatch may report that as unavailable.
Duplicate creation produces `duplicate_key`, which requires a lookup.
Changed bytes for a spent key produce 422. A retired key stays fenced.

The product suite is `postgres_native_binding` with feature `postgres-test`.
Its optional cross-workspace test consumes the absolute path to the
separately built Flow host library test executable in `ADAPTER_FLOW_TEST_BIN`.
