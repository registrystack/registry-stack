# A laboratory that takes orders from a Coordinator procedure

This is the laboratory's side of the
[laboratory order starter](../../starters/laboratory-order/packs/laboratory/service.yaml).
It has two parts:

- [`laboratory/`](laboratory/registry.yaml), the laboratory's own Base Registry
  Engine (BReg) project. It holds orders and reports.
- [`facade.mjs`](facade.mjs), a small service with no dependencies beyond
  Node.js. It gives the procedure an order route and a report route over that
  register.

## What each side keeps

The `accept-order` Action creates the order and its pending report in one
transaction, and BReg keeps the receipt under the caller's `Idempotency-Key`.
The register keeps the application's revision as `applicationRevision`, because
BReg reserves `revision`.
The facade stores nothing. If a reply is lost, Coordinator repeats the same
order with its original key and BReg returns the original receipt.

The register holds one order for each application, revision, assignment, lot and
visit. Another order for the same work under a new key is refused with
`order-refused`.

BReg erases receipts after its retention period. A repeat after that stays
unconfirmed.

## The two routes

`POST /functions/accept-order` takes `application`, `revision`, `assignment`,
`lot` and `visit` and an `Idempotency-Key`. It answers with `receiptId`, the
identifier of the report, and the five fields read back from the stored order.
It accepts only when that report belongs to that order. Its error log carries
fixed lines, never a request, a record or an error message.
Only a final refusal by the register is a refusal. Anything unconfirmed answers
502 with `Registry-Function-Outcome: unknown`.

`GET /reports` takes `receiptId` and the five fields. Its answer comes from the
stored order and report. `state` is `pending` or `recorded`, and a recorded
report carries `cleaning` and `germination`. A query or a report that does not
match the order answers 409. The run is then held in `attention` with no result.
Retrying it reads the report again and never sends the order again.

The laboratory's own system records findings with the `record-findings` Action
under the `laboratory-bench` profile.

## Run the facade

It listens on 127.0.0.1 only. Put your own TLS termination in front of it.

| Variable | Value |
| --- | --- |
| `LAB_REGISTER_URL` | Origin of the laboratory's BReg |
| `LAB_REGISTER_TOKEN_FILE` | Access token for the `order-client` profile, read on each call. Your identity tooling keeps it current |
| `LAB_FUNCTION_KEY_FILE` | The key Coordinator sends to the order route (`hostKeyRef`) |
| `LAB_JWKS_FILE` | Public ES256 keys of your issuer |
| `LAB_ISSUER`, `LAB_AUDIENCE` | Required `iss` and `aud` of a report read |
| `LAB_REPORT_CLIENT` | The one `client_id` that may read reports, with scope `laboratory:reports` |
| `LAB_PORT` | Loopback port, 8120 when absent |

## Checks

`products/coordinator/scripts/test_laboratory_facade.py` covers the facade's
refusals, unknown outcomes, credentials and report matching against a stand-in
register. `order_receiver_native` composes the starter, the facade and a built
`breg`, and drops one order reply.
