# Try Flow with one executable

Use the `flow` CLI from this checkout. Run these commands from the directory
containing this README. Both projects work offline. You need no database,
server, credentials or other Registry Stack app to run these examples.

```sh
flow check museum-quote --deny-warnings
flow test museum-quote --trace
flow review museum-quote

flow check catalogue-check --deny-warnings
flow test catalogue-check --trace
flow review catalogue-check
```

Each suite should report five passes, zero skips and zero external calls.
For a machine-readable report, add `--format json` to `flow test`. Look in
`examples` for the routes, calls and output, and in `simulation.coverage`
for the exercised and untested outcomes.

To start from a built-in template, try this separate two-case exercise.

```sh
work=$(mktemp -d)
flow init "$work/classifier" --template classification
flow check "$work/classifier" --deny-warnings
flow test "$work/classifier" --trace
flow review "$work/classifier"
```

The template returns `pass` or `refer`. The two projects below are complete
directories you can copy and edit directly.

## Quote a museum visit

[One paid ticket](museum-quote/examples/one.json) gives the desk three
invented ages, 8, 12 and 11. The [quote process](museum-quote/processes/quote.bpmn)
calls [ticket](museum-quote/processes/ticket.bpmn) once per visitor. It
accepts up to three visitors with distinct IDs and runs up to two checks at
a time. The [admission table](museum-quote/decisions/admission.dmn) makes
visits free for children under 12. Flow counts the paid tickets and uses the
[price table](museum-quote/decisions/price.dmn) to quote five credits each.
The price is a code. No payment is taken.

| Case | Paid tickets | Ending | Public output |
| --- | ---: | --- | --- |
| empty | 0 | add_guests | `{}` |
| children | 0 | quoted | `{"price":"free"}` |
| one | 1 | quoted | `{"price":"five_credits"}` |
| two | 2 | quoted | `{"price":"ten_credits"}` |
| three | 3 | quoted | `{"price":"fifteen_credits"}` |

The desk contract only describes the input. All calculations are local.
Each case checks the route, individual rule selections, paid count and output.

## Try an external answer without a server

The [provider contract](catalogue-check/contracts/providers/partner.catalogue.json)
defines a fixed `GET /titles/{title}`. A 200 supplies `availability` at the
JSON pointer `/availability`. A 404 with the code `title-unknown` means
`absent`. Exhausting the read budget means `not-checked`. The example supplies the mapped response directly.

Copy `catalogue-check` to a scratch directory. In
[available.json](catalogue-check/examples/available.json), change only
`"availability": "ready"` to `"availability": "loaned"`. Run `flow test`
on the copy. The old expectation should fail. Compare
[borrowed.json](catalogue-check/examples/borrowed.json) to see how the
route and ending change for the same title.

[Recovered](catalogue-check/examples/recovered.json) gives two answers to
the same step. In the `events` array, the bracketed number identifies which
call receives each answer.

```json
[
  {"step":"check[1]/fetch","response":{"status":"not-checked"}},
  {"advanceSeconds":86400},
  {"step":"check[2]/fetch","response":{"status":"found","availability":"ready"}}
]
```

| Case | First answer | One simulated day later | Ending |
| --- | --- | --- | --- |
| available | found, ready | — | collect |
| borrowed | found, loaned | — | join_waitlist |
| not-found | absent | — | unknown_title |
| recovered | not-checked | found, ready | collect |
| unavailable | not-checked | not-checked | contact_library |

All five cases publish `{}`. The examples check the title sent, recipient,
purpose, route and ending. One lookup permits two transport attempts. Only
`not-checked` permits another lookup, once, after a day. That gives a maximum
of two lookups and four HTTP attempts to the same catalogue.

The ordered events exercise Flow routing. They do not simulate network
timing or a specific HTTP timeout. A live read would require a separately
approved installation and peer. These files supply no endpoint or live
response override.
