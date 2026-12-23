# Return laboratory results with an answer

A certification office asks a laboratory to test a seed lot. The laboratory
records two findings, a measurement, the date and its report number. The
`resultSchema` declares those values, and `resultRequired: true` makes them
part of the `tested` outcome.

The laboratory records what it found. The certification office decides what
the findings mean, so no outcome here approves or rejects anything. A
laboratory that cannot test the lot chooses `could-not-test` and gives the
office a reason instead of values.

Run the offline authoring checks from the repository root.

```sh
caseworkctl check products/casework/examples/laboratory-results
caseworkctl explain products/casework/examples/laboratory-results
caseworkctl test products/casework/examples/laboratory-results
```

`test` checks the synthetic seed lot, the queue and the outcomes. It does not
submit a result.
