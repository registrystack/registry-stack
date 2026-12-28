# Return laboratory results with an answer

A certification office asks a laboratory to test a seed lot. The laboratory
records two findings, a measurement, the date and its report number. The
`resultSchema` declares those values, and `resultRequired: true` makes them
part of the `tested` outcome.

The laboratory records what it found. The certification office decides what
the findings mean, so no outcome here approves or rejects anything. A
laboratory that cannot test the lot chooses `could-not-test` and gives the
office a reason. Use findings only when the outcome is `tested`.

## Ask for a retest

The [follow-up sample](fixtures/seed-lot-retest.yaml) identifies the seed lot
and the visit that supplied the sample. Ask the laboratory “What did the
retest find for this seed lot?” The technician records
both findings, the moisture percentage, the test date and the report number
in one answer. Here the sample failed the germination test.

```json
{
  "decision": {
    "type": "answer",
    "outcome": "tested",
    "result": {
      "cleaning": "passed",
      "germination": "failed",
      "moisturePercent": 12.5,
      "testedOn": "2027-01-12",
      "reportNumber": "LAB-R2"
    }
  }
}
```

Each finding must be `passed` or `failed`. A moisture percentage outside 0 to 100
fails validation at `$.result/moisturePercent`. If the laboratory could
not perform the tests, choose a separate outcome and give the requesting
office a public explanation.

```json
{
  "decision": {
    "type": "answer",
    "outcome": "could-not-test",
    "publicReason": "The sample was too small for the two tests."
  }
}
```

## Check the examples

Run the offline authoring checks from the repository root.

```sh
caseworkctl check products/casework/examples/laboratory-results
caseworkctl explain products/casework/examples/laboratory-results
caseworkctl test products/casework/examples/laboratory-results
```

`test` checks the two sample displays, the queue and the outcomes.
The decision examples above show the request bodies for a held task.
The offline command does not submit them.
