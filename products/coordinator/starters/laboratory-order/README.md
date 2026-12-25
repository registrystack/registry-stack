# Order a laboratory test and follow its report

A field office reports that a sample is ready. The procedure orders a test from
an installed laboratory service, then checks the report for that order. The
names and values are synthetic. This directory does not include a laboratory
service. The [laboratory receiver example](../../examples/laboratory-order/README.md)
has one you can run. An operator has to connect a service before the procedure
can run live.

| Activity | What it sends | What a result proves |
| --- | --- | --- |
| Order the laboratory test | `application`, `revision`, `assignment`, `lot` and `visit` from the event | The laboratory accepted this order |
| Check the laboratory report | The receipt and the same five fields | The report belongs to this order and sample |

An accepted order is not a finished test. Only the report check can lead to
**Laboratory requirements met** or **not met**.

## Try it

Use a fresh writable copy of this directory, `jq` and a build of
`coordinatorctl` with the experimental `author` command. Run the commands in
the copy. Review the route in [choices.json](choices.json) and the predictions
in [examples.json](examples.json).

```sh
coordinatorctl --format json author . --plan > plan.json
mkdir draft &&
  jq -ej '.files["workflow.yaml"]' plan.json > draft/workflow.yaml &&
  jq -ej '.files["procedure.bpmn"]' plan.json > draft/procedure.bpmn
coordinatorctl --format json author . --promote > checked.json
jq '.examples' checked.json
```

Look for six passing examples. They cover each combination of findings, a report
that does not arrive in fourteen days and a refused order.

## What the laboratory service must do

The [service](packs/laboratory/service.yaml) declares the order under `function`
with `type: order`:

- `request` lists the fields to send. Each comes from an input of the activity.
- `receipt` names the information that later activities can use. It holds only
  `receiptId`.
- `refusals` lists the codes that lead to the `refused` result.
- `approval` says whether an office has to decide before the order. This laboratory
  tests every sample, so it is `not-required`. For an order that needs an approval,
  name the decision instead: `{decision: <activity>, onDecision: approved}`.

To accept, the service returns status 200 with a UUID in `receiptId` and every
request field unchanged. To refuse, it returns a 4xx status with a listed `code`
and `outcomeUnknown: false`. Coordinator holds the run after any other reply,
because the order may exist. An operator can then repeat the same request with
the same `Idempotency-Key`. The service must return the original receipt for a
repeated key and must not create a second order.

Each use of the activity, and each run, has its own key. If two orders for one
sample are not allowed, the service has to refuse the second.

The report must return the receipt and all five fields as the laboratory stored
them. Coordinator holds the run if one differs, even while the report is pending.

Use `type: after-disposition` instead when a call must follow a reviewed register
change. Its `after` names the activity that records that change.
The [reviewed copy exercise](../reviewed-copy/README.md) shows that form. A service
that records a disposition for a role cannot also send that role in an order.
