# Coordinate seed production and certification

A certification office prepares five drafts for staff to complete. This synthetic
example starts with production records and ends with the decision on a seed lot.
For a service that reads reports already produced elsewhere, see
[Follow a seed certification application](../seed-certification/README.md).

## Try it offline

From the Registry Stack source checkout, run

```sh
coordinatorctl check products/coordinator/examples/seed-production --explain
coordinatorctl test products/coordinator/examples/seed-production
```

Open [the procedure](procedure.bpmn) in a BPMN modeler. Follow
[the successful case](fixtures/certified-in-one-run.yaml) and compare it with
[a recorded refusal](fixtures/decided-not-certified.yaml). Both results carry
the grower, crop, inspection, lot, cleaning, germination, review and decision
references, including each revision and observation time.

| Stage | Who acts and what permits the next step |
|---|---|
| Check production records | The office checks the grower, contract farmer, land, crop, variety, handler, farm and production context for the requested season and date. |
| Inspect the field | The inspector submits the report. The office matches the production context and its revision before checking for a passing result. |
| Assign the lot | The lot officer records the assignment. The lot must reference the same context record and inspection ID, revision, result and date. Assignment may start that same day. |
| Test the seed | The laboratory submits two observation IDs together. The office checks that the cleaning and germination results each identify the right test and show acceptance. |
| Review evidence | The reviewer records a recommendation. The office checks the rule version and stops if the recommendation does not support certification. |
| Record a decision | The decision officer records the formal result. The office checks the rule version, review and decision dates, and effective date before reporting the status. |

## What happens when work stops

Conflicting production or inspection references stop processing before another
draft can be prepared. Check the returned records with the register owner.
A lookup that cannot resolve a record ends as `source-unresolved` without
disclosing why. If [the register denies access](fixtures/grower-lookup-refused.yaml),
the run stops at the lookup without a business outcome.
A rejected proposal ends the run directly. If [the register reports a withdrawn
draft](fixtures/inspection-draft-withdrawn.yaml), the run ends as `step-withdrawn`
without requesting withdrawal again.

Each submission can take up to 90 days. If the wait expires or an authorized
[operator cancels during the wait](fixtures/operator-cancels-inspection.yaml),
Coordinator requests withdrawal of that specific draft. Only a confirmed
withdrawal leads to `no-response-in-time` or `run-cancelled`. See
[the laboratory timeout](fixtures/laboratory-silent-for-90-days-withdraws.yaml).
If the result is uncertain, check the proposal with the register before taking
further action.

The entire run has 365 days. A wait starting on day 350 has only 15 days
left. At the run limit the certification office must check for any outstanding
draft. Reaching the limit supplies no withdrawal receipt.

## What a deployment requires

The [bindings](workflow.yaml) select BReg record lookups and the generated
Action contracts for starting and cancelling proposals. Each staff member
completes and submits a draft in a separate staff application. BReg enforces
who may submit, which fields they may change and whether the change applies.
Coordinator follows that proposal and reads back the resulting records. It
cannot certify a lot itself.

The loopback [runtime](runtime.yaml) illustrates the connections and access
profiles. Replace the example settings with authorized endpoints and profiles
for the participating registers before deployment. The offline fixtures use
synthetic replies and exercise no live registers or staff accounts.
