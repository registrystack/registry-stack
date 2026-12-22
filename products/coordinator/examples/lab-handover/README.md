# Hand over laboratory findings for a seed lot

A certification office needs both cleaning and germination results before an
officer can review an application. In this synthetic procedure, the assignment
service identifies the application category, lot, assignment and visit.
The caller supplies only the application and revision.

| Application | Laboratory | Cleaning and germination codes | Wait limit |
| --- | --- | --- | --- |
| Original | National | `passed`, `failed` | 3 days |
| Renewal | District | `P`, `F` | 2 days |

Both branches use the same local [seed-lab release](packs/example-seed-network/seed-lab/1.0.0/pack.yaml)
as [seed certification](../seed-certification/README.md). Compare the two
`check-report` placements in `workflow.yaml`, the timers in `procedure.bpmn` and
the provider codes in `functions.rhai`. Each laboratory receives only the
application, revision, report kind and lot. A recorded report must independently
identify the current assignment and visit. A report from an earlier visit
cannot establish a result even if the lot and assignment are unchanged.
Pending and withheld reports may omit the references. If supplied, they must
agree with the assignment service.

## Try it offline

From the source checkout, run

```sh
coordinatorctl check products/coordinator/examples/lab-handover --explain
coordinatorctl test products/coordinator/examples/lab-handover
```

In `unassigned`, the assignment service confirms that the application has no
lot. The certification office must obtain the assignment. In
`assignment-read-refused`, the service rejects the credential and the run
stops without a finding. Neither case contacts a laboratory.

Compare the paths for `national` and `district`. Only two passing tests make
`passed-tests` available on the `satisfactory` exit. A failed test leads to
`adverse`, a release refusal to `withheld`, and a pending final read to
`expired`. A complete result on the final read still counts. An unavailable
source cannot establish expiry. Each named outcome sends follow-up work to the
certification office. The procedure never orders a test or issues a certificate.

The fixtures use synthetic observations and a virtual clock. In `district`,
the first laboratory response settles the check immediately. In
`district-expired`, the first read returns pending. The second response
at `finalReadAt` confirms the report is still pending two days later.

The loopback connections in `runtime.yaml` illustrate separate source
contracts. A live service must protect each read, keep selectors out of logs
and return the assignment and visit references recorded with the tests.
