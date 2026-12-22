# Find the next step for a school journey

A district needs to know which applications are ready for a seat review. Compare
the `served` and `conditional` fixtures for the same application. On revision 3 the
family chose R4 at S2 under plan 7. The authority serves that stop, so Placements
can review seat availability. On revision 4 the family chose R9. The stop and plan
are unchanged, but the authority reports conditions on R9. Accessibility checks
those conditions before a seat review. Neither outcome allocates a seat.

From the source checkout, run the synthetic examples offline.

```sh
coordinatorctl check products/coordinator/examples/school-transport --explain
coordinatorctl test products/coordinator/examples/school-transport
```

Follow the routes in `procedure.bpmn` and the data bindings in `workflow.yaml`.
The fixtures supply replies for both services without contacting either one.
The conditional example starts with a synthetic **Application submitted** event
at revision 3. The example checks that only the application reference enters
the procedure. The district then returns the current selection at revision 4.
The example's `expect.reads` checks each logical GET in order, including
the connection, path and exact query. Retries and polls of the same request
do not add a visit. In an ordinary workflow fixture, omit this list to
leave the reads unchecked or supply `[]` to expect none. The other examples
supply the input directly. A live start also requires an authenticated sender.

| Source response | Who follows up |
|---|---|
| Selection incomplete | Transport asks the family to complete its selection. The authority receives no request. |
| Served | Placements reviews seat availability. |
| Conditional | Accessibility checks the conditions for the selected journey. |
| Unserved | Transport arranges a different journey with the family. |
| Publication withheld | Transport checks publication with the source owner. Service availability remains unknown. |
| Still pending at the one-day limit | Transport checks the outstanding assessment. |

The work lists identify the next responsibility. Coordinator sends no notice
and creates no seat reservation. The overall limit is five days from admission.
If that limit is reached, Transport checks the outstanding journey assessment.

## What each service receives

The private district register receives only the application reference. It returns
that reference, the current revision and either an incomplete selection or one
journey. The authority receives only `route`, `stop` and `planRevision` from that
journey. The application reference, district revision, pupil and school stay
out of the public lookup.

Each run follows the selection the district returned for that run. Start a fresh
run for a changed application. The example assumes the authority publishes one
assessment per route, stop and plan revision. The first response under
`waits.await-assessment.responses` is the authority's answer to the first
public read. In `served`, that answer settles the check immediately. In
`conditional`, the authority first reports pending, so Coordinator repeats the
same query six hours later. Every response must identify the same journey,
including a reply withholding publication. A mismatched result, an unknown
state or a failed read cannot establish whether a stop is served.
The `unavailable` fixture leaves the read retryable without a business outcome.

The URLs and service contracts are illustrative. Before using real data, bind
the district reader to an authorized identity, keep private references out of
access logs and confirm who monitors each work list. Offline checks cannot establish those
deployment controls or verify that staff acted.
