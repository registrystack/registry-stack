# Start a school transport procedure

Use this project when an implementer has prepared the district and transport
authority services and you want to decide how to use them. The diagram starts
and ends at **Ready for design**. It cannot allocate a seat, contact either
service or determine how to handle a journey. Keep this design copy separate
from the [completed procedure](../../examples/school-transport/README.md).

## Check the starting point

From the source checkout, run the checker with a Coordinator build that supports
activity bindings.

```sh
coordinatorctl check products/coordinator/starters/school-transport-start --explain --deny-warnings
```

The two read contracts and the response checks are already defined. Only
`ready` is reachable. There are no synthetic replies to run yet.

## Assemble the two activities

Work on a copy. Use the completed example as the prepared source. Take its
`workflow.yaml` and `procedure.bpmn` together, then include its seven
`fixtures/*.yaml` examples. Keep this project's application contract,
work lists, five-day limit and `functions.rhai`. The two projects share
these settings and the same service definitions. No runtime file is needed
for offline checks.

1. Start with **Read the selected journey**. An incomplete selection goes
   back to Transport. Only a selection on this application supplies a journey.
2. On **Selected**, add **Check the published stop assessment**. Confirm
   that only the route, stop and plan revision go to the authority.
3. Compare the served and conditional examples. Check that the second
   journey needs Accessibility before a seat review. Review the destination
   for each other result and who follows up after a day without a publication.
4. Run `coordinatorctl check <copy> --explain --deny-warnings` and
   `coordinatorctl test <copy>`. Reopen the saved files and compare the
   routes and outcomes with the [completed example](../../examples/school-transport/README.md).

Use a fresh application for each changed selection. A previous assessment for
a different journey cannot establish the new result.
