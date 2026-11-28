# Ask the applicant during licence review

The first stage offers asks without a deadline. The final stage gives the
applicant 48 hours to answer and pauses the review clock while the ask is open.
The trusted producer declares `readsAsks: true`.

Run the offline authoring checks from the repository root.

```sh
caseworkctl check products/casework/examples/applicant-asks
caseworkctl explain products/casework/examples/applicant-asks
caseworkctl test products/casework/examples/applicant-asks
```

`test` checks the synthetic submitted context, entry queue, and outcomes.
