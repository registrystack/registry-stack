# Check two private reads for one household question

This synthetic Evidence project supports the
[Coordinator household example](../../../coordinator/examples/household-membership/README.md).
The request contains an established household selector and a candidate.
Only the household selector reaches the resolver. Only the checked household
ID reaches the roster endpoint. The candidate stays with Evidence for
comparison against the complete member list. A signed Boolean answers
membership at one snapshot.

The register contract returns one matching selector, its canonical household
ID, a roster reference and a snapshot identifier. For this example a valid
roster reference must equal the canonical ID. The Adapter compares them
inside the expression that supplies the second path parameter. It verifies
the returned ID, snapshot and completeness before exposing the member list
to the derivation. There is no automatic resend in this static-credential
fixture. A different source must justify its own resolution, snapshot,
completeness and retry guarantees.

From the repository root with matching binaries available, run the recorded
exchanges and compare exact final facts. The development command can create
local test keys under the ignored `.generated/` directory. Keep these
private and use them only in this synthetic fixture.

```sh
evidencectl test products/evidence/fixtures/household-membership --posture development
```

The same candidate appears in both household rosters. A stale reference to
the first household during resolution of the second must leave the roster
endpoint untouched. A wrong reply after the correct request must withhold
the answer. Only a complete, matching list can establish nonmembership.

For the separate process test, follow the
[service instructions](../../../coordinator/examples/household-membership/README.md#verify-the-service-boundary).
The test creates local keys, selects loopback ports, activates the test
authority and enrolls both subjects before starting Evidence. All identifiers
and facts in the fixture are synthetic. The production trust and enrollment
process remains outside this example.
