# Check household membership

A household office needs one fact about a confirmed submission. Evidence checks
the candidate and household together. A verified `true` leads to **Member**.
An explicit verified `false` leads to **Not a member**. The question assumes
the authority can establish both answers from complete information. No answer,
a stale answer or a missing identity leaves the check unresolved. Neither
outcome grants a benefit.

From this directory, run the offline examples with the matching Coordinator CLI.

```sh
coordinatorctl --format json check . --explain
coordinatorctl test .
coordinatorctl package . --output ../membership-package
```

Review the recipient and subject profiles in `workflow.yaml` and `runtime.yaml`.
Change the workflow's revision mapping to a literal and check again. The
checker requires the original application and revision. Restore the mapping
before packaging. Fixtures simulate an accepted finding or a failure. They
do not exercise the signer or establish a right to use an institutional source.

## Controlled integration only

The native `evidence.request-and-verify/v1` operation requires development
posture, a numeric loopback endpoint and local assurance. Production activation
is blocked. The example endpoint, revision and key identifier are synthetic.
A real deployment still needs the provider to demonstrate stable, unique
resolution, correct dependent reads and complete facts. An independent office
also needs to demonstrate the setup and recovery journey.

Run the controlled integration from the source root on Unix. The second
command requires `COORDINATOR_TEST_DATABASE_URL` for a disposable database.

```sh
cargo test --locked -p registry-coordinator --lib evidence::tests
cargo test --locked -p registry-coordinator --features postgres-test --lib evidence::tests
```

The tests use the maintained client and a synthetic HTTP signer. They
generate temporary trust and subject material. The database test uses the
same project with a temporary runtime binding and reopens the worker after
acquisition. The provider's private roster and source operations are outside
this test.

### Verify the service boundary

Two additional Unix tests exercise the Coordinator worker against a separate
Evidence service. Use a disposable PostgreSQL database as above. Both builds
must use the same Cargo target directory. The tests run only on explicit
request because they start other product binaries and need this database.

```sh
cargo build --locked -p registry-evidence -p registry-evidencectl --bin evidence --bin evidencectl
cargo test --locked -p registry-coordinator --features postgres-test --test evidence_service -- --ignored
```

The [household provider fixture](../../../evidence/fixtures/household-membership/README.md)
performs two private register reads for a single signed question. The
[standalone Evidence example](../../../evidence/examples/standalone/README.md)
uses one private read for a different question about legal parenthood.
The tests package and activate a temporary development deployment. A synthetic
enrollment office derives both expected bindings offline before service
startup. It supplies the reviewed definition revision and trust material
separately from the answer. Neither project carries personal bindings.

The tests run the worker directly with PostgreSQL and check signed positive
and negative answers, changed subjects with the same answer, incomplete
records and missing enrollment. The household test counts access attempts,
actual register requests and disclosure releases. An unexpected household
reference stops before the roster request. A mismatched reply or snapshot
prevents release. The identity issuer and private register are synthetic.
These examples cannot establish an institution's authority, the stability
of its identifiers or completeness of its live register.

### What the office supplies

The operator binds one reviewed question to a service identity, issuer,
provider, audience and exact public key. The protected `tokenRef` supplies a
bearer credential. `trustedJwksRef` supplies the separately approved public
JWKS with one ES256 key whose thumbprint is `trustedKeyId`. No key is
discovered from the service during a check.

A designated enrollment office must independently establish both stable
selector values and audience-scoped v1 subject bindings before a request.
Its `enrollmentsRef` names a protected JSON object, separate from the project.
The [integration test](../../../../crates/registry-coordinator/src/evidence_tests.rs)
builds synthetic records for this format.

| Member | Required contents |
|---|---|
| `target` | Exact normalized `baseUrl`, `issuedBy`, `providedBy`, `audience`, `trustedKeyId` and `assuranceProfile` set to `local` |
| `question` | The reviewed `operations.check-membership.evidence` object, including the definition revision and the two selector profiles |
| `records` | A list with one matching record for the admitted `runId` and `step` |
| Each record | The run and step, `submission` with `application` and `revision`, RFC 3339 `expiresAt`, and two `subjects` in the question's order |
| Each subject | `role`, the stable string `selector` for its configured field, and its independently established `binding` |

Only the two role-specific selectors, requirement, purpose, reviewed revision
and a fresh nonce enter the request body. Evidence decides whether to release
an assertion. Coordinator verifies the signed answer against both pins. The
immediate choice checks the enrollment again and rejects observations aged
60 seconds or more. The workflow may use only the Boolean in this choice.
Coordinator keeps the local receipt and verification times in protected run
state and discards the signed response.

### If the check stops

If either identity is missing, ask the enrollment office to verify this
submission and visit. A recovery operator can retry a held step that has
not dispatched. An uncertain dispatch requires inspection. Never replay the
request or use a negative finding to clear it. The operator can cancel the
run. A new acquisition requires separate authority, a new run and a matching
enrollment. Replacing the provider, editing a selector or replaying an earlier
answer cannot settle the original visit.
