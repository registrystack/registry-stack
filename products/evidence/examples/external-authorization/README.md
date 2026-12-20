# Withdrawing permission during an Evidence request

The synthetic civil register owns the `civil-register-eligibility` agreement.
It lets the benefits office ask for adult status for eligibility, with the
answer bound to its relying procedure. The register can withdraw permission
before admission, before either read, before a repeat attempt or before the
provider hands the signed answer to the office. A read already dispatched
can finish. A delivered copy cannot be recalled.

Run the [cases](cases.json) from the repository root. Use a temporary
directory with no symbolic links in its path. If the runtime refuses
the path, set `TMPDIR` to the directory's physical path.

```sh
cargo test --locked -p registry-evidence --lib external_authorization -- --nocapture
```

The [test](../../../../crates/registry-evidence/src/runtime_tests/external_authorization_tests.rs)
uses the Evidence router, a reviewed search then fetch route, a loopback
source gateway and an in-memory register. Each transaction has a dedicated
gateway and a single permitted request. The provider pins the agreement
owner's public key. It verifies a new signed decision for each checkpoint,
binding a fresh challenge, authenticated participant and audience, fixed
agreement and operation, requirement and purpose. Caller metadata and
catalogue entries have no authority. Evidence independently authenticates
the request, matches a complete local grant and writes its audit.

| Withdrawal                 | Attempts at the private gateway | Calls reaching the register | Signed answer to office |
| -------------------------- | ------------------------------- | --------------------------- | ----------------------- |
| Before admission           | 0                               | 0                           | No                      |
| Before search              | 1                               | 0                           | No                      |
| After search               | 2                               | 1                           | No                      |
| After a 401, before resend | 2                               | 1                           | No                      |
| After Evidence signs       | 2                               | 2                           | No                      |
| None                       | 2                               | 2                           | Yes                     |
| None, with one 401         | 3                               | 3                           | Yes                     |

Attempts exclude token requests. The real Adapter refreshes its source
credential on the first 401. The provider checks again before dispatching
the repeat search. No decision or agreement credential enters a pack.
The provider records categorical outcomes in memory. A refusal at the
gateway appears as a dependency failure in Evidence. For a withheld signed
answer, Evidence records release to the provider and the provider records
the refusal to deliver. Both controls verify the JWS and expected answer.

## Timing and limits

The owner requires a fresh decision at each checkpoint. The maximum
decision age is 250 ms, including verification. The allowed enforcement
delay is also 250 ms at local admission. If withdrawal races a signed
allow, the provider may still admit that action within this window.
Every decision issued after withdrawal must deny. The test uses a shared
monotonic clock and rejects future and stale decisions. It prints the
time from withdrawal to refusal, which includes any wait for the next
checkpoint, and the gap from the age check to each local handoff.

This test covers local admission only. Scheduling, credential refresh and
network transport can separate checks from actual delivery. Decline a
profile requiring a bound on the last byte sent, cancellation of work in
progress, or prevention of reads by the private gateway itself. A shared
gateway would need a trusted way to correlate concurrent calls. This test
provides no live connector interoperability evidence.

Keep the host unchanged for this policy. The provider controls both
register dispatch and final delivery. Evidence's
[`SourceAccessIntent`](../../../../crates/registry-evidence/src/runtime.rs)
audits acquisition. Its optional [Adapter hook](../../../../crates/registry-adapter-engine/src/evidence.rs)
for checks before credentials has no external policy attached. Credential
resolution would still leave a gap before transport. Neither can
enforce an external delivery deadline. Standalone Evidence gains no new
dependency.
