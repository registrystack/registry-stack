# registry-evidence-verifier

Portable verification core for signed Evidence Version 1 responses.

## What It Provides

- `verifier::verify_flattened_jws` and `verifier::verify_sd_jwt_vc` for strict,
  fail-closed acceptance of the two signed response formats against a
  relying-party policy.
- `verifier::EvidenceVerificationPolicy` and its declarative
  `EvidenceVerificationPolicyDocument` form, including expected subjects,
  stable concept handles, required and optional outputs, scalar and list value
  forms, list item form, cardinality and uniqueness, accepted assurance
  profile, request nonce echo, accepted assertion lifetime, and clock skew.
  Required outputs must appear. Optional outputs may be absent, but remain
  closed to their declared concept and form when present. Unknown or duplicate
  outputs always fail. The accepted lifetime and clock skew are the two policy
  bounds that would fail open, so reading a document and every conversion to a
  policy refuse a value the verification policy contract forbids: an unusable
  policy is refused as an input, never reported as a verification outcome.
- `model` wire types: the closed `Evidence` payload, its public value forms,
  the flattened JWS response, the unsigned envelope, and the JWKS document.
- `contracts::evidence_schema` and `contracts::evidence_contract_accepts`: the
  single source of the published Evidence payload schema and of the payload
  validation every verification performs.
- `holder_proof::validate_holder_proof` and
  `holder_proof::validate_holder_proof_for_confirmation`: the proof of
  possession check of the holder-bound SD-JWT VC profile (EdDSA, `kb+jwt`,
  bound to the subject, evaluation, credential profile, disclosure hash and
  claim set), checked against the holder key the credential confirms.
- `sdjwt_vc` mapping between an Evidence payload and its SD-JWT VC issuance
  input and disclosed claim set.

## Typical Use

```rust
use registry_evidence_verifier::{
    model::{Evidence, JwksDocument},
    verifier::{verify_flattened_jws, EvidenceVerificationPolicy, VerificationError},
};

/// `serialized_jws` is the stored response body, `trusted_jwks` is the key set
/// the relying party pinned out of band, and `policy` carries the complete
/// independent expectation. The call returns the accepted payload or refuses.
fn accept(
    serialized_jws: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &EvidenceVerificationPolicy,
) -> Result<Evidence, VerificationError> {
    verify_flattened_jws(serialized_jws, trusted_jwks, policy)
}
```

`verify_flattened_jws_report` and `verify_sd_jwt_vc_report` are the same checks
with cryptographic authenticity reported separately from current validity.
The strict `verify_sd_jwt_vc` and `verify_sd_jwt_vc_presentation` fetch no
status list, so they judge a status-bearing credential as unavailable under
the policy's `credentialStatus` rule; to judge its status from its list, call
the `_report` variant and pass its status reference to
`check_credential_status`.

A serialized verification policy is a complete document with `apiVersion`
and `kind` first. Prepared requests, prepared batch policies, and retained
verification contexts carry this same shape. Write a retained context's
`verificationPolicy` directly to a policy file; no envelope needs to be
added. Standalone CLI verification still requires independently pinned
expected subject bindings. Reading a policy without its envelope or with
the other verification mode's kind is refused.

Rust struct literals for `EvidenceVerificationPolicyDocument` and
`HolderBoundPresentationPolicyDocument` must supply the required typed
`api_version` and `kind` fields. `Default::default()` selects each field's
only supported value.

## Security Notes

- Verification is fail-closed: an unexpected protected header member, a
  disclosure that is not covered by the signed digests, a payload that the
  Version 1 schema rejects, or an expectation the policy states but the payload
  does not satisfy all return an error rather than a partial result.
- Every accepted input is bounded before it is decoded, so an oversized
  response cannot be turned into unbounded work or allocation.
- Trusted keys come only from the caller-supplied JWKS document. This crate
  never fetches key material and never accepts a key named by the response.
- The wire types redact their `Debug` output, so a verified payload cannot leak
  disclosed material into a log line, a panic message, or a snapshot.
- This crate verifies one stateless assertion. It holds no revocation state, no
  replay storage, and no authorization policy.

## Testing

```sh
cargo test -p registry-evidence-verifier
products/evidence/scripts/check-verifier-portability.sh
```

The second command proves the normal dependency tree still carries no async
runtime, HTTP stack, script engine, command line parser, logging framework, or
filesystem and socket syscall layer, so client tooling links none of the service
runtime.

It does not make the crate target independent. The crypto stack reaches
`aws-lc-sys`, so a build needs a C toolchain and is limited to the targets
`aws-lc-sys` supports. Native Windows, macOS, and Linux builds work; `wasm32`
and cross-compiles without a toolchain for the target do not. Two edges lead
there: `registry-platform-crypto` uses `aws-lc-rs` for RS256 key handling and
verification, and `registry-platform-sdjwt` reaches the same library through
`jsonwebtoken`.

## License

Apache-2.0.
