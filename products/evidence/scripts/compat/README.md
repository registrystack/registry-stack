# Opt-in wallet verifier compatibility harnesses

These harnesses are future-readiness checks, not wallet integrations and not
interoperability claims. They pin one upstream source tag and commit, then
require an operator-supplied adapter built from that exact upstream revision to
verify a stored Evidence SD-JWT VC against a pinned Evidence JWKS.

The adapter protocol is intentionally small:

```text
<adapter> --registry-stack-version
<adapter> verify --credential <file> --jwks <file>
```

The first command prints the exact expected version line shown by a failing
harness. The verify command exits zero only after the named third-party library
has parsed the complete credential, selected the supplied JWK by `kid`, and
verified the ES256 issuer signature and SD-JWT disclosures. It must not replace
that result with Registry Stack's own verifier.

Each harness verifies the original, mutates the issuer signature, and requires
the same adapter to reject the mutation. A missing adapter, an upstream tag that
does not resolve to the pinned commit, acceptance of the mutated signature, or
any third-party limitation is a failure. This is why CI does not run these
networked checks by default and why the repository makes no compatibility
claim merely because the harness exists.

Run after producing a credential and trusted JWKS with the local demo,
`products/evidence/scripts/sd-jwt-vc-demo.sh`:

```sh
EVIDENCE_WALLET_COMPAT=1 \
WALTID_SD_JWT_VERIFY=/absolute/path/to/pinned-waltid-adapter \
products/evidence/scripts/compat/waltid-sd-jwt-vc.sh \
  products/evidence/.sd-jwt-vc-demo/credential.txt \
  products/evidence/.sd-jwt-vc-demo/trusted.jwks.json

EVIDENCE_WALLET_COMPAT=1 \
INJI_SD_JWT_VERIFY=/absolute/path/to/pinned-inji-adapter \
products/evidence/scripts/compat/inji-sd-jwt-vc.sh \
  products/evidence/.sd-jwt-vc-demo/credential.txt \
  products/evidence/.sd-jwt-vc-demo/trusted.jwks.json
```

The current pins are:

- walt.id identity `v0.23.0`, commit
  `ba72e32fb5aea2affc1315dfa8471c4ea0384ef6`
- MOSIP Inji VC verifier `v1.9.0`, commit
  `cd5a1d79aa511922a787c7def797e50b2fb13c30`

Pin updates are reviewed compatibility-profile changes. Do not float a branch,
tag, Maven version, container tag, or dependency range inside an adapter.

## Inji OID4VCI delivery profile

The OID4VCI harness is separate from the stored-credential verifier harnesses
above. It checks the wallet-facing delivery protocol against a sanitized
behavior profile and ordinary Registry-side black-box tests. It stores no
captured offer, code, token, nonce, proof, credential, selector, subject
identifier, private key, or live response.

Run the ordinary check with no network or upstream checkout:

```sh
products/evidence/scripts/compat/inji-oid4vci.sh
```

The opt-in source check starts from clean clones, requires each clone to resolve
to the exact reviewed commit, and then invokes the pinned projects' focused
wallet, Kotlin, and iOS client tests:

```sh
EVIDENCE_INJI_OID4VCI=1 \
products/evidence/scripts/compat/inji-oid4vci-upstream.sh
```

The combined runner requires macOS, Git, npm, Java 17, Android SDK platform 34
with Build Tools 33.0.1, full Xcode, an available iPhone 15 simulator, and
network access. It checks those prerequisites before cloning any repository.
Any absent toolchain, clone failure, revision mismatch, dependency failure, or
upstream test failure stops the check. The test recorded on 2026-08-09 pins:

- Inji Wallet `2fa12c3285b6523db340c3dd2333454b750b40a4`
- Inji VCI Client for Kotlin
  `f1d7ee2b14e996e18bfc7c40fbf89ec31b768951`
- Inji VCI Client for Swift
  `dbe60eef9a8c7b71ba58ee81cc7d0e5a92af7c7c`

The exact pinned source tests passed on 2026-08-09 beside the sanitized
Registry-side flow; the environment and counts are recorded in
`products/evidence/fixtures/interoperability/inji-oid4vci/receipt.json`. This
is bounded interoperability evidence, not certification or a general
compatibility claim. It excludes mobile UI/device automation, authorization
code, PAR, DPoP, deferred, encrypted, status, and notification issuance,
multi-replica or persistent adapter state, and every live issuer or live user
data path.

## Credential status in walt.id and Inji

These opt-in checks use one holder-bound `dc+sd-jwt` credential issued by a
local Evidence. They check it while valid, suspend it, then revoke it. After
each change the runner waits for a newer signed list with the expected entry.
It also waits out the previous list's 60-second cache lifetime, measured
from the verifier check. A session before that deadline accepted the
credential even after the wallet saw the suspension. The runner uses
the operator commands. It does not exercise a source hook or the OID4VCI
adapter.

### Run from the repository root

Use Linux with Docker Engine (default bridge), Bash, curl, jq, OpenSSL,
Python 3, Node.js 24.2 or newer and the repository Rust toolchain. Supply
`EVIDENCE_STATUS_DATABASE_URL` through the environment for an empty disposable
PostgreSQL database on loopback with a named user, database and plaintext
transport. Allow ports 18443, 18480, 18481, 18490 and 18491. The combined
check also needs tar, unzip, sha256sum and access to GitHub, the npm registry
and Maven Central.

Build the binaries and pull both images first. The runner never pulls.
Both images are walt.id identity `v1.3.1` (source
`2fd9879b4f849400b15e86c15321d90269682621`).

```sh
cargo build --locked -p registry-evidence -p registry-evidencectl -p registry-rstack \
  --bin evidence --bin evidencectl --bin rstack
docker pull waltid/wallet-api2@sha256:3ec756cbdfb007681a31400760081ff865178aff2357e64e59d4747b092a8c9d
docker pull waltid/verifier-api2@sha256:6ebd6a0beebf019ea2e386090c409890054fe6ae4c2508e575c455a58bf52eae
export EVIDENCE_WALLET_COMPAT=1
export EVIDENCE_BIN="$PWD/target/debug/evidence"
export EVIDENCECTL_BIN="$PWD/target/debug/evidencectl"
export RSTACK_BIN="$PWD/target/debug/rstack"
products/evidence/scripts/compat/inji-status.sh
```

For walt.id alone, run `products/evidence/scripts/compat/waltid-status.sh`
in place of the last command. Use a fresh database for every run. The checks
leave synthetic data, including throwaway keys, in private temporary
directories. Use a disposable `TMPDIR`. The containers reach Evidence over
HTTPS on the Docker bridge with a test certificate authority. Only the test
services trust that authority and allow the private network.

Both runners use an empty install root for the test issuer, even if you have a
managed release selected. With `RSTACK_BIN` set as above, run
`node --test products/evidence/scripts/compat/waltid-status.test.mjs` to check
issuer startup, token dispatch and teardown offline with stand-ins for the services.

### What the checks require

- **wallet-api2** imports the credential once. Forced refresh must complete
  without errors and report `CHECKED` (0), `SUSPENDED` (2) and `INVALID` (1).
  The runner respects the wallet's 30-second refresh limit.
- **verifier-api2** receives three OpenID4VP presentations, each with a fresh
  holder proof. The issuer signature and presentation checks must pass every
  time. The `credential-status` policy allows only IETF value 0. It must
  accept the valid credential, then refuse the actual values 2 and 1.
  A skipped policy, a failed download or another refusal fails the test.
  Run `node --test products/evidence/scripts/compat/waltid-verifier.test.mjs`
  to check the verdict assertions without a network.
- **Inji Mobile v1.0.0-rc.1** (source
  `1bd8e369ed5b39f7ed9bd03f161cd76ccaf15388`) processes and stores the
  credential once. A fresh process reads the same bytes after each change.
  The wallet's Android verification path calls `verifyAndGetCredentialStatus`
  in `io.inji:vcverifier-aar:1.10.0`. It must verify the credential, warn that
  status checking is unsupported and return an empty status map each time.
  The wallet returns `isRevoked: FALSE` even after suspension and revocation.
  Revisit this expectation when upgrading. The Linux runner uses the Android
  archive's JVM classes, the wallet's TypeScript modules and file storage
  with substitutes for React Native, device encryption and the key-value
  store. It tests neither a device nor a wallet display.
