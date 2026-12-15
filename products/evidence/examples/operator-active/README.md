# Operator activity example

Is this operator active for facility administration? The `operator-active`
definition in [evidence.yaml](evidence.yaml) releases one Boolean. The
[derivation](functions/derive-operator.rhai) returns `true` only when the
record has both `active: true` and `status: active`.

## Run the fixtures offline

Use `evidencectl` and `evidence` from the same release. Run the command
below in a fresh, writable copy of this directory. The supplied local target
lets `evidencectl` create signing, audit and subject-binding keys on first
use. Keep `.generated/secrets/` private.

```sh
evidencectl test . --posture development
```

Look for `PASS: fixtures/operator-active.yaml (9 cases)`. The command checks
the project with `local-target.yaml` and its `dev-authority.yaml`, then runs
[the fixture](fixtures/operator-active.yaml) without contacting a register
or token issuer.

The fixture intercepts `GET /operators/operator` with `Accept: application/json`
and varies the response for the same synthetic ID. Compare `positive` with
`boundary-suspended-active-flag`. Both records have `active: true`, but the
suspended record yields `false`. A missing or ambiguous match yields
`evidence.unavailable` without running the derivation. The remaining cases
cover inactive status, a timeout, a missing fact, an attempt to disclose a
private address and a set of questions that could reveal private facts.

## Before making live requests

This example ships no live register. Supply your own `GET /operators/{operator-id}`
endpoint for the [operator-register pack](adapter-packs/operator-register/pack.yaml).
[local-target.yaml](local-target.yaml) binds the `operator-register` endpoint
under `operator-http`. Set its origin to your register and put its bearer token in
`.generated/secrets/operator-source-token`. For one match, return JSON with
`total: 1` and a `record` containing the matching `operator_id`, `active`,
`status` and `address_canary`. Use `total: 0` for no match and `total: 2` for
an ambiguous match.

Follow the [deployment handoff](../../OPERATOR-CONTRACT.md) to package the
project, install the bundle, provision runtime secrets and activate the
compiled authority. Use development posture for this local target. It needs
a reachable OIDC issuer and key set. The caller must meet
the [facility-service grant](dev-authority.yaml) for `facility-administration`
with the `evidence:request` scope and Evidence audience
`urn:example:audience:facility-app`.

A BReg source needs its own reviewed HTTP contract and credentials. Evidence
does not share its runtime, database or write authority.
