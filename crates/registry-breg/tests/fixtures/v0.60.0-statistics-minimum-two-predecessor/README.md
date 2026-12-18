# v0.60.0 statistics predecessor with a minimum count of two

`package/` is a production package sealed by the released `bregctl` 0.60.0
(`bregctl-v0.60.0-linux-amd64`, checked against the release `SHA256SUMS`). Its
one statistical dataset declares `minimumCount: 2`, which v0.61.0 refuses in
authored input. The test
`a_v060_seal_with_a_minimum_count_of_two_still_loads_as_a_predecessor` in
`tests/postgres_statistics_http.rs` proves the seal still loads as a
predecessor and rehearses, while serving it refuses.

It was produced as an adopter would: `bregctl check --production`, then
`bregctl test` against a disposable TLS-only PostgreSQL with a static-JWKS
issuer and one bearer credential for the single journey step, then
`bregctl package --schema-fingerprint <from the test report> --test-receipt
<receipt>`. The source project is `package/source/registry.yaml` and the
journey is `package/tests/journeys.yaml`. Do not edit any file under
`package/`: every byte is bound by `SHA256SUMS` and the manifest.
