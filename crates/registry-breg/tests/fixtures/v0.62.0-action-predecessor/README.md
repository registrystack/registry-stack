# v0.62.0 predecessor with an immediate and a Proposal Action

`package/` is a production-profile package sealed by the released `bregctl`
0.62.0. Its project has one record type, one immediate Action, one Proposal
Action and one access profile. All names are fictitious.

BReg serves an untouched package of the release before, under the register
revision its clients saved. `src/package/tests/predecessor_sources.rs` holds
this release to that, and `crates/registry-bregctl/tests/provision_postgres.rs`
takes the package through `doctor`, a change of roles and the upgrade. If a
changed generated file makes the package fail to load, the code that restores
the form of the earlier release needs that change too.

Both kinds of Action are here on purpose: without the Proposal Action the
OpenAPI document would be 170 KB smaller, but no test would notice a change to
the part that describes Proposals.

## Make it again

`package/source/registry.yaml` and `package/tests/journeys.yaml` are the whole
project. The same steps give the same bytes: a second sealing, in another new
database with the same released program, matched `package/` in every file.

1. Download `bregctl-v0.62.0-linux-amd64` and `SHA256SUMS` from the v0.62.0
   release and check the program:

   ```sh
   gh release download v0.62.0 --repo registrystack/registry-stack \
     --pattern bregctl-v0.62.0-linux-amd64 --pattern SHA256SUMS
   sha256sum --check --ignore-missing SHA256SUMS
   chmod +x bregctl-v0.62.0-linux-amd64
   ```

2. Copy the two files to `project/registry.yaml` and
   `project/tests/journeys.yaml`.
3. Start an empty, disposable PostgreSQL 17 on loopback and write the URL of
   its superuser to a file only you can read.
4. Write a runtime file for that database as the BReg operator guide describes,
   with `transport: loopback-plaintext` under `database`, `principal: sub` under
   `authentication.authorityClaims`, an empty directory as `package.root`, and
   one issuer with a static JWKS document whose key you hold.
5. Sign a token with that key: the subject `synthetic-permit-officer` and the
   scope `registry:permits:write`. Bind it to the journey `empty-register`, step
   `list-permits`, in a schema-test credentials file.
6. Seal the package. All paths except `project` and `build` are absolute:

   ```sh
   ./bregctl-v0.62.0-linux-amd64 provision project --posture development \
     --runtime-config RUNTIME_FILE --admin-url-file ADMIN_URL_FILE
   ./bregctl-v0.62.0-linux-amd64 test project --posture development \
     --runtime-config RUNTIME_FILE --credentials CREDENTIALS_FILE \
     --output RECEIPT_FILE
   ./bregctl-v0.62.0-linux-amd64 package project --posture development \
     --test-receipt RECEIPT_FILE --output build
   ```

   `--posture development` admits the loopback database. The package does not
   record it.

The result is `build/package` with the digest
`sha256:3005c9f1cc684ca07b063d862f081ac72e2cee3cb876955ba218970a4ae9b284`.

Do not edit any file under `package/`: every byte is bound by `SHA256SUMS` and
the manifest.
