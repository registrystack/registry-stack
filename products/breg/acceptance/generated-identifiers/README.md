# Generated identifiers acceptance project

This project declares two server-generated string fields on `application`:
`number` is a sequence scoped by `jurisdiction`, and `code` is a random code.
Callers supply only `jurisdiction` and `applicant`. BReg assigns both values
when a direct create commits. The `register-application` Action reserves them
at Submit. The `issue-application` Action waits until manual Apply to issue
both values and a certificate serial, then links the two Records in an entry.
The certificate holds only a public serial. The entry linking it to the
application is internal and bound to the clerk's jurisdiction.
If any write fails, all three Records and their reservations roll back.
References and routes still use the Record's internal UUID.

Check the configuration and journeys with the repository's `bregctl`:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/acceptance/generated-identifiers
cargo run --locked -p registry-bregctl -- check products/breg/acceptance/generated-identifiers --file products/breg/acceptance/generated-identifiers/tests/journeys.yaml
```

See [Generate business identifiers](https://docs.registrystack.org/configure/breg/#generate-business-identifiers) for migration,
uniqueness, and Proposal retry behavior.
