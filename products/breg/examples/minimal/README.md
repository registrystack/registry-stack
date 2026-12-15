# Local directory

Search the same contact directory as two district officers.
With BReg installed through `rstack` and Docker running, run these commands
in this directory.

```sh
rstack dev start
rstack breg list contacts --as editor
rstack breg list contacts --as foreign-editor
```

On the first start, `dev-journeys.yaml` creates **Example contact** in `zone-a`.
The `editor` sees that contact. The `foreign-editor` works in `zone-b` and sees
no contacts. Both test callers have the same role in `dev.yaml`.
The `rowBoundaries` rule in `registry.yaml` limits each officer to their district.
`tests/journeys.yaml` also checks that knowing the contact ID gives the other
officer no access.

Leave the registry running to [change a registry with an Action](https://docs.registrystack.org/tutorials/change-a-registry-with-an-action/).
The tutorial runs two examples from `examples/scenarios.json`.
`update-contact-email` changes the email immediately. `register-contact` starts
a draft Proposal, submits it and waits for automatic application.

When you're finished, `rstack dev stop` stops the services and keeps local data.
Run `rstack dev start` to resume. Use `rstack dev start . --clean` only if you
want to delete the project's managed data and start fresh.
[Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/)
explains the run report and how to recover from a failed start.

The reserved registry identity and local source revision are examples. Set the
institution's identity and an immutable source revision before preparing a
production package. Production deployment also supplies its own PostgreSQL,
OAuth issuer, TLS, signing, and secret configuration.
