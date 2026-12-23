# registry-compact

Serve several Registry Stack products from one process.
The products give up their isolation from each other, and you run and update one program.
Production posture is the default, and every product keeps its own checks.

From v0.61.0, numbered releases include the program for Linux amd64.
With `rstack` from such a release, add it with `rstack install compact`.
The operator page explains how to [get, verify and start it](../../docs/site/src/content/docs/operate/one-process.mdx#get-the-program) and [what was not tested](../../docs/site/src/content/docs/operate/one-process.mdx#what-was-not-tested).

You can also build it from the repository root:

```bash
cargo build --locked --release -p registry-compact
```

Check a prepared service without starting it, then start it:

```bash
registry-compact --inspect /path/to/service.yaml
registry-compact /path/to/service.yaml
```

- [Decide, start, watch and stop](../../docs/site/src/content/docs/operate/one-process.mdx)
- [Accepted security risks](../../docs/site/src/content/docs/security/index.mdx#running-several-products-in-one-process)
- [Production Compose example](../../deploy/examples/business-registration/reviewed-notice/README.md#run-the-four-products-in-one-process)
- [Comparison and qualification harness](../../prototypes/compact/README.md)

## Source

| File | Holds |
| --- | --- |
| `src/main.rs` | Arguments, placement checks and the `--inspect` report |
| `src/packages.rs` | Each product's own loader, and the match between package and project |
| `src/instance.rs` | One shared product on its own thread and Tokio runtime |
| `src/process.rs` | Supporting services in processes of their own |
| `src/supervisor.rs` | Restarts, failures and the stop |
| `src/refusal.rs` | The text a product's own server prints when it refuses to start |
