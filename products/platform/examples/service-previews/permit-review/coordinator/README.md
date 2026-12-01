# Permit review workflow

The Coordinator project for the [permit review preview](../README.md).

`generated/permits.contract.json` is the BReg-generated Action export for
[the permit register](../project/registry.yaml). From the repository root,
regenerate it into a new directory and copy the export over the committed file:

```sh
bregctl generate actions products/platform/examples/service-previews/permit-review/project --output /tmp/permits-actions
cp /tmp/permits-actions/generated/action-contracts.json \
  products/platform/examples/service-previews/permit-review/coordinator/generated/permits.contract.json
```

The runtime template names HTTPS reference endpoints and secret references.
Under `rstack dev`, the bindings in `dev.yaml` replace the review and permits
connections, and the preview function host replaces the digester's and the
assessor's.

The run input is only the application ID. Every later step uses the
Coordinator's own read of the application, and the decision Actions guard the
read content, as [the preview README](../README.md#what-the-applicant-controls)
explains.
