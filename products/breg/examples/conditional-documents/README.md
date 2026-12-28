# Ask for documents that depend on the answers

This project takes a licence application through a manual Proposal. Every
applicant sends a proof of identity, which is a passport or a national ID card.
A national ID card needs a birth certificate beside it. A foreign national also
gives a permit number and sends a residence permit.

Start the Proposal, then follow each attachment link with a `text/plain` body.
The upload to `proof-of-identity` states its document in the
`Registry-Document-Type` header, as `passport` or `national-id`. Submit answers
`422 attachment.required` for a document the answers call for, and
`422 attachment.not-allowed` for one they do not. Both name the slot in
`fieldPath`. The Submit link says the same before you call it.

The authoring check warns that `package.sourceRevision` is absent. Set it to
your source revision when preparing a production package.

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/conditional-documents
cargo run --locked -p registry-bregctl -- explain proposals products/breg/examples/conditional-documents
```

## Notify a service on submission

Bind the `submissions` destination to an authenticated URL in the runtime
settings before activating this project. To inspect the synthetic request
without sending it, run this command from the repository root.

```sh
cargo run --locked -p registry-bregctl -- hook sample products/breg/examples/conditional-documents --event notify-submitted --format json
```

Upload and edit requests leave the Proposal in draft. A successful Submit
commits one `proposal.submitted` event with the Proposal ID and submission
version. Replay the same Submit link, condition, body and idempotency key
after a lost response. Receivers verify the signed envelope and deduplicate
by source and event ID. The event carries no attachment contents.
