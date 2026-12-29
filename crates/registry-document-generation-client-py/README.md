# Registry Document Generation native client

This local native binding is excluded from default package assembly. HTTP behavior and
validation belong to `registry-document-generation-client`. The public facade accepts an
explicit token or a resource-bound provider and performs one render or seal
exchange. Every digest is labelled, `sha256:<hex>`. A render returns
`pdfDigest` and `dataDigest`. A seal returns the signed PDF as `pdfBase64` with the server's
digests, `packageDigest` and seal facts, once the Rust client has checked them.

Request validation runs before token acquisition. Provider failures retain the
provider's classification. Transport errors expose their shared kind and
whether an exchange may have completed. No automatic retry is added.

The client accepts development-marked responses by default. Set `refuse_development_peer=True` when constructing the client to reject them.
