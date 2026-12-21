# Document Store Node.js binding

This private native component supplies the Document Store API for
`@registrystack/client-node`. It delegates each operation to
`registry-documents-client`. A client holds the deployment configuration.
Pass the current caller's bearer token to each protected operation.
The probes `health()` and `ready()` need no token. Responses from peers
marked as development are refused unless you set `refuseDevelopmentPeer`
to `false`.

Reserve with a caller-chosen idempotency key, the exact byte length,
media type and expected SHA-256 digest. Pass the returned reservation and
a `Uint8Array` or `Buffer` to `uploadContent`. Uploading takes a snapshot
of the supplied bytes. Verification may still be pending after upload.

A holder can list documents and read the actions available on each one.
A grant names one recipient and one version. Use a separate key when
issuing it. A recipient can list received grants and request a download
using the document ID, version ID and the expected digest for that exact
version. A grant alone does not contain the digest. The client releases
bytes as a `Buffer` only after checking the digest. The default download
limit is 16 MiB and the maximum is 64 MiB.

Each call makes at most one HTTP request. Pass a page's `nextCursor` as
`cursor` to request another page. A `DocumentsClientError` with
`outcomeUnknown` means the operation may have taken effect. Recover a
reservation, grant issuance or operator action with the original key
and request. After an uncertain upload or revocation, read the document
or grant list to check the result.
