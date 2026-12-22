# Return a report file with a laboratory result

This is the [laboratory results example](../laboratory-results/README.md) with
one more value: the report itself. The laboratory attaches the file to the case
it holds, and the certification office opens that exact file with the result.
Nobody else can.

`x-registry-file` in the `resultSchema` marks the property that holds the file.
It states the media types and the largest size the policy accepts. The result
carries a reference with five values: `documentId`, `versionId`, `digest`,
`mediaType` and `length`. The bytes stay in Document Store.

The files here work together.

- `casework.yaml` holds the review policy with the marked `report`.
- `runtime.example.yaml` connects Casework to Document Store in `documentStore`.
- `document-store/documents.yaml` is the Document Store project. Casework is its
  only custodian, and it issues no grants.

Document Store is Beta. In production it also needs a content verifier, a
service that you provide. Registry Stack does not ship one. Without a file to
return, use the laboratory results example, which needs neither.

Run the offline checks from the repository root.

```sh
caseworkctl check products/casework/examples/laboratory-report
caseworkctl test products/casework/examples/laboratory-report
documentsctl check products/casework/examples/laboratory-report/document-store
```

`products/casework/scripts/report-file-journey.py` runs both services with
these files, a disposable PostgreSQL and S3-compatible object storage. It
attaches, settles, restarts and opens a report.
