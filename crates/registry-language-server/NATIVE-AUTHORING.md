# Read the declared access of a public function

Use `registry-language-server --native-authoring` for a single offline JSON query.
The host selects one service and a trusted local BReg checker. The reader takes no
credentials, executes no project code and makes no changes to the project. It
has no write operation. Standard LSP and `--workspace-analysis` keep their
existing protocols.

## Try it from a local agent

Build with `cargo build --locked -p registry-language-server`. Put the resulting
binary on the host's path and set `RSTACK_BREGCTL_BIN` to the absolute path of a
verified, compatible `bregctl` outside the selected workspace. Use a pinned
installation controlled by the host. Keep the root, service and environment fixed
when exposing this operation to a client. Give the local agent only the disk
adapter. The agent selects a function by native ID.

Run the following from the repository root with the public test project.

```sh
registry-language-server --native-authoring <<'JSON'
{"apiVersion":"id.registrystack.org/formats/platform/native-authoring/v1alpha1","operation":"capabilities"}
JSON
registry-language-server --native-authoring \
  --workspace-root "$(pwd -P)/crates/registry-language-server/tests/fixtures/collection" \
  --service services/catalogue/service.yaml <<'JSON'
{"apiVersion":"id.registrystack.org/formats/platform/native-authoring/v1alpha1","operation":"functionAccess","functionId":"find-item"}
JSON
```

Discovery identifies the build, operations, supported formats, language roles,
input modes and compatible checker versions. `checkerConfigured` reports only
the presence of an absolute tool path. A successful function query supplies
the checked provider identity. If there is no compatible checker, select a
verified version listed by discovery and repeat the query. The host must
verify the installed binary before selecting it.

For the example, the public caller reaches `catalogue-reader` and the
`published` profile in `holdings`. The list can return `caption` and
filter by `accession` with at least five characters. Only exhibited items
are in scope. The entry is an empty module. No search implementation or
runtime permission has been demonstrated. Changing the allowed public
filters requires a separate decision by the access owner.

## Inputs and identity

The [JSON schema](native-authoring.schema.json) defines the request and response
under `$defs`. Each invocation reads one request from stdin and writes one JSON
reply to stdout. Both use
`id.registrystack.org/formats/platform/native-authoring/v1alpha1`.

* **Disk** takes an absolute, canonical workspace root and a relative
  `service.yaml` path. Read only the selected service, the compiled entry and
  the linked register. Reject escaping paths and inadmissible files. The
  reader rechecks the inputs before replying. The result has basis `saved`.
* **Capture** uses `--native-authoring --capture --service RELATIVE/service.yaml`.
  A trusted host supplies `basis` (`saved`, `editing` or `review`) and `files`
  in the request. For each admitted file send its workspace-relative `path`,
  lowercase unprefixed hexadecimal `sha256` and standard padded `bytesBase64`
  for the exact bytes. Omit withheld files. The reader never fills omissions
  from disk. Bind authorisation to the active selection and discard a reply
  when the selection, basis, revision or permissions change.
* Use slash-separated paths without hidden components, traversal, drive
  letters, build output, dependencies or secrets. The host enforces project
  scope and file visibility. A request is limited to 12 MiB. Each file is
  limited to 1 MiB and a capture to 32 files totalling at most 8 MiB.
* Supply the last returned `revision` as `expectedRevision` to require the
  identical selection and input bytes. The token binds the API version,
  relative path, function and three input fingerprints, including absence.
  Provider revision is the owner's compiled register identity. Neither token
  confers authority. Compare the basis and selected project separately.

The service compiler supplies the identity and role. The checker receives
an isolated temporary copy of the admitted register bytes. The service
owner checks the selected profiles, dedicated service client and any
required explicit public browse decision. No request can supply grants,
compiler results or a tool path. The register locations use the existing
product index for each required filter and verify its definition within
the bound record type. Ranges are zero-based UTF-16 with an exclusive end.
Role ranges refer to `service`. Filter ranges and definitions refer to
`project.path`. The product alias can differ from `project.id`.

## Reading the result

The scope is `public-service-breg-list`. It covers a public function with
an explicit service role, a single BReg product and a single-file native
v1 register. It projects up to 32 selected profiles and list grants, 128
required field references in total, and up to 128 readable and filterable
fields per grant. Rows must be unrestricted or bounded by at most 32
boolean equalities. Unsupported cases withhold the projection.

* `grants` holds the checked list declarations. Keep `readableFields`,
  `filterableFields`, `requiredFilters` and `rowBoundaries` distinct.
  A returned field alone supplies no authority to use that field as a filter.
  A null projection means the check did not establish the grant. Do not infer
  denial, an empty grant or unrestricted access from missing evidence.
* `handler.state` is `empty` for whitespace or an empty export marker,
  `missing` for an absent disk entry, `unavailable` for a withheld or
  unreadable entry and `unexamined` for other source text. Other source
  requires review. No source is executed or returned.
* Exit 0 covers discovery, `complete` and `partial`. Inspect `gaps` even on
  success. Completion concerns only the declared scope and source marker.
  The tool never evaluates a real caller's access, response or behaviour.
  A nonzero exit with coverage `unavailable` provides a bounded error code
  and no facts. On `stale-input`, discard the answer and obtain a fresh
  authorised snapshot. On a refused or incompatible check, verify the native
  inputs and tool selection before retrying. Never relax access as a remedy.

Exercise the disk reader and capture adapter against a verified owner binary
with `cargo test --locked -p registry-language-server --test native_authoring -- --include-ignored`.
