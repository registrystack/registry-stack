# Evidence source recipes

This catalog distributes reviewed source integration assets through the existing
`source-export.json` contract. Each recipe imports as an ordinary thin Source
binding, selector profile, and digest-pinned Adapter pack closure. It supplies
no assertion meaning, caller grant, connection origin, credential, installer,
or provider service.

| Recipe | Sanitized contract represented | Compatibility basis |
| --- | --- | --- |
| [DHIS2 Tracker](dhis2-tracker/README.md) | Tracker 2.43 tracked-entity collection, page 1 with two-record ambiguity detection | The pinned fields, filters, pager, and attribute shape exercised by the repository's sanitized reference adapter |
| [OpenCRVS event search](opencrvs-event-search/README.md) | OpenCRVS v2 `/events/search` result shape used by the pinned reference implementation | The pinned request body, EventIndex result, and configured parent-reference fields exercised by the repository's sanitized reference adapter |
| [Linked Tracker status](dhis2-tracker-linked/README.md) | Query one program, then check a linked entity in another | Synthetic link, two fixed scopes and an exact status allowlist |
| [Repeated event search](opencrvs-event-repeat/README.md) | Use a verified tracking ID in a second read-only POST | Regression example for nested input and final fact selection. A single search normally suffices. |

These are reusable starting points, not claims that every release or deployment
of either provider is compatible. Review the recipe README, replace its fixed
technical identifiers when your deployment differs, run the synthetic fixture
project, and perform a separate read-only compatibility check against the exact
provider deployment before relying on it.

From the unpacked catalogue, run all four recipes against their offline examples.
Use matching builds of the catalogue and Evidence tools with support for `handoff`.
The script uses `evidencectl` if available, or the Evidence component of `rstack`.
With a matching managed installation, use `rstack evidence` wherever the examples below use `evidencectl`.
It works in a temporary directory without contacting a provider or reading configured credentials.

```sh
bash ./run-fixtures.sh
```

For a standalone installation, set `EVIDENCECTL_BIN` and `EVIDENCE_BIN` to matching absolute paths if the tools are outside your `PATH`.

## Choose whose status to check

To experiment with an editable synthetic project, run these commands in
the unpacked catalogue. The first command creates a new directory and stops
if it already exists. It imports the recipe and adds the local example
question. You do not need to edit scripts or copy checksums.

```sh
bash ./run-fixtures.sh --prepare dhis2-tracker-linked ./try-linked
evidencectl check ./try-linked --target ./try-linked/local-target.yaml --posture development
evidencectl test ./try-linked --target ./try-linked/local-target.yaml --posture development
evidencectl explain ./try-linked --target ./try-linked/local-target.yaml
```

For the first example, the original record is active and the linked record
is inactive. Check the **false** answer in the first case of
`try-linked/fixtures/linked-active-status.yaml`. Only the linked record's
status counts. For a missing connection, restore the named entry
under `connections` from the recipe's `fixture-validation/local-target.yaml`
and rerun the commands. Use that loopback target for synthetic data only.

If the requester needs the linked entity's status, preview the separate linked
recipe on a copy of your Evidence project. The two recipes answer different
questions. Never update one to the other as a routine version change.

```sh
evidencectl source diff --export ./dhis2-tracker-linked ./evidence
evidencectl source import --export ./dhis2-tracker-linked ./evidence
```

Use the connection name in the imported Source to bind the approved target.
The [local example](dhis2-tracker-linked/fixture-validation/local-target.yaml)
shows the shape. Supply your own origin, authentication, grant and assertion.
Keep credentials out of the recipe. If a connection is missing, the target
operator should add that binding and rerun the check. A successful replay
cannot confirm who operates a target.

Review the exact fields sent on both requests, the identifier namespace,
the permitted relationship and the status codes. A changed script needs
new review. Only use a linked source when the same authorization covers
both reads, their recipients and the answer. If an additional permission
check is required between requests, stop.

## Import and maintain a source

To import DHIS2 Tracker into an existing project at `./evidence`, run the first command below.
With standalone tools, replace `rstack evidence` with `evidencectl`.
For OpenCRVS use `./opencrvs-event-search` as the export directory.

```sh
rstack evidence source import --export ./dhis2-tracker ./evidence
```

To review a replacement export in `./dhis2-tracker-next`, compare it with the installed copy.

```sh
rstack evidence source diff --export ./dhis2-tracker-next ./evidence
```

Apply the replacement only after reviewing the differences.

```sh
rstack evidence source update --export ./dhis2-tracker-next ./evidence
```

To manage the imported files yourself, detach the source from the export.

```sh
rstack evidence source detach dhis2-tracker ./evidence
```

The manifest inventories the Source, selector profile, pack document, and every
artifact in the pack's checked closure by exact SHA-256 checksum. A checksum
mismatch or pack-pin mismatch is refused before authored files change. The sibling
`fixture-validation/` project is deliberately outside the export: it contributes
synthetic assertion semantics, target bindings, grants, and evaluator fixtures
only for local validation.

The catalog and its downloadable contents are licensed under the Apache
License 2.0 in [`LICENSE`](LICENSE).
