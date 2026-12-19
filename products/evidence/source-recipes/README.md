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

These are reusable starting points, not claims that every release or deployment
of either provider is compatible. Review the recipe README, replace its fixed
technical identifiers when your deployment differs, run the synthetic fixture
project, and perform a separate read-only compatibility check against the exact
provider deployment before relying on it.

From the unpacked catalogue, run both recipes against their offline examples.
The script uses `evidencectl` if available, or the Evidence component of `rstack`.
It works in a temporary directory without contacting a provider or reading configured credentials.

```sh
bash ./run-fixtures.sh
```

For a standalone installation, set `EVIDENCECTL_BIN` and `EVIDENCE_BIN` to matching absolute paths if the tools are outside your `PATH`.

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
