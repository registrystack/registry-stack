# Registry Docs agent guidance

This is an Astro and Starlight documentation site. Use `npm`; the current site
is English-only (`locale: en`).

## Writing and evidence

Start with the [writing guide](docs/style-guide.md) and the route a reader
would take from the sidebar or a search result. Read the next step too.
Find the task in an existing guide, shipped example, client or command help
before adding text. Prefer a link at the point of need. A new page needs a
distinct task that has no good home. When combining pages, remove repetition
and keep the decisions, consequences and recovery steps a reader needs.

Write the common path first. Keep application examples in the native client
for each language. Read one tab from start to finish with the others closed.
Follow the same project into the next task. Keep setup that only the test
runner needs out of the instructions. If a test forces awkward wording, check
the underlying behaviour instead.

Review the writing separately from the technical checks. Read for clarity
before looking at test results. Name the place a reader would hesitate and
what would help. Never change a human review date based on an automated check.

Anchor product-behavior claims in code, tests, fixtures, OpenAPI, or standards.
Mark missing evidence with a `TODO[evidence]` MDX comment and propose a weaker
claim rather than asserting unsupported behavior. Run `npm run check:evidence-anchors`
when claims or cited source paths change. The [anchor reference](docs/evidence-anchors.md)
explains syntax, resolution, and checker limits; [evidence link policy](docs/evidence-link-policy.md)
covers the contract and standards registers.

Show command output only when it was run and observed. Procedures need observable
success, failure recovery, and warnings at actions that lose data, expose secrets,
or cannot be undone. Use synthetic examples without real records, tokens, or
production hostnames. Follow the repository's `SECURITY.md` for suspected vulnerabilities.

## Generated content and assets

- Change reference data in `src/data/*.yaml`, then run `npm run generate`.
- `scripts/check-draft-links.mjs` is not a standalone check. Run
  `npm run generate` first so its draft-page links can resolve synced product
  pages and generated example assets.
- The generated CLI reference renders the committed command catalog
  `crates/registry-cli-docs/catalog.json`, which omits the workspace version.
  A command, help, default, environment, or constraint change fails the
  `registry-cli-docs` snapshot test until
  `cargo run --locked -p registry-cli-docs -- --write` regenerates the catalog;
  review that diff as the reference change. `src/data/cli-reference.yaml` holds
  publication status, review date, and binary availability metadata; set the
  date when you review a catalog diff, and leave it alone for a version-only
  bump. Optional `unreviewed_binaries` keeps new binary trees draft and out of
  the published index until a human reviews them. Optional
  `source_build_only_binaries` marks binaries that have no numbered-release
  asset or installer path. Unknown or duplicate names are refused.
  Setting the record back to `draft` hides every CLI page from the site; do
  that only deliberately.
- For `src/content/docs/products/**`, edit the owning source and metadata listed
  in `src/data/repo-docs.yaml`. The sync script generates the site copies.
- `src/content/docs/reference/cli/**`, `src/data/generated/**`, and fetched
  `openapi/*.openapi.json` are generated. Change their source or generator.
  Identify configuration and API sources through `package.json`, `astro.config.mjs`,
  and the generator before editing.
- `/llms.txt` lists the pages by their frontmatter and must stay below 100,000
  characters, because web tools cut it there. `check:llms:built` measures it.
  Near the limit, shorten descriptions or give a long section its own part.
- Keep SVG illustrations in `public/images/` with `<title>`, `<desc>` and
  `role="img"`. Explain essential labels in the surrounding text.

## Verification

When retiring a page, update incoming links, navigation, tutorial dependencies and
CI inputs. Redirect its URL and Markdown equivalent to the surviving task. Test
the route from the reader’s starting point, including any project they carry forward.

Run the checks that cover the change, then `npm test` and `npm run check`.
Inspect the applicable tutorial runner before claiming execution coverage.
A dry run checks extraction or classification. It does not run the examples.
For publication and immutable archive behavior, follow [README.md](README.md).
