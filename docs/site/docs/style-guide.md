# Registry Docs writing style guide

**Status:** current
**Last reviewed:** 2026-11-19
**Applies to:** every page under `src/content/docs/` and every contributor or agent that writes them.

Write for the task the reader wants to finish. This guide adapts GitLab's documentation style guide for Registry Stack.

If a rule here conflicts with `design-registry-docs.md`, follow the design doc for anything visual (typography, colour, components) and this guide for anything textual (voice, structure, evidence).

## Principles

1. **Documentation is the source of truth** for user-visible behaviour. If the docs and the code disagree, one of them is wrong, and the docs page must say which.
2. **Evidence before claim.** Every factual statement points to code, fixtures, tests, OpenAPI, or an upstream standard. If you cannot point, mark the claim with a TODO and demote it to a weaker claim level. Pointing binds the writer; it does not oblige the reader to read the pointer. How much of the pointer belongs in the reader's sentence is settled in "Code, commands, paths".
3. **Reader first.** State the page's goal in the first paragraph. Put the next action at the end. Everything in between earns its place.
4. **Scannable beats narrative.** Short sections, descriptive headings, parallel lists, generated tables. A user landing from search should orient in 10 seconds.
5. **Concise.** A clear sentence beats a clear paragraph. A clear paragraph beats a clear section. Concision cuts words, not the reason for a step, the consequence of a step, or the recovery from a step.
6. **Scanning is for finding. Procedures are for doing.** Principle 4 governs reference pages, landings, and anything a reader reaches from search. A reader part-way through a procedure with a terminal open is not scanning: that reader needs why the step exists, what it forecloses, and what to do when it fails, even when those cost a sentence each. Trimming a procedure until it scans well is how a page stops working.
7. **The compiled model is the only catalogue.** A table of keys, codes, fields, or rules is generated from the product's schemas or code by a script under `scripts/`, never typed. When the product cannot produce a catalogue the page needs, the page carries prose and the gap is reported to the product; a hand-typed inventory is a finding in review, because every drift the site has carried started as one.
8. **Each fact has one home.** A procedure lives on exactly one page and is linked from the others. Where the model needs explaining, say what you define, what exists at runtime, who owns the result, and how you inspect or recover it. Troubleshooting is one section keyed by diagnostic code, or nothing where the tool already prints the remedy.

### When principles conflict

The principles above pull against each other on real pages. These are the tie-breakers, each learned from a page that went the other way.

- **The reader over the harness.** When a step cannot be both readable and replayable, write it for the reader and let the harness skip that fence. A runnable page is worth having only while it costs the reader nothing; a page bent to fit a runner has stopped being documentation.
- **Generated over typed, and prose over both when nothing generates.** When the product cannot produce the catalogue a page needs, the page says what the reader needs in prose and the gap goes to the product as a finding. Typing the table to close the gap is how the gap becomes permanent.
- **The product over the page.** When a page needs a workaround to explain the product, a step the tool makes awkward or a remedy the tool should print itself, write the finding and keep the page honest about the awkwardness. Documentation that papers over the product hides the fault from the people who can fix it.
- **One home over convenience.** When a fact would help on two pages, it lives on one and the other links. A copy is a future drift, and the reader who finds the stale one has no way to know.
- **Fewer pages.** Combine repeated instructions. Split only when readers need to complete a distinct task or make a separate decision.
- **Publish or delete.** A page that cannot be published as it stands goes, with its useful lines moved to a page that can. `draft: true` is for a page days from publication, not a parking place for one nobody will finish.

## What belongs in the docs

Start with the task someone would struggle to finish if this page disappeared.
Look for an existing guide, working example, command help or generated reference that already answers it.
If the missing piece is discoverability, link to it where the reader makes the choice.
A feature release alone is no reason to add a page.

A new page earns ongoing maintenance when a distinct task or decision has no suitable home.
A demonstration can live in a runnable example. Publish a video or article only if the story warrants one.
Keep the instructions needed for safe use, including permissions, consequences and recovery, in versioned documentation.

When combining pages, keep the unique steps and checks once. Drop the rest.
A summary of every removed section leaves just as much to keep in sync.

The docs hold what a reader needs to use a product. General guidance on how to design a register, and on law or policy, does not belong here. No code can confirm it, so nobody can keep it true.

Keep a sentence when it meets one of these tests.

1. A change to code, a schema, a test, or a release could make it false.
2. It sets out a decision the product forces, with the consequence of each option and no recommended answer.
3. It states in one line what stays with the institution. That statement lives on one home page.
4. It gives the reason for a product behaviour, in the form "the product assumes X because Y", or the reason for a step the reader runs.

Everything else is advice, and it goes. Two checks find it:

- Swap the product name for another product's. If the sentence is still true, it is not about this product.
- For each imperative, ask what the reader configures or runs. If the answer is nothing, the sentence is advice.

When retiring a page, test the old link from a fresh start. A reader following it needs to reach the setup that makes the example work.

## Voice and tone

- Use second person (`you`) for actions the reader takes, and keep using it to the end. A procedure that addresses the reader in the prerequisites and then goes impersonal for nine steps has stopped talking to anyone.
- Use the project name (`Registry Evidence`, not `we`) for system behaviour.
- Use active voice. Exception: when the actor is unimportant or obvious from context.
- Institutional, calm, technical. More operating manual than marketing copy, and an operating manual is written to the operator.
- Do not manage the reader's emotions. No "don't worry", "easy", "no problem". Calm is not distance: that a step is destructive, that a mistake here cannot be undone, or that a command runs for ten minutes is information the reader needs, and withholding it is not restraint.
- Say what a thing does before what it does not. A negation closes a door the reader would otherwise walk through, so use one where a door is open. A run of sentences that all open with a negation tells the reader everything except what to do.
- Let the tool introduce a term. The reader meets a noun first in output they have seen or a response they have read; the next sentence names it in one clause and links the glossary. A term defined before the reader has seen it is a glossary paragraph, and the glossary already exists.
- Do not promise future features. If a capability is unbuilt, link to the issue or say `not yet supported`.

## Plain English

Registry Docs follows the plain-English approach of the GOV.UK technical documentation. Models to read: the GOV.UK [Notify](https://docs.notifications.service.gov.uk/), [Pay](https://docs.payments.service.gov.uk/) and [One Login](https://docs.sign-in.service.gov.uk/) technical documentation.

Six targets for every page:

1. No semicolons.
2. About one comma per sentence. Put lists of three or more items in bullets.
3. Address the reader as "you".
4. Use verbs over abstract nouns: "configure the issuer", not "perform the configuration of the issuer".
5. One idea per sentence, and no sentence over 25 words.
6. Explain or link each product name at first use.

Rules specific to the docs:

- One term per concept, taken from the glossary. Do not introduce a second name for something the glossary already names.
- Write procedure steps in the imperative, with one action each. Put the reason and the sign of failure after the action.
- Do not put multi-sentence prose in table cells.
- Use British spelling in prose. Keep the original spelling in code, identifiers, URLs, standards names, and quoted output, for example the `Authorization` header and the OAuth term "authorization server".

`npm run check:style` reports each target it can detect as a warning, and `npm run report:readability` counts them per page. Neither blocks a build.

## Page structure

- H1 is the page topic, not the brand name. Title is set in frontmatter; do not write `#` H1 in MDX.
- One lead paragraph directly under H1. No second lead.
- The lead names who the page is for wherever the page has a narrower reader than someone using this product: an adopter deploying it, an operator on call, a contributor changing it. A tutorial that opens without naming its reader is usually written for whoever wrote it. Reference and specification pages are exempt, because their reader is whoever holds the contract.
- Name the reader by addressing them, not by describing them. "If you are deciding whether to run Base Registry Engine, this is what a deployment asks of you" talks to the reader. "This page is for someone sizing up Base Registry Engine before committing a database to it" talks about the reader to a third party, usually the writer. Vale flags the second form (`RegistryDocs.MetaNarration`).
- Describe the product, not the documentation. A scope sentence ("This page covers the deployment contract") is fine. Sentences about the docs tree are not: which terms recur on later pages, which sidebar group a section corresponds to, what the next page will explain. Navigation belongs to the sidebar and the `Next` list; a sentence that would become false after a sidebar rename is narrating the site.
- Altitude follows position. A page reached from the sidebar's first group or from the homepage is read by someone who has not run anything yet. It settles one question (which product, whether it fits, what a deployment asks of you) and stops. Operating detail, capacity figures, and identifiers belong in the product's own Deploy or Operate group, where the reader arrives with a deployment in mind. A Start page longer than the tutorial it precedes is at the wrong altitude.
- Length is a budget, not a target. A Start or chooser page fits on one screen, about 600 words, the length GitHub Docs allows a quickstart. An explanation page is as long as the model it leaves behind, without a tour of its evidence. A tutorial or how-to is as long as the procedure, with every step earning its place under Principle 6. A page over budget is usually carrying another page's content.
- Increment heading levels by one. Do not skip from H2 to H4.
- Flatten headings deeper than H4. Check for duplicate material before splitting a page.
- Sentence case for all headings. `Architecture overview`, not `Architecture Overview`.
- Give each page one job. A short example or optional step can belong beside the decision it illustrates.
- Link the natural next action where the reader needs it. End when the task is complete.
- A reader meets a product noun first in the tool's output or an API response, with one sentence and a glossary link, not in a definitions section ahead of the first command.

## Frontmatter

Every page declares:

```yaml
---
title:
description:
status: draft | current | historical | deprecated
owner:
source_repos:
last_reviewed:
doc_type: tutorial | how-to | explanation | reference | decision
locale: en
standards_referenced:
---
```

- `description` is one sentence, used by search snippets and `llms.txt`.
- `source_repos` lists the repos whose state this page documents. If it lists none, the page is meta.
- `last_reviewed` is the date a human last checked the page against source. Bump it on real review, not on formatting changes.
- `standards_referenced` lists the standards this page mentions by ID, matching `src/data/standards.yaml`.

## Page-type patterns

Each page belongs to exactly one `doc_type`. The pattern is enforced by the type.

**Tutorial.** Goal, prerequisites, estimated time, ordered steps, how the reader knows each step worked, what to do when it did not and cleanup. Link to a next step if one follows naturally. The reader can finish the tutorial in one sitting. "How the reader knows it worked" is a statement about observable state, not a mandatory transcript block: a line the command prints, a file that now exists, a status code, a key the reader can list. Show a transcript only under the rules in "Code, commands, paths".

Start from the simplest project that demonstrates the outcome. Reuse a project when that saves work.
Require an earlier exercise only if the next task uses the state it created.
Test the transition with that exact state.

**How-to.** When to use it, prerequisites, ordered steps, verification, troubleshooting. Scoped to one task. Verification, output, and recovery follow the same rules as a tutorial.

**Explanation.** Context, model, boundaries, tradeoffs, related docs. No steps. No commands. The reader leaves with a mental model, not a finished artifact.

**Reference.** Contract status (`current` / `historical`), source of truth, generated-or-manual marker, version or commit, examples only where they clarify the contract. Do not write narrative.

**Decision.** Date, status, decision, context, consequences, `superseded-by` if applicable. One decision per page.

Start from what this page's reader needs to decide or do, not from a sibling page's headings. Two products do not owe each other the same six sections, and a page whose skeleton was copied from another inherits that page's reader, altitude, and blind spots along with its structure.

## Word list

Banned. Rewrite if you find these in a draft.

| Avoid                     | Why                                                  | Use instead                                          |
| ------------------------- | ---------------------------------------------------- | ---------------------------------------------------- |
| `simply`, `just`, `easy`  | Hides complexity; condescending if reader struggles  | Delete, or describe the actual step                  |
| `obviously`, `clearly`    | Same                                                 | Delete                                               |
| `should` (as a promise)   | Ambiguous between obligation and prediction          | `must`, `will`, or `is expected to` with context     |
| `e.g.`, `i.e.`            | Hard to translate; reads as filler                   | `for example`, `that is`                             |
| `etc.`                    | Hides what is left out                               | Name the items or write `among others`               |
| `since` (causal)          | Reads as time, not cause                             | `because`                                            |
| `above`, `below`          | Breaks when page reflows or on screen readers        | Link to the section by name                          |
| `here` (as link text)     | Loses meaning out of context                         | Use the linked page's title                          |
| `please`                  | Marketing tone, not docs tone                        | Delete                                               |
| em dashes, semicolons     | Project preference                                   | A period and a new sentence, or a comma, colon, or parentheses |
| typographer's quotes      | Breaks copy-paste                                    | Straight quotes                                      |
| `we`, `our`               | Hides the actor                                      | The project name, or `you`                           |
| ambiguous `it`            | Confuses non-native readers                          | Repeat the noun                                      |

Preferred terms.

| Domain                | Preferred                                            |
| --------------------- | ---------------------------------------------------- |
| Product family        | `registry stack` (lowercase) for the concept; `Registry Docs` for the site and repo |
| Formal product names  | `Base Registry Engine`, `Registry Evidence`, `Registry Discovery`, `Registry Manifest`, `Registry Platform`, `Registry Render`, and `Registry Document Store` (Title Case) |
| Short forms           | Write the formal name on the page's first use, then the short form for the rest of that page: `BReg`, introduced as `Base Registry Engine (BReg)`; `Evidence` for Registry Evidence; `Discovery` for Registry Discovery; `Render` for Registry Render; `the Document Store` for the Registry Document Store, never `the Store`. A page may keep the formal name throughout. |
| Names that never appear | `BREG`, `Breg`, `bReg`, `B-Reg`, and `EG`. `Registry Server` was renamed to Base Registry Engine and survives only in an explicit rename note. Binaries stay lowercase and monospace, and none of them is the product name. |
| Retired products      | `Registry Relay` and `Registry Notary` keep their Title Case names, but only where the same block says the product is retired |
| External adopter demo | `Solmara Lab` (Title Case); not a formal Registry Stack product |
| Repo slugs            | `registry-platform`, `registry-manifest`, `registry-evidence`, `registry-breg`, and `registry-discovery`; `solmara-lab` for the external adopter demo (monospace) |
| Legacy repo paths     | `registry_relay` and `decentralized-evidence-demo` appear only in historical pages or `rename_status` fields. Never in prose on a `current` page without explicit rename context. |
| Standards             | Use the official acronym after spelling on first use. `DCAT`, `SHACL`, `OGC API Records`, `SD-JWT VC`, `CCCEV`. Never translate. |
| Base Registry Engine nouns | Six nouns, capitalised as the product prints them: `Record type` (`recordType` in a project file), `Record`, `Action`, `Plan`, `Proposal`, and `ActionReceipt`. Retired and refused by `check:config-vocabulary` on Base Registry Engine pages: entity and entities as registry nouns, change request, change control, lifecycle action and lifecycle authority. Manifest names and other products' own vocabulary are not affected. |
| Retired configuration spellings | `check:config-vocabulary` refuses each spelling in the Retired spellings table of `products/platform/CONFIG-CONVENTIONS.md` on every page. A line may name one only as a migration note. That line names the replacement in code marks, or says renamed, removed, retired or replaced before the spelling. |

## Choosing examples

For application code, start with the maintained client for that language. Use `registry_client` in Python, `@registrystack/client-node` in Node.js and a matching Registry Stack source crate in Rust. Keep the Fetch client for browsers and edge runtimes. Let the client handle requests, authentication and verification wherever it supports the task. Show raw HTTP when the reader needs the wire format, such as when implementing an adapter, or explain the specific gap in client support.

Give readers one working path per language you offer. Use the same task and data, and try each path from a clean start. Keep longer setup in a runnable example when it would bury the application call.

Use business registrations, establishments, environmental facilities, permits, and public authorities
for general explanations and default product examples. Do not use health, social protection,
farmer registries, or civil registration and CRVS as generic examples.
Keep dedicated external-system integration documentation and historical references accurate;
do not relabel an existing integration as a different domain.

## Lists

- Ordered list for steps that must run in sequence. Unordered list for items with no order.
- All items start with a capital letter.
- Parallel structure for a list of like things: options, fields, products, sources. All items are noun phrases, or all are imperative verbs. Do not mix.
- Steps in a procedure are not a list of like things. Write each step as an imperative sentence with one action, then the reason and the failure sign after it. Beyond that, let the sentences differ in shape. Forcing every step into one frame is how a page ends up repeating an opener nobody chose.
- No period if every item is a fragment. Period on every item if any item is a complete sentence. The fragment preference does not apply to procedure steps.
- Put lists of three or more items in bullets. A short list that stays inside a sentence takes the Oxford comma: `Manifest, BReg, and Registry Evidence`.
- Do not use bold inside list items for keywords. Reserve bold for UI labels.

## Code, commands, paths

Write the commands someone would type in a terminal. Use the project directory and supported defaults.
Show the smallest action that produces a useful result, then vary one input to explain the behaviour.
Keep shell helpers, output parsing and setup for automated tests in the runner. If users must copy
addresses, IDs or credential paths between steps, check for a simpler supported command. If none
exists, describe the working route honestly and flag the product issue in review.

- Inline backticks for: file paths, env vars, route paths, schema versions, media types, command flags, identifiers, short literal values, repo slugs, HTTP status codes.
- Fenced code blocks for multi-line commands, configuration, request/response payloads, and example output. Always declare a language: ` ```sh `, ` ```yaml `, ` ```json `, ` ```http `, ` ```text `.
- One blank line above and below a fenced block.
- Use `<placeholder>` for values the reader replaces, in code blocks too: `curl https://<host>/evidence/...`.
- Do not paste real secrets, tokens, or production hostnames. Use `example.com` and the fake-token convention.
- For keyboard shortcuts, use backticks: `Ctrl+C`. Inline HTML, including `<kbd>`, fails the markdownlint gate (MD033).
- Show output only if you ran the command and read what came back. An unobserved transcript is a claim without evidence, and Principle 2 applies to it exactly as it applies to prose. If you cannot run the command, write a sentence for what happens instead: "the command prints the key ID and exits 0".
- Never invent a banner, a log line, a progress message, or a version string. If nobody has seen the software print it, it is not output.
- When real output is long, quote the lines the reader checks against and say plainly that the rest is omitted. When it varies per reader, replace the varying parts with `<placeholder>` and name what varies: timestamps, identifiers, host names, absolute paths.
- Repo paths such as `crates/registry-evidence/` and `products/evidence/` address a contributor with the repository checked out. An adopter has a terminal and a released binary. Keep repo paths out of reader-facing prose in tutorials, how-tos, and start pages: put them in an author-facing MDX comment, in a page whose reader is a contributor, or in a pinned link so a reader without a clone can still open the file.
- Paths the reader creates, edits, or passes on their own machine are not repo paths. Write those in full and say where they come from.
- The evidence anchor holds where you checked; the sentence above it holds what the product does. A sentence that names the operator contract, quotes a source file, or repeats a figure measured on a developer laptop is reading the anchor aloud. Link a contract document once, where a reader would open it, and give a number only when the reader can act on it.

### YAML examples

Use block mappings with one key per line in reader-facing YAML examples, including objects inside lists.
Do not compress fields, constraints, grants, or other objects into inline `{...}` mappings to save space, even when the source fixture uses that format.
Use two-space indentation:

```yaml
- id: unit
  type: vocabulary-code
  vocabulary: crop-mass-unit
  required: true
  classification: internal
```

Short lists of scalar values such as `operations: [get, list]` may stay inline when they are easy to scan.
Expand long lists and lists containing objects into block sequences.
Keep `{}` when an empty mapping is the intended value.
When reformatting an existing example, preserve its values and types; compare the parsed YAML before and after.
This is a documentation convention, not a request to reformat runtime fixtures or generated artifacts.

## Procedures

This applies to `tutorial` and `how-to` pages, and to any page that asks the reader to run something.

- Give the reason for a step wherever the reason is not visible in the command itself. One clause carries it, and `because` is on the preferred side of the word list for this purpose. A reader who knows why a step exists can adapt it and recover from it. A reader who does not can only start over.
- A step that cannot be undone, or that forecloses an option the reader may want later, states what it forecloses in the same block as the command, not in a later section. Name the consequence in the reader's terms: "a key created with these settings can never leave this cluster, so losing the cluster loses the signing identity".
- Say what failure looks like wherever failure is plausible: what the reader sees, and the next move. A procedure that documents only the success path is half written, and the half it omits is the half the reader reads under pressure.
- Do not make the reader paste the project's own scaffolding. Guards, `exit 1`, assertions, and one-command-per-fence ceremony exist so a harness can extract and run a page; the reader is typing into their own shell, where `exit 1` closes it. Give the command the reader would type, and let the harness hold the scaffolding.
- Never quote scaffolding back as output. A guard's own `printf` is not what the software printed.

## Links

- Internal links: relative paths to the `.mdx` file. `[architecture overview](../explanation/architecture/)`.
- External links: full URL.
- Link text describes the target page. Do not write `click [here](...)` or `see [this page](...)`.
- Do not capitalise the target page's title inside link text unless it is a proper noun.
- A link earns its place when the reader would otherwise have to search for the target. A paragraph so dense with links that it cannot be read aloud is a list that has not admitted it yet.
- Link into another page's section when the reader wants that section and not the page: a procedure they were sent to perform, a definition they were sent to check. Link to the page itself when they need its context to make sense of the part. `check-built-links` resolves every fragment against the built page, so a renamed heading fails the build rather than dropping the reader silently at the top.
- Link to upstream standards bodies first, then to mirrors or summaries.
- Pin links to code to a release tag (`v0.8.3`) or a commit SHA, never a branch, when the claim depends on the code state.
- Current pages never name an exact release as an install or download target: write the reader's release as `<tag>`, point at the [latest release](https://github.com/registrystack/registry-stack/releases/latest), and name a release-dependent repository file by its path at that tag (`release/VERIFY.md` at the tag you install). Exact release pins belong to archived docsets. `scripts/current-docs-release-pins.test.mjs` enforces this.

## Tables

- Use tables for matrix data: two or more dimensions per row. For one-dimensional data, use a list.
- Sentence case for headers. No empty cells. Write `None` or `n/a`.
- A cell holds a word, a phrase, or one sentence. Multi-sentence prose goes under the table or in a list.
- Tables in `reference/` and `map/` are generated from `src/data/*.yaml`. Do not hand-edit those tables in MDX.
- For a generated table, include an author-facing note naming the source data file and the generation command: `<!-- generated from src/data/standards.yaml. Run npm run generate. -->`
- A hand-written table fits in fewer than 10 rows and fewer than 5 columns. Larger tables move to data files.

## Admonitions

- Allowed: `note`, `tip`, `caution`, `danger`.
- Scarcity applies to `note` and `tip`. A page with three of those usually has structural problems: that context belongs in the prose.
- `caution` and `danger` are required, not rationed. Use one wherever an action loses data, exposes a secret, or cannot be undone, as many times as the page does those things. On a page about key custody or production cutover, carrying none is under-marking, not discipline.
- `note` is for context the reader can skip without harm. `caution` is for an action the reader can recover from with effort. `danger` is for one the reader cannot recover from at all.
- Never stack two admonitions in a row. Where two consecutive steps each need a warning, attach each warning to its own step rather than merging them into one paragraph that covers neither precisely.
- Do not put an admonition immediately under H1. The lead paragraph carries the framing.

## Images and diagrams

- SVG only for conceptual diagrams. PNG only if the image is a real screenshot of a real artifact.
- Every image has `alt` text or a visible caption that conveys the essential information. A reader who cannot see the image gets the same facts from the surrounding HTML.
- Important labels in a diagram also appear in nearby HTML. Machine contracts must not live only inside an image.
- Diagrams follow the design doc: Blue France plus greys, Public Sans labels, flat lines, no decoration.
- Filename: lowercase, descriptive, no spaces. `registry-family-map.svg`, not `family map.svg`.

## Acronyms

- Spell out on first use per page: `OGC API Records (the Open Geospatial Consortium API specification for records)`.
- Common project acronyms can be referenced in the glossary instead of re-explained per page.
- Avoid acronyms in page titles unless the acronym is more recognizable than the expansion.

## Markdown specifics

- Source line length ~100 characters. Do not split URLs.
- New sentence, new line, for long paragraphs. Makes diffs reviewable.
- Blank line between every block-level element.
- Use fenced code blocks with language identifiers. `plaintext` if no better choice.
- HTML inside MDX is allowed only when MDX has no equivalent. Document why with an `<!-- -->` comment.
- MDX comments (`{/* ... */}`) for author-facing notes. Do not hide content in comments; delete it instead.
- Do not use blockquotes for prose. Use a sub-section or a `note` admonition.

## Status and review

- A page's `status` is an editorial state: `current` is the default, `historical` is visibly marked, `deprecated` is linked from the index of replacements only. `status: draft` does not hide a page by itself.
- Starlight's `draft: true` frontmatter key is what removes a page from the built site, and it applies to every docset including archives. Treat it as load-bearing: removing it is a publish decision, not a frontmatter cleanup (verified 2026-07-07, when removing it from one page broke four archived docsets' link check).
- Bump `last_reviewed` only when a human reads the page against source and confirms the claims.
- A `current` page with `last_reviewed` more than 180 days old appears in the stale-pages report.

## Evidence and claim levels

This applies to every page that touches a standard or a contract.

- Use the claim levels from the plan: `implements`, `emits`, `maps_to`, `aligns_with`, `inspired_by`, `compares_against`.
- A claim is only as strong as its evidence. If the evidence is a README sentence, the claim is `aligns_with`. If the evidence is a test or a fixture, the claim is `emits` or `implements`.
- Do not invent claims. Do not propagate claims from this site to another. The data files are downstream of the source repos.
- When you cannot find evidence for an existing claim, mark it inline with a TODO and propose a demotion:

  ```mdx
  Registry Evidence implements Example Credential Profile.
  {/* TODO[evidence]: no conformance fixture found in crates/registry-evidence/.
       Suggest demoting to `aligns_with` until a fixture lands. */}
  ```

  Also flag the corresponding row in `src/data/standards.yaml` with `evidence_gap: true`.

## What we explicitly do not do

- No emojis anywhere on the site.
- No marketing copy. No "powerful", "seamless", "robust".
- No animated GIFs or videos in v0.
- No screenshots as the only source of instructions.
- No real user data, real production hostnames, or real tokens, even in `example` blocks.
- No relative links into source repos. Use full URLs pinned to a release tag or commit SHA.
- No nested admonitions. No admonition immediately under H1.
- No `should` as a promise. Either it does or it does not.

## Rules from GitLab we adopt verbatim

- Sentence case for headings.
- Active voice as default.
- "You" for the reader, project name for system behaviour.
- New sentence, new line.
- Spell out acronyms on first use.
- Banned word list (see above).
- No emojis in the rendered output.
- Generated content names its source and its regeneration command.

## Rules from GitLab we adapt

- **Version macros.** GitLab supports `**Tier:** Free, Premium, Ultimate` annotations on every feature mention. Registry Docs has no commercial tiers. Use a simple `status:` field in frontmatter and explicit `since v0.4` in body text when a feature is version-gated.
- **Issue links.** GitLab writes `[issue 12345](url)`. We write `[GH#123](url)` for GitHub and link to the actual issue title in text.
- **Screenshot rules.** GitLab requires PNG, 1000×500, ≤100 KB, with red `#EE2604` callout arrows. We use SVG for diagrams and use screenshots rarely.
- **Tabs and collapsible panels.** GitLab uses Hugo shortcodes. We do not use tabs in v0. If a page needs tabs, it is probably two pages.
- **Admonition scarcity.** GitLab keeps admonitions rare across all four types. Registry Docs keeps `note` and `tip` rare and requires `caution` or `danger` at every action that loses data, exposes a secret, or cannot be undone. Consecutive admonitions stay disallowed. See the Admonitions section.

## Rules from GitLab we skip

- Product availability matrices (Free / Premium / Ultimate badges).
- `disclaimer` admonitions for unreleased features. We link to issues instead.
- `flag` admonitions for feature flags. We have no public feature flags in v0.
- Deep release-process governance. Reviews and freshness gates are listed in `AGENTS.md`.
- The GitLab-specific Vale dictionary. We maintain a project vocabulary in
  `styles/config/vocabularies/RegistryDocs/` and focused local rules in `.vale.ini`.

## Rules borrowed from other projects

- Second person and the imperative as the default voice, with no "Let's" or "Next, we will" narration: Astro's docs writing guide and Google's developer documentation style guide. Google prescribes "this document" for self-reference, so a scope sentence is not the fault; describing the reader in the third person is.
- A quickstart of about 600 words or five minutes of reading: GitHub Docs' content model.
- Tutorials are learning-oriented and explanation is understanding-oriented, read away from the product: Diátaxis. A page that mixes them, a walkthrough with a cost accounting in it, serves neither reader.

## Tooling

- **markdownlint** validates Markdown structure. Config at `.markdownlint-cli2.yaml`.
- **Vale** validates prose against the banned-word list, project vocabulary, and a few
  stylistic rules. Config at `.vale.ini`; vocabulary at
  `styles/config/vocabularies/RegistryDocs/`. Spelling is staged through that vocabulary,
  but remains disabled until frontmatter and technical terms are fully covered. Vale
  suggestions and warnings run in CI so style drift is visible before v0 ships. The
  plain-English rules `Semicolons`, `SentenceLength`, `BritishSpelling`, and
  `ProductNounVariants` are warnings only.
- **Readability report.** `npm run report:readability` shows prose volume and sentence measures for authored pages.
  Compare shell lines, installer steps, `jq` or `awk` lines, placeholders and background commands.
  These are clues to reader effort. Verify the actual work at a terminal.
- **Link check** runs in CI.
- **Tutorial checks** separate dry-run extraction or classification from execution.
  `npm run check` runs the tutorial dry runs; these do not execute the documented journeys.
  To verify a journey works, use its executable runner or a reader run, checking the runner's
  registration, exclusions, and inputs to establish which steps it covers.
  The checks do not assess whether the prose explains a step's reason, consequences, or recovery.
  Those judgments belong to the writing review.
- **Astro build** and **Redocly lint** must pass.
- **Standards register validation** asserts that every `current` standards entry has an `official_url`, a `claim_level`, a `used_by` list, and at least one `evidence_docs` link.

## Review

Before editing sentences, ask what readers would lose if the page went away.
Follow the task from the overview or a search result through the first useful outcome.
Check the first handoff and the first retry after cleanup. Compare any setup the reader must write
with the example the installer already supplies. When readers can choose between clients, check
that each one reaches the promised result without files or state created by the other.

Two reviews per change follow.

1. **Technical correctness review.** Does the page agree with the source repo at the cited commit? Are claim levels defensible? Are generated tables in sync with their data files?
2. **Writing review.** Read the page as the reader it was written for, with nothing else open, then answer:
   1. Could that reader finish the task with only what this page gives them, and tell success from failure when they get there? If they would have to guess at either, the page is not finished.
   2. Does every step whose reason is not obvious give its reason, and does every step that forecloses something say what it forecloses?
   3. Is every transcript on the page one that somebody ran and read?
   4. Does the page read as written to a person, or assembled against a checklist? Second person through the whole procedure, cause where there is cause, a plain sentence where a fragment would hide the point.
   5. Do the mechanics hold: clear lead, descriptive headings, banned words gone, scannable where scanning is what the reader is doing?
   6. Does the page sit at the altitude of its position? A reader who arrived from the sidebar or the homepage should understand it with nothing else open, a Start page should be shorter than the tutorial it precedes, and no sentence should describe the documentation or its navigation instead of the product.

A page is `current` only after both reviews pass and `last_reviewed` is bumped.
