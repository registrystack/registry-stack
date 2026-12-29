# Registry Docs writing style guide

**Last reviewed:** 2026-11-19

Write for someone trying to get a job done with Registry Stack.
Imagine a developer responsible for both building a service and keeping it running.
They may be reading in a second language.
They know what their office needs. They have no reason to know what the project calls it.

For examples of plain English in technical documentation, see GOV.UK
[Notify](https://docs.notifications.service.gov.uk/), [Pay](https://docs.payments.service.gov.uk/)
and [One Login](https://docs.sign-in.service.gov.uk/).

## What belongs in the docs

Ask what someone would struggle to do if this page disappeared.

- **Keep** a task or decision that needs its own explanation. Make it easy to find from the place a reader faces it.
- **Combine** pages that lead to the same outcome. Keep the simplest route, any genuinely different choices and the consequences of each.
- **Link** to an existing example, command help or reference when that answers the question. Tell the reader what to look for.
- **Cut** repeated setup, release history, descriptions of the docs and details that make no difference to the next decision. Let deleted material go.

A feature can ship without a page. A demo can live in a working example, video or article.
Keep the information someone needs to operate safely in versioned docs.
That includes permissions, data disclosure, irreversible actions and recovery.

When a sentence is hard to place, ask whether it does one of these jobs.

1. Describes behaviour you can check against a release, contract, implementation or test.
2. Explains a choice the product requires and the consequences of each option.
3. Names a responsibility the institution keeps. Explain it once and link back to it.
4. Gives the reason for a product behaviour or a step the reader takes.

Keep the facts an institution needs to assess the product.
Leave general advice on register design, law and policy to the people responsible for those decisions.

Use the closest existing page first. A separate page earns its upkeep when a distinct task has no good home.
On a long page, cut duplication and put the common task first before considering a split.
When retiring a page, update navigation, incoming links and tutorial dependencies.
Redirect both the old URL and its Markdown equivalent to the surviving task.
Check what someone arriving by an old link needs before the first step.

## Start with a situation

A product introduction helps someone decide whether to try it.
Use a recognisable question, the result the product gives them and a direct link to try it.
Keep the boundary that matters to the decision. Leave field names, status codes and deployment options for the task that needs them.

> A benefits office asks your civil registry, "Is this applicant 18 or older?"
> With Registry Evidence, you can send a signed yes or no and keep the date of birth private.
> The benefits office still decides who qualifies for benefits.

A tutorial takes the reader through one example to a result they can recognise.
A how-to solves a specific problem in their own project.
An explanation answers a question about how something works.
A reference helps someone look up an exact name, value or guarantee.
Use these distinctions to decide what to cut. A useful sentence explaining a step belongs beside it.

Give the page a searchable title and a short description that makes sense outside the sidebar.
Open with the task or outcome, then name any prerequisites the reader might lack.
Use headings people can find again, such as "If the token expires".
End where the task ends. Link the next action only when it follows naturally.

## Write to the person doing the work

Use "you" for the reader. Name the application, officer or service when someone else acts.
Use the same name as the example throughout. Explain a technical term when it first matters.
Make each sentence do one job. Read the paragraph aloud to catch a string of clipped instructions.

| Instead of | Write |
| --- | --- |
| Bookable appointments over capacity you anchor | Show people which appointments are still available. |
| Add one synthetic person per application. | Give each application a test account. |
| It returns to the same attempt. Skip it after success. | If the change succeeded, ignore the suggested `bregctl` command. |

Use plain British English in prose. Preserve exact spelling in identifiers, quoted output and protocol terms.
Use active verbs, sentence case and descriptive links.
Cut marketing claims, "simply", "obviously", "we will" and instructions to "click here".
Avoid em dashes, semicolons, Latin abbreviations and promises phrased with "should".
Use straight quotes in anything a reader might copy.

### Preferred terms

| Context | Use |
| --- | --- |
| Formal product names | Base Registry Engine (BReg), Registry Evidence, Registry Casework, Registry Discovery, Registry Document Store, Registry Notifications, Registry Booking, Registry Flow, Registry Adapter, Registry Document Generation and Registry Manifest |
| Later mentions | BReg, Evidence, Casework, Discovery, the Document Store, Notifications, Booking, Flow, Adapter, Document Generation and Manifest |
| BReg terms | Use Record type, Record, Action, Plan, Proposal and ActionReceipt when naming the corresponding product concepts. |
| Technical names | Use the spelling in the product, glossary or standard. Distinguish the executable from the product, for example `bregctl` and BReg. |

Use retired product names and configuration spellings only where the history or migration matters.
Point readers to the replacement. Follow the [configuration conventions](../../../products/platform/CONFIG-CONVENTIONS.md).

## Procedures

Guide the reader along one working path. Use synthetic data.
Prefer a familiar public service, such as registering a business or issuing a permit.
Use a more specific setting when it makes the decision clear, as in the age check.
Keep the same example through the next task or explain why it changes.

1. **Start from the reader's state.** Say what they need, where to work and how long to allow. Require an earlier exercise only if you use what it created. Tell returning readers how to find or resume it.
2. **Put the first action first.** Give a new user one supported install path. Link upgrades separately. State the minimum version and explain what the installer verifies before the reader runs it.
3. **Show the smallest useful result.** Use the commands a person would type with the product's defaults. Show where a value comes from before asking someone to copy it. Vary one input to make the effect clear.
4. **Explain decisions as they arise.** Before a series of edits, say what each file controls. Explain who can act and what changes. Distinguish a refusal, an unknown outcome and an empty result when the next steps differ.
5. **Leave the reader in a known state.** Say what is still running, what persists and how to stop or continue. When a restart changes a port, token or path, explain how to get the replacement.

Put warnings before the step that could expose data, discard work or close off an option.
Say what could happen and how to prevent it. Use a caution for a recoverable risk and a danger notice for an irreversible one.
Keep recovery beside the likely failure. Never ask someone to paste credentials into source code.

Keep shell guards, output parsing and assertions for automation in the test runner.
If an assertion forces unnatural prose, change the assertion to check the underlying behaviour.
If the product forces awkward steps, document the safe path honestly and raise the product problem in review.

### Application examples

Start with the maintained client for the reader's language.
Use `registry_client` for Python, `@registrystack/client-node` for Node.js and the matching Registry Stack crate for Rust.
Use `@registrystack/client` for browsers and edge runtimes.
Show raw HTTP when the task is about the wire format or the client lacks a necessary operation. Explain the gap.

For one task in several languages, use synchronised tabs on the same page.
A reader who chooses one language must be able to finish without opening another tab.
Use the same data and outcome. Put differences in setup, output and recovery inside the relevant tab.
Move lengthy scaffolding to a runnable example. Keep the call the reader needs to understand in view.

When local development and a deployed service need different credentials or calls, explain the choice before showing code.
Keep each path together. Link directly to the other path so both readers can start where they need to.

## Code, commands, paths

- Use a numbered list for a sequence and bullets for alternatives. Give each step one clear action.
- Use tables for comparisons. Keep cells short. Put an explanation or exception next to the table.
- Generate inventories of keys, commands, diagnostics and contracts from their owning inputs. A missing generator is a reason to explain the decision in prose and flag the gap.
- Use relative links to site routes. Link to a section when the person needs a specific step. Use meaningful link text that stands on its own.
- Use inline code for literal values and file names. Use fenced blocks with a language for commands, examples and output. Write placeholders as `<name>` and explain how to replace them.
- In YAML use two spaces, block mappings and one key per line. Short scalar lists can stay inline. Preserve empty mappings and compare parsed values after reformatting.
- Use diagrams only when they clarify a relationship. Include a title, description and text equivalent. Use screenshots for real artefacts and never as the only instructions.
- Write one sentence per source line where practical. Keep a blank line around blocks. Reserve MDX comments for information that only contributors need.

## Keep claims verifiable

Check behaviour against the appropriate release, implementation, tests or contract.
Cite the source beside the claim in an [evidence anchor](evidence-anchors.md).
Put the useful consequence in the reader's sentence.
If support is missing, narrow the claim and record a `TODO[evidence]` in an MDX comment.
Follow the [evidence link policy](evidence-link-policy.md) for contract and standards data.
Preserve the distinctions between `implements`, `emits`, `maps_to`, `aligns_with`, `inspired_by` and `compares_against`.

Quote only output someone ran and observed. Show the lines the reader needs and identify variable parts.
If there is no transcript, describe the supported result in prose.
Use `<tag>` for the reader's release in current install instructions.
Pin source evidence for a version-specific claim to a tag or full commit.
Keep repository paths out of adopter instructions unless the task requires a checkout.

Use the [frontmatter checker](../scripts/check-doc-frontmatter.mjs) and [content schema](../src/content.config.ts) for metadata.
The editorial field `status: draft` leaves the page visible. Use `draft: true` to withhold it from the build.
Only a human who checked the claims against their sources can update `last_reviewed`.
Leave `unreviewed` in place until that happens.

## Review

Read the page from a likely search result or sidebar entry before looking at test results.
Follow one route at a time. Where do you hesitate? What can you remove without making the next step harder?
Read past the first success into the next task and the first likely failure.
Check that the reader can tell what happened and decide what to do next.

Review technical accuracy separately. Check the changed claims, examples, navigation, redirects and relevant product boundaries.
Use the [site checks](../AGENTS.md#verification). Report exactly which paths ran and which you only read.
