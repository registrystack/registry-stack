# Registry Flow offline checker

The `flow` binary reads the native sources, checks the process and decision tables, simulates invented examples and writes a package for review. It can run with an empty home directory, without service credentials, a database or a network connection. A passing example is a simulation. Only the owning product can confirm an external effect.

## Try a project

From the repository root with Rust 1.95 and the locked dependencies available, run the following commands in a directory with room for new project and package directories.

```sh
cargo build --locked -p registry-flowctl
FLOW="$(pwd)/target/debug/flow"
"$FLOW" init quote --template quote
"$FLOW" check quote --deny-warnings
"$FLOW" test quote --format json
"$FLOW" init permits --template permit
"$FLOW" inspect permits
"$FLOW" test permits
"$FLOW" build permits --output reviewed
```

Choose a new package directory outside the project for each build. For example, from inside `quote`, run `flow build --output ../quote-package`. Keep notes and spare files outside the project too. The checker rejects unreferenced files.

Record the returned `sha256:` digest with the independent approval. Use `flow verify reviewed --digest "$APPROVED_DIGEST"` to check the file inventory, recompile the native sources, compare the canonical plan and rerun the examples. The package includes its example inputs and provider exports. Use synthetic data only. Saving or building a draft has no live effect.

The bundled projects in `products/flow/examples` include `blank`, `quote`, `notify`, `documents`, `permit`, `office` and `shared`. The separate `permit-timed` fixture uses a deadline-capable export. Substituting the untimed export fails with `flow.timer.capability`. At installation verify the exact provider bytes and the active policy’s expiry support. Only a matching terminal result from the owner proves expiry.

## Review a change

Copy `permits` into a separate directory called `draft`. In `draft/decisions/fee_band.dmn`, change only the output of the rule with ID `standard` from `"higher"` to `"lower"`. Run `flow review draft --against permits`. The refusal still ends at `refused`, but both `fee.band` and `review.band` differ. Approval also changes `issue.band`. Review the changes before editing any expectations. A build with failed examples is refused.

Run `flow inspect shared --format json` after creating the shared template. The `usedBy` list for `decision/fee_band` contains issuance and amendment tasks. The exception references `decision/frozen_fee` independently. Copy metadata records its source and version.

Use `--format json` for machine output. Check, inspect and test share the checked plan, dependency objects, source diagnostics and simulated routes. The reader reports errors with exit code 1, command usage errors with 2 and output failures with 3. Generated schemas are in `products/flow/generated/authoring`.

Each entry in `diagnostics` follows the [shared diagnostic format](../../products/platform/CONFIG-CONVENTIONS.md#10-diagnostics). Findings with a `flow.` code also include the project-relative `file`, `objectId`, `field` and related `examples` where available. A decision finding can add `affected` consumers and a generated `counterexample`. Read `source.file` for the path as resolved from the project argument.

## Authoring and runtime boundaries

- `flow.yaml` contains the project, process files, decisions, connection aliases, allowed machine callers and the service role. Request starts use a closed local JSON Schema under `contracts/requests` or a request from an installed provider. Event starts require authenticated source evidence from the host.
- `processes/*.bpmn` contains one executable process per file. Use one start, typed tasks, exclusive splits and explicit merges, and named ends. Conditions require the definitions language `urn:registry:flow:condition:1` and BPMN formal expressions such as `review.status = "approved"`. See [Conditions](#conditions). The extension namespace is `urn:registry:flow:1`. The checked graph is acyclic. A single interrupting user-task timer accepts whole elapsed days, hours, minutes and seconds from one second to 365 days. Only verified terminal expiry takes the timer exit.
- `decisions/*.dmn` contains UNIQUE tables. Each row combines tests by conjunction. Bounded integers, booleans and codes support exact literals, missing values and wildcards. Integers also support comparisons and intervals. Explicit null on the wire fails. Omit an optional field to test a missing value. Use canonical base-10 strings for integer domains extending beyond the interoperable JSON range and strings for fixed-scale decimals. In a v1alpha2 project a table can also compare texts, decimals and dates. See [Tests of a table](#tests-of-a-table).
- `contracts/providers/*.json` contains the exact reviewed exports. The installer must compare the original bytes with independently trusted digests. An origin group binds one actual producer. Nested origins follow its selected inputs. An optional origin trigger pin names the provider, version and exactly one event or request. An attached reference never grants access.
- `examples/*.json` supplies input, simulated responses, optional clock advances and independent expectations. Every call, field, named end and public output is checked. Assert intermediate values by qualified name in `expect.values`. Optional `expect.disclosures` compares all recipients, purposes, settings, field names and verified initiator requirements. A simulated clock advance leaves the pending operation outstanding.
- The worker verifies the package and calls `Plan::advance` with the admitted projection and confirmed observations. `Plan::invocation` formats the next business call. The host retains verified actors, destinations and evidence separately and rechecks authority at each dispatch or lookup. Never publish full replay state, example payloads or credentials in logs or progress responses.

## Conditions

A condition of an exclusive gateway compares values that earlier steps give.
It is written in a small part of FEEL. In a v1alpha2 project it can compare
these types:

| Type of the value | Written as |
| --- | --- |
| Text, or a choice | `"North Hill"` |
| Whole number, or a decimal | `100`, `1.005` |
| Date | `date("2026-02-28")` |
| Date and time | `date and time("2026-02-28T09:00:00Z")`, or with an offset such as `+01:00` |
| Yes or no | `true`, `false` |

| Comparison | Example |
| --- | --- |
| Is, is not | `start.region = "North"`, `start.region != "North"` |
| Greater, less | `check.amount > 100`, `check.amount <= 250.50` |
| Between, with both ends | `start.day between date("2026-01-01") and date("2026-03-31")` |
| One of | `start.region in ("North", "South")` |
| Is missing, is not missing | `start.note = null`, `start.note != null` |

Join comparisons with `and` and `or`, and use brackets to group them. In the
XML file write `<` as `&lt;`.

```xml
<exclusiveGateway id="route" default="standard">
  <incoming>enter</incoming>
  <outgoing>large</outgoing>
  <outgoing>unknown</outgoing>
  <outgoing>standard</outgoing>
</exclusiveGateway>
<sequenceFlow id="large" sourceRef="route" targetRef="inspect">
  <conditionExpression xsi:type="bpmn:tFormalExpression">check.amount > 100.00</conditionExpression>
</sequenceFlow>
<sequenceFlow id="unknown" sourceRef="route" targetRef="ask">
  <conditionExpression xsi:type="bpmn:tFormalExpression">check.amount = null</conditionExpression>
</sequenceFlow>
<sequenceFlow id="standard" sourceRef="route" targetRef="record"/>
```

- **Order.** The gateway asks its paths in the order of its `<outgoing>`
  elements. Without them it uses the order of the sequence flows in the file.
  The first true condition decides. Two paths that can be true together are the
  advisory warning `flow.condition.overlap`, with an example and the path that
  wins. A path that earlier paths cover completely is an error.
- **Coverage.** Every value needs a path. The default flow takes all values
  whose conditions are surely not true.
- **Missing values.** A comparison with a missing value has no answer. If the
  first condition that is not surely false has no answer, the path that asks
  `= null` for the missing value is taken. `flow check` requires that path when
  the value is optional. Behind a path that proves a value, the value counts as
  present.
- **Exactness.** Decimals and whole numbers are never rounded. Texts differ if
  one capital letter or space differs. A date is compared only with a date, and
  a date and time only with a date and time.
- **Limits.** A condition has at most 16,384 bytes and 32 levels of brackets.
  All conditions of one gateway have at most 10,000 comparisons together.

A gateway that compares one choice with one code for each path, such as
`review.status = "approved"`, needs no order and keeps its plan and digest.

Conditions cannot calculate, call functions such as `now()`, read lists or
negate a group. Calculate the value in an earlier step. Behavior differs from
Camunda in four places: a missing value never takes the default flow silently, a
comparison of two different types is refused by `flow check`, an error never
counts as false, and overlapping paths are asked in the listed order.

### Tests of a table

In a v1alpha2 project an input column compares texts or choices with `typeRef`
`string`, whole numbers or decimals with `number`, days with `date`, and yes or
no with `boolean`. A cell has the unary tests of FEEL:

| Test | Example |
| --- | --- |
| Is one of | `"North Hill"`, or `"North Hill", "South"` |
| Is not | `not("North Hill")` |
| Greater, less | `> 1.005`, `<= date("2026-02-28")` |
| Between | `[1..5]` with both ends, `[1..5)` without the upper end |
| Is missing | `null` |
| Any value | `-` |

If a text, a decimal or a date can be missing and a row tests it, one row must
say `null` in that column. Without it `flow check` reports
`flow.decision.missing`. For choices, whole numbers and yes or no a row with
`-` also takes the missing value. All cells of one table have at most 10,000
comparisons together. A table cannot compare a date and time.

The reader is adapted from [NanoBPM](https://github.com/nanobpm/nano-bpm). See
the [condition language](../registry-flow-feel/README.md).

## Inspect an office contract

Run `flow init inspection --template office` and `flow test inspection` to try the Fire safety assessment. The office sees the venue and date. A separate opaque subject must match the answer. An assessment returns access, capacity and conditions together. An explicit inability to assess returns no assessment fields. Neither outcome supplies an approval receipt. The example uses a synthetic intake and cannot establish a live office binding.

An installer can call `verify_provider(bytes, provider, approved_digest)` to check an original export before any process uses it. Supply the identity and digest from independent approval. Check the installed roles and all provider pins again with `Plan::check_installation`. An operation's `requires` list binds confirmed evidence without disclosing extra fields. An origin with `code` requires that exact confirmed provider value on every incoming route. The host uses `Step::evidence_sources()` in declaration order to find the corresponding protected owner receipts and verify their identity and subject. A matching field value alone cannot authenticate a receipt.

An expiry-capable operation can limit deadline choices with `permittedDeadlineSeconds`. For example, `[172800, 259200, 345600]` permits two, three or four elapsed days. Setting `deadlineRequired` to true also prevents removing the timer. A provider origin can list `alternativeSettings` alongside `settings`. Each entry names one complete selection with the same keys. A template version and its document type must match a single permitted selection together.

## Bounds and tests

A local integer request property requires inclusive `minimum` and `maximum`.
Without a step it accepts every integer between them. Use JSON Schema
`"multipleOf": 15` for multiples of 15. For positions offset from zero,
the Flow request profile accepts `"step": 15, "origin": 5`. These Flow
keywords require a Flow check. An ordinary JSON Schema validator may
ignore them. Omitted origin means zero. Do not combine `multipleOf`
with either Flow keyword.

The step must be positive. Bounds, step and origin must be exact JSON
integers within ±9,007,199,254,740,991. At least one legal value must lie
inside the bounds. A value is legal if subtracting the origin gives a
multiple of the step. Flow reports a stepped field on the producer and
on each decision use in `inputDomains`. Only mapping diagnostics use
`stepOffset` for the number because `origin` identifies the required
producer there. A mapping must accept every legal
source value. Coverage, counterexamples, admission and replay all use
the same positions. Text-encoded wide integers retain their consecutive
domain.

Provider string fields use `maximumLength` for Unicode scalar values. An optional `maximumUtf8Bytes` also limits the decoded string in UTF-8. With `nonblankWithoutControls` set to true, strings must contain a non-whitespace character and no Unicode control characters. This constraint excludes `allowEmpty`. The checker verifies both length limits before accepting a mapping and preserves the original text. The permit starter uses this contract for a refusal reason of up to 2,000 UTF-8 bytes. Review a changed provider export and package independently before activation.

The reader accepts up to 512 files, 1 MiB per source and 24 MiB in total, with at most 64 processes. XML allows 16,384 nodes and depth 32. DTDs, external entities, processing instructions, unknown executable extensions and symbolic links are refused. Each process permits up to 256 steps, 512 routes, 1,024 available fields and 16,384 eligible source choices. A table permits one to eight input columns, up to 256 rows and 128 output codes. Proof checks at most 16,384 domain partitions and one million comparisons per table use. A larger table is proved column by column: cases that leave the same rows are checked together. If that also takes more than one million comparisons, the finding `flow.decision.limit` names the columns with their number of cases. Exact interval boundaries and missing-value cases supply witnesses for a gap or overlap.

```sh
cargo test --locked --all-features -p registry-flow-core -p registry-flowctl
cargo run --locked -p registry-flow-core --features schema --example flow-schema -- --output products/flow/generated/authoring
```
