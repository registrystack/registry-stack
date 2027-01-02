# Contributing

Registry Stack uses a maintainer-led governance model. Contributions, bug
reports, questions, and review notes are welcome. Maintainers review incoming
work according to project priorities, release risk, and available review
capacity.

## Contribution License

Registry Stack uses the [Developer Certificate of Origin
1.1](https://developercertificate.org/) for inbound contributions. By
contributing, you certify that you have the right to submit the work under this
repository's license and that the contribution can be included in the project.

Add a `Signed-off-by` trailer to every commit:

```bash
git commit -s
```

The trailer must use your real name or established project identity and an
email address you are willing to associate with the contribution:

```text
Signed-off-by: Name <name@example.com>
```

Pull requests are checked automatically for this trailer.

You may use coding agents or other automation while preparing a change. The
person who commits, signs off, and submits the contribution is responsible for
reviewing the result, running the relevant checks, and making sure the DCO
certification is true.

## Maintainer Workflow

- Maintainers may merge their own pull requests when the change is scoped and
  the relevant checks have passed.
- Every change reaches `main` through a pull request and the merge queue,
  including release, documentation, CI, and urgent fixes: the `main` ruleset
  has no bypass actors and branch protection applies to administrators.
- CI remains the reference gate for normal pull requests.
- The merge queue rebases each entry onto `main` itself before merging, so a
  pull request that shows BEHIND does not need a manual rebase for that
  reason alone. Rebase or force-push only to resolve a real conflict or to
  pick up a fix for red CI that `main` has since fixed.
- Required human review should be enabled only when maintainer capacity can
  satisfy it reliably.

## Review Standards

### CI feedback budget

Ordinary pull-request and main CI should complete within ten minutes, measured
from workflow creation until every selected synchronous check finishes. Include
runner scheduling time. Record reruns from the original event as well as the
latest attempt; a fast retry does not erase a failed or slow first attempt.
Use the longest job and total job minutes to distinguish serial work from
runner contention. The maintainers own this budget alongside the CI workflow.
Every job repeats a checkout, the cache downloads and the build of the crates
its tests share, and overlapping runs wait for the same 60 runners. So work that
builds the same crates shares a job, up to about ten minutes, and is split only
beyond that. `RUST_TEST_JOBS` in `.github/scripts/ci_changes.py` holds the
grouping of the Rust test jobs. Such a job runs only the packages the change
selects, reports each shard apart, and runs the shards that follow a failed one.

The workflow tests hold immediate fanout at 48 slots, below the 60 concurrent
jobs the plan allows. Flow has two jobs for the worker and the services
that issue delivery receipts. The longest jobs decide when a run finishes, so they
start as soon as change classification does. Shorter and later-stage jobs wait
for the existing Rust policy check, which leaves the first runners to the
longer jobs. The Base Registry Engine contracts matrix uses up to
10 slots. Review runs the contract and client checks, the adopter journeys and
the provisioning journeys as three lanes. A change that selects these lanes and
not the `registry-breg` package, such as one of Casework, adds an `engine` lane
that runs the tests of that package. The integration tier adds
seven PostgreSQL lanes, balanced by the rough seconds that
`products/breg/scripts/test-postgres.sh` lists beside each test program. Each
of those lanes tests `registry-breg` with one feature set, because another one
takes minutes to build. The TLS proof shares the build of the PostgreSQL 18
job, which every change that selects a lane selects too. Each job retains its
path selector. For jobs waiting on the Rust policy check, an explicit [`!cancelled()` status check](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#status-check-functions)
lets selected jobs run after a Rust policy failure or skip while still honoring
workflow cancellation. The same guard requires successful change
classification, so a classifier failure cannot release downstream jobs. This
controls dependency ordering; GitHub Actions does not guarantee runner
scheduling priority. Classification also refuses a stale workspace
`Cargo.lock`, which would fail every job that builds.

Jobs with a disposable PostgreSQL service turn off its crash durability before
their suites run. Commit and isolation behavior stays the same. Do not point
these suites at a database that has to survive a host crash.

Installed service previews share the same build as the reference host and
chart checks. The source preview groups run on isolated Docker hosts.
The failure cases share a runner with the multi-project and harness tests.
The ui group also runs public functions, and the probes group runs Session
probes and the offline DHIS2 export. The unfiltered command still runs the full source
suite, and release smoke still uses the delivered examples.

The reference host exercises BReg and Casework with the shared binaries.
The Casework image check also verifies recovery after the service runtime stops.

The tutorial jobs share one runner. Its tests run once, in the Tutorial runner
tests job, whenever one of those jobs is selected.

Booking, Notifications and Document Store PostgreSQL checkpoints include
contract validation and its tests. Booking also checks schema drift there.
CI validates the Booking and Notifications contracts in their own jobs, beside
the checkpoints, so a wrong citation fails before the database suites finish. A
checkpoint still validates them when that job is not selected. CI runs the
standalone Document Store contracts when their checkpoint is absent, when the
entry points change and on full sweeps.

Every ignored test needs a run. `.github/scripts/check_test_runs.py` reads the
tests from the source and the commands from CI, and refuses an ignored test that
no command runs. Add the command, or add the test to
`.github/scripts/manual_tests.toml` with the reason. A test that a product
contract or a documentation page cites as evidence must run in CI. The check
refuses one that is on that list. It does not prove that a job enables the
features a cited test needs, so check that yourself when you cite one. The
check reads commands, not results, so keep the guard that expects the exact
number of passing tests beside a filtered command.

Feature-gated tests are held to the same rule. `check_gated_test_runs.py`
refuses a test that no CI command builds, so when you put a test behind a
feature, name the command that enables it.

### Checks drawn from past bugs

Three checks run on every pull request. Each message names the line and what
to write instead. Run them locally with:

```bash
python3 .github/scripts/check_new_code.py
```

```bash
uv run --no-project --with PyYAML==6.0.2 python .github/scripts/check_gated_test_runs.py
```

```bash
python3 .github/scripts/check_cli_references.py
```

- `check_new_code.py` reads only the lines a change adds. It refuses shapes
  that past fixes had to remove, such as an error whose cause is thrown away
  or a test that waits a fixed second. When a line is right as it stands, write
  `// new-code: allow(<rule>): <reason>` beside it.
- `check_gated_test_runs.py` reads the Cargo features of every CI command.
- `check_cli_references.py` compares each command written in source, scripts and
  documentation with the command catalog. Mark a deliberate mention of an old
  command with `cli-reference: allow <reason>`.

When you fix a bug that a rule could have caught, add the rule and the old line
as its test. Use a type or a Clippy lint when one can hold it. Try a new
`check_new_code.py` rule on recent history first, and drop it if it is often
wrong.

### Jobs and shared suites

Two jobs share a suite only when each runs tests the other cannot. The
The Casework PostgreSQL job leaves the schema checks to
the Casework package tests whenever CI selects them. The Base Registry Engine
contracts lane likewise leaves the test targets of its contract check to the
package tests, which run every target with the schema feature on. Name every
feature that gates an integration test in the `required-features` of its target,
so jobs without the feature skip it instead of linking an empty program.

A new Base Registry Engine test file in `crates/registry-breg/tests/` that needs
no database, server or process state joins `tests/contract/main.rs`, where one
program holds them all. A new PostgreSQL test file joins `database_records`,
`database_proposals` or `database_packages` beside it, because every test there
creates its own database and roles. A file declares its own target when it reads
a process-wide counter, installs a log subscriber, changes the environment, or
is named by a CI command.

Adapter checks run as three groups for contracts, ingestion and connectors.
Running `products/adapter/scripts/check-contracts.sh` locally without
`ADAPTER_CONTRACTS_LANE` keeps the complete local sequence.

The required Rust workspace check and the CI result summary aggregate the same
raw Rust job results in parallel. Both accept successful and path-skipped jobs
and fail for failed or cancelled jobs, so the final summary does not need to
wait for the intermediate aggregate runner.

A program that several jobs run is built once and passed on as an artifact:
the CI-profile binaries, the executables of the shared images, which build
alone so that no other package enables a feature for them, and the journey
binaries. A producer holds only what its consumers wait for, and `CI result`
needs every producer.

Reporter-only jobs that read dependency results and run one bounded Bash or
Python step use `ubuntu-slim`. Jobs needing actions, services, installs,
network access, builds, or tests remain on full runners. Slim jobs run in an
unprivileged container and share the plan's standard concurrency limits;
GitHub does not guarantee faster scheduling.

Optimize duplicate compilation and execution before adding more blocking jobs.
Keep affected security, database/TLS, generated-contract, and basic adopter
journeys enforced. Partitioned suites must retain their complete test inventory
and feed the same aggregate result. Never meet the budget by hiding a failure,
dropping an aggregate dependency, or increasing a timeout.

Repeated fuzz exploration and broad assurance can run asynchronously when an
equivalent affected-change regression remains in CI. Before moving a check,
name its owning workflow and maintainer, prove the replacement executes
successfully, and document which changed inputs bring it back into ordinary
CI. Nightly Rust coverage complements the product database gates; its default
feature shards do not replace PostgreSQL or TLS execution.

The checks below run wholly or partly after review instead of on the pull
request. Each remains a job of `RegistryStack CI` (`.github/workflows/ci.yml`),
owned by the maintainers, runs in every nightly full sweep, and passed in that
workflow's scheduled full sweep before it moved: on 2026-09-24 for platform
assurance, the Linux release recipe and docs archives, and on 2026-09-27 for
the heavy integration tier and the Casework review examples. A pull request that
edits one of these jobs in `ci.yml` runs that job in review, whatever its tier:

- Platform fuzz smoke runs on the merge queue whenever the platform crates,
  a product file they read, the fuzz workspace or the root Rust inputs change,
  including a `Cargo.lock` change that reaches a platform crate. Platform line
  coverage runs on the same inputs on main pushes and in the nightly sweep,
  outside the `CI result` verdict, and uploads from protected main pushes. No
  pull-request input brings either back: the platform tests and hygiene
  checks still run there, and the merge queue holds the committed-corpus
  fuzz smoke before anything lands. `nightly-security.yml` additionally
  explores every declared fuzz target daily, and `nightly-rust-coverage.yml`
  reports workspace coverage daily.
- The heavy integration tier runs on the merge queue, in the nightly sweep and
  in manual runs, each behind its usual changed-path selector. A main push runs
  it only when no merge queue run tested the same push, as described below.
  The tier covers the Base Registry Engine PostgreSQL lanes (the other lanes
  stay on the pull request), Casework and Booking PostgreSQL, the Evidence, Base Registry Engine and Casework tutorials,
  and the Base Registry Engine and Evidence composition.
  A pull request labeled `ci:full` runs the tier too. Use the label to see what
  the merge queue will run, not a manual full run of the branch: a manual run
  repeats the pull request's own checks in a second run, and adds release
  recipes, archives and fuzz smoke that the nightly sweep or the merge queue
  covers. Set the label when you open the pull request
  (`gh pr create --label ci:full`) or just before a push, because adding any
  label restarts the run. `CI result` passes a heavy job that review skipped, and
  fails one the classifier selected that did not succeed. Before you push a
  change these suites cover, run the matching local commands from the
  owning product guide (for example `products/breg/scripts/test-postgres.sh`
  or the Casework and Booking PostgreSQL suites in `AGENTS.md`), because
  the merge queue is where their failure would otherwise first appear.
- Release Linux native clients, for both architectures, runs only in the
  nightly sweep and a full manual run. Review and the merge queue prove each
  binding with the native binding job.
- Immutable docs archives run on the merge queue only for the archive
  recipe's own inputs: the docs site package, lockfile and Astro
  configuration, the archive and link-checking scripts under
  `docs/site/scripts/` and the modules they import, and the docset, archive
  lock and repository-docs data. A change to `ci.yml` alone does not rebuild
  history there; the nightly sweep and a manual full run do.
- The Casework tutorial job's step that verifies the Base Registry Engine,
  payment and standalone review examples runs only in the nightly sweep and a
  full manual run.

Pull requests compare the tested merge with the event base after verifying
both parents. A mismatch selects the full sweep. Product changelogs run the
release checks. Assembled Node and Python client sources select the native
bindings, docs, release checks and applicable tutorials. The Casework Rust
test also reads the published Node declarations.

The merge queue pushes the commit it tested, so a main push does not repeat that
run. `Changed paths` looks for a successful `RegistryStack CI` merge queue run
of the pushed commit, built on the commit `main` left. When it finds one, the
push runs only what the queue leaves out, today platform line coverage, plus the
checks that run on every event. Its job summary links the queue run. When
several entries merge together in one push, `Changed paths` follows the queue
run of each entry back to that commit, for at most ten entries. It repeats a job
only when a later entry affects it and that entry's run did not do it, or when
the job compares the push with its base. Without a successful run for every
entry the push selects its work as before: after a direct push, or when GitHub
does not list the runs.

A merge queue run leaves out what a review run of the same change already
proved, and a pull request run leaves out what its previous run proved.
`Changed paths` publishes a `ci-selection` record of the tree each run tests,
the work it does and the work it takes from an earlier run. A later run
rebuilds that tree from its commits, compares it with its own tree and repeats
every job, package or lane that the difference selects. The job summary links
the runs and names what was left out. The rules are in
`.github/scripts/ci_evidence.py`:

- The merge queue uses only work that a successful run did itself at the exact
  head commit it merges. It never uses work that run took from an earlier push,
  because nobody approved the workflow of that push.
- A pull request run also uses the jobs that passed in a previous run that
  failed. A matrix job counts only when every part passed. The merge queue uses
  no failed run, and a cancelled run gives no evidence at all.
- Work counts for seven days from the moment it ran, so old results do not stand
  for advisories, tools and images that have moved. A run records when the work
  it takes from an earlier run was done, so passing it on does not renew it.
- A missing or mismatching record, a changed target, a change to a shared input
  or to the routing scripts, and every full sweep, manual run and main push
  select their work as usual.

A green main push run therefore still means that the whole push was tested,
which is what the release and Evidence development checks read: each selected
job passed in that run, in its merge queue run, or in a review run of the
approved head on a tree whose difference cannot affect the job. The shared
Cargo caches are saved from `main`, so a dependency change reaches them with the
nightly sweep.

Files under `products/platform/`, `products/document-generation/` and `products/identity/`
select the crates that read them, as `PRODUCT_FILE_READERS` in
`.github/scripts/ci_changes.py` lists. A file that no entry matches selects
every platform crate, or the complete matrix outside `products/platform/`. When
you add such a file, add an entry that names its readers. The tests of the
classifier scan the crate sources and the scripts that each job runs, and fail
when one names a file that would not select it. The scan does not see a path
that code computes, or a file that another product file names, so check those
yourself.

#### Compile cache

Many jobs build the same third-party crates. The `compile-cache` action
(`.github/actions/compile-cache`) puts sccache between Cargo and `rustc` for
them, over one cache entry that `main` publishes. A Rust job in `ci.yml` starts
it after `Cache Cargo registry` and ends with `compile-cache-finish`, whose log
shows the hit rate. `.github/scripts/test_compile_cache.py` holds the jobs to
that shape.

- **What is cached.** Only crates downloaded from the registry, with the C
  sources they compile. The job compiles and lints every crate of this
  repository itself, so no verdict on the code under review comes from the
  cache. For `aws-lc-fips-sys`, `aws-lc-sys` and `pg_query`, `build-script.sh`
  stores the output of the whole build script, because their C builds take
  longer than all other third-party crates together.
- **Who writes.** Only the `compile-cache` job, after a nightly or full manual
  run on `main`. Each job of that run hands over the objects it used. The job
  keeps those that most jobs use, up to `BUDGET_MB` in
  `.github/scripts/compile_cache.py`, because every job restores the whole
  entry. Its summary shows what other budgets would serve. It publishes a new
  entry only when an object joins, so an unchanged `Cargo.lock` adds nothing to
  the repository's 10 GB of caches, and GitHub evicts superseded entries.
- **When it is empty.** After a toolchain change, or an eviction, jobs build
  everything themselves until the next nightly run. To fill it at once, run
  `RegistryStack CI` manually on `main` with `full` on. No problem with the
  cache fails a job.
- **Why a restored object is trusted.** It is trusted like the Cargo registry
  archives restored beside it. GitHub lets a pull request or merge queue run
  read the entries of `main` but not write them, and the sccache binary is
  checked against a pinned digest before it runs. An object is found by the
  digest of the compiler, its arguments, the crate's sources and its
  dependencies. A stored build script is found by Cargo's hash of the crate, its
  build environment and the versions of the C tools.
- **What never uses it.** Release, nightly coverage, line coverage and fuzz
  builds compile from source. `ci.yml` is the only workflow that names the
  cache.

Merge-queue checks and main pushes select affected work using the event's
exact before/after commits, including every commit in a multi-commit push and both
owners of a renamed path. Shared build and CI inputs still select the broad
matrix. An edit of `ci.yml` selects the jobs it changes, the jobs that share
their selector, the shared binaries they download or build, and the release
tooling checks. It selects the broad matrix when it changes anything outside the
jobs, removes a job, or changes `Changed paths` or a job that reports results. A
job condition that `.github/scripts/ci_workflow.py` cannot read has the same
effect. A `Cargo.lock` change without them selects the workspace packages that
reach a changed locked package, and still selects the broad matrix when the
lock cannot be parsed or compared, its format changes, a native, build-helper
or git-sourced package changes, or the change reaches half the workspace or
more. A root `Cargo.toml` change to the workspace dependencies or members
selects the packages it reaches in the same way. Any other difference in that
file, such as a profile or a lint, selects the broad matrix. Missing comparison commits select all gates and refuse to claim archive
immutability without the required baseline.

The same `RegistryStack CI` workflow runs every gate daily at 22:37 UTC,
including immutable archives and both Linux client release recipes. Maintainers
own failures of this full regression sweep. A manual workflow run defaults to
the same full sweep; turning off `full` compares the chosen ref with main.
Periodic archive reconstruction validates current locked bytes, while event
runs additionally compare the lock against their actual change baseline.

### Change review

Every pull request should make the review path clear:

- Explain the user-visible or operator-visible impact in the pull request
  summary.
- Keep changes scoped to one owning area whenever practical.
- Call out release, security, migration, compatibility, privacy, or governance
  concerns in the pull request notes.
- When a change is breaking, add a `- BREAKING:` line under `## Unreleased` in
  the owning `products/<product>/CHANGELOG.md` with the concrete migration
  steps, confirmation command, and (for configuration changes) a before-and-after
  example so the release author can record the matching release-note section and
  release manifest `warnings` entry (see `release/OPERATIONS.md`).
- Run the checks that match the changed files, or state exactly which relevant
  check was skipped and why.
- Include tests for major functionality and bug fixes. If a test cannot be
  added, explain why in the pull request.
- Treat changes to authentication, authorization, assertion evaluation or
  signing, audit integrity, release provenance, deployment defaults, or data
  minimization as security-sensitive. These changes need explicit maintainer
  review notes in the pull request description, even when the maintainer is
  also the author. When a change moves a trust boundary, an operator
  obligation, or an accepted residual, update the product's security model
  page on the docs site (`docs/site/src/content/docs/security/<product>.mdx`)
  in the same change.
- Schema and migration code refuses when it would drop rows; it never drops
  them silently. A change that would lose persisted state fails with an error
  that names what would be lost, and the operator decides the next step. Cover
  the refusal with a test. Every retained domain and operational state table
  requires row preservation, and the release upgrade rehearsal checks it for
  the products it rehearses. v0.40.0 does not upgrade
  its predecessor's state in place: an operator applies it to new databases,
  as its release notes state, so it carries no v0.39.0 row forward. BReg's
  fresh installations contain the current caller-scoped replay and verified
  creator structures directly. No installation step converts or discards
  earlier rows. BReg's native Record, Dataset, Action, and Proposal replacement
  is a fresh baseline with no in-place upgrade for retired entity/Request
  packages or state; native package evolution remains covered by its operator
  gates. Casework's review-only replacement is another explicit fresh
  baseline: it refuses retired WorkItem tables without converting or
  deleting their data. Operators drain or cancel old reviews, retain the old
  deployment and audit journal for reconciliation, and install the current
  model in a fresh database. Its current-schema install and backup/restore
  checks replace the unsupported in-place Casework rehearsal. Evidence's
  normalized v0.42.0 baseline likewise requires a newly authored `evidence.yaml`
  project, target, and complete separate authority. Retired split projects
  and bundled authority have no in-place conversion; retain the previous
  deployment and audit, package the current model, and verify a fresh synthetic
  assertion before cutover. Messaging's and Scheduling's v0.42.0 schemas are
  fresh baselines as well: each installs its complete schema as one baseline
  and refuses by name a database whose ledger holds a pre-1.0 version.
  Operators retain the previous database and audit journal for reconciliation
  and apply the current package to a fresh database; messages still queued and
  holds and appointments recorded in the previous database are not carried
  forward. v0.44.0 adds three more: Casework's and Scheduling's schemas each
  start again at a fresh version 200 baseline and refuse by name a ledger
  below version 200, and BReg refuses by name the v0.43.0 attachment
  verification tables at startup, in `bregctl doctor`, and in `bregctl plan`
  and `apply`. The operator path is the same: retain the previous database
  and audit journal, rebuild the BReg package with the current `bregctl test`
  and `bregctl package`, and apply the current package to a fresh database.
  Both v0.63.0 and v0.64.0 start fresh across the stack. Keep the earlier
  installation, its keys, databases and audit history together. Install in
  separate directories with new databases. A product that changes a stored
  format must refuse the incompatible database or package before writing
  and direct the operator to a separate installation. Keep migrations and
  tests for changes within a release.
- A release reads the state every release since the last declared upgrade stop
  wrote. Before 1.0 every release is a stop, so operators upgrade one release
  at a time, subject to the explicit fresh baselines and product exceptions.
  From 1.0, any 1.x upgrades to any later 1.y, with a stop at most every four
  minor releases.
- A stored item that an open case depends on, such as a submission, a review or
  a run, names its format inside itself. Keep its reader until the next stop.
  At the stop, the upgrade converts open items of the old format without loss,
  or `plan` names the ones it cannot convert, with a count and a way on. A
  finished item needs only a reader that can show it.
- v0.40.0 starts fresh: it
  does not upgrade state v0.39.0 wrote in place. It refuses a configuration
  file that keeps a retired key or `apiVersion` and names the replacement
  (`config.removed-key`, `config.retired-api-version`), refuses a BReg or
  Notifications package the earlier release built and a Booking database it
  wrote, and is applied to new databases; the BREAKING sections of its release
  notes give each step. v0.40.0 does not upgrade v0.39.0 state in place;
  apply to a new database. From v0.40.0 onward keep everything the previous
  release could have written to a database, package, configuration file or
  local state readable. Exceptions are the BReg, Casework, Evidence,
  Notifications and Booking baselines above, the Evidence v0.48.0 transition
  below, and the stack-wide fresh installations at v0.63.0 and v0.64.0.
  Do not add code that reads,
  upgrades, or refuses by name the state of an older release.
  Remove such code in the release after the stop that needed it, with a BREAKING entry in
  the product changelog. The removed-key and retired-`apiVersion` tables of
  the configuration conventions are the one standing exception: CFG-CHANGE-2
  in [`CONFIG-CONVENTIONS.md`](products/platform/CONFIG-CONVENTIONS.md) keeps
  each refusal until its format's next stable version.
  `FORWARD_PATH_FLOOR` in `release/scripts/rehearse-upgrade.py` sets the
  earliest predecessor for the [upgrade rehearsal](release/OPERATIONS.md#rehearse-the-upgrade-from-the-previous-release).
  For the historical Evidence transition from v0.48.0 to v0.49.0, keep the
  v0.48.0 authority store and the active and sealed files of both audit streams
  byte-intact and readable.
  Use v0.48.0 for authority history and its audit contracts to inspect the JSON
  Lines. Rebuild the
  migrated project and target, activate the regenerated authority in a fresh
  root, and start fresh service and activation audit streams. From v0.49.0,
  Evidence and Notifications continue their retained state.
  [`api-stability.mdx`](docs/site/src/content/docs/reference/api-stability.mdx)
  states the promise for operators.

## Dependency Changes

New or changed release dependencies must follow the
[`Dependency Vetting Policy`](release/notes/dependency-vetting-policy.md).
Document why the dependency is needed, whether it is runtime or tool-only,
license and advisory status, feature selection, transitive impact, and any
accepted risk with a review trigger.

Git dependencies require an immutable commit pin, a rationale, and a documented
review trigger. [`external/README.md`](external/README.md) records the retired
Crosswalk input and the review required before any reintroduction.

A Rust toolchain update changes `rust-toolchain.toml` and every workflow that
names the toolchain, in the same pull request. The workflows under
`.github/workflows/` pin it by version (for example the `RUSTUP_TOOLCHAIN` of
the path classification step in `ci.yml`), and `test_ci_changes.py` fails
while the classification pin differs from `rust-toolchain.toml`.

For new Rust YAML parsing or serialization, use the workspace-pinned
`serde_norway` dependency. Do not introduce a direct `serde_yaml` dependency
without an approved compatibility or security rationale.

## Scope

Keep changes focused on the owning area:

- `crates/` for Rust crates and runnable binaries.
- `products/` for product-owned specs, schemas, examples, fixtures, and check
  scripts. Prose stays there only when a machine reads, parses, embeds, or
  ships that exact file, or as a short companion README beside consumed
  examples, fixtures, or packs. Each product keeps its `README.md`,
  `AGENTS.md`, and `CHANGELOG.md`. Write adopter and operator documentation as
  pages in `docs/site/`.
- `docs/site/` for the public documentation site.
- `release/` for public release manifests, schemas, notes, and tooling.

Private planning, release evidence that is not already public, credentials,
hosted deployment details, and internal review notes do not belong in this
repository. BReg, Casework, Documents, Evidence, Notifications,
Document Generation, and Booking each publish a security model page on the docs site
(for example [BReg](https://docs.registrystack.org/security/breg/)): trust
boundaries, operator obligations, and accepted residuals. Other products
record security invariants in their own contracts
(`contracts/security-invariant-matrix.yaml`).

## Issue Labels

Public GitHub issue labels can help identify scope and priority. Start with:

- [`enhancement`](https://github.com/registrystack/registry-stack/issues?q=is%3Aissue%20is%3Aopen%20label%3Aenhancement):
  product, docs, or release improvements.
- [`criticality:p3`](https://github.com/registrystack/registry-stack/issues?q=is%3Aissue%20is%3Aopen%20label%3Acriticality%3Ap3):
  lower-risk work that is usually safer for first contributions than release or
  security-critical changes.

If an issue looks too broad, ask for a smaller slice before opening a pull
request.

## Before Opening A Pull Request

Run the checks that match the files you changed. The full current gate is in
`.github/workflows/ci.yml`.

Every change proposal or pull request for major new functionality MUST add
tests for the new functionality to an automated test suite. The test coverage
must exercise the behavior at the lowest practical level, such as Rust unit or
integration tests, Python unittest coverage for scripts, Node test coverage for
docs or UI scripts, or an existing product-specific automated suite. If a
maintainer determines that a change is not major new functionality, the pull
request should say so in the testing notes.

Major bug fixes should include the smallest relevant automated test, fixture,
or docs check that proves the behavior. If a change is documentation-only, say
so in the pull request checks section. If a code change genuinely cannot be
tested, explain the reason and the manual or review evidence used instead.

Rust workspace:

```bash
cargo metadata --locked --format-version 1
cargo fmt --check
cargo check --locked --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo deny check
```

Ordinary build and test scripts honor the compiler wrapper configured in Cargo
or supplied through `RUSTC_WRAPPER`. Leave the variable unset to use Cargo's
configuration, or set it explicitly to select a wrapper. An explicit
`RUSTC_WRAPPER=""` disables that wrapper; isolated proof scripts may do this
intentionally.

Keep one stable `CARGO_TARGET_DIR` per worktree while iterating, and do not
share a writable target directory between worktrees. Reusing that directory
avoids rebuilding unchanged artifacts. A compiler cache can help when outputs
must be rebuilt, but does not guarantee reuse across worktree paths. Keep
active build outputs until their consumers finish.

On macOS, the workspace's FIPS build of AWS-LC is a dynamic library in Cargo's
fingerprinted build output. Product gate scripts prepare the exact directory
from Cargo's `build-script-executed` message before they execute a built binary,
so they need no manual loader configuration. For a direct development run,
prefer `cargo run`. To execute `target/debug/<binary>` yourself, source the same
helper in that terminal and build through it first:

```bash
. scripts/cargo-runtime-library-path.sh
registry_cargo_build "$PWD" --locked -p registry-caseworkctl
./target/debug/caseworkctl --version
```

The helper exports `DYLD_FALLBACK_LIBRARY_PATH` into the shell that calls it, so
run it in your current shell, not in a pipeline or subshell: the variable is
lost when that shell exits, and the binary then aborts at start-up. Pass every
package whose binaries you will run in the one build; a build whose messages
name more or fewer than one AWS-LC FIPS output is refused.

Do not disable the workspace `fips` feature, force a static AWS-LC FIPS build on
macOS, or select a dylib by globbing `target/*/build`: those approaches either
weaken the production-equivalent crypto path, fail on macOS, or can select a
stale module. A gate binary override such as `CASEWORKCTL_BIN` or `RELAYCTL_BIN`
must be independently runnable, including any runtime libraries it needs.

The root gate runs the full `cargo deny check`, advisories included. Open
RUSTSEC advisories with no upstream fix are ignored in `deny.toml` with a
scoped rationale and a review trigger; a newly published advisory fails CI
until it is fixed or gets its own documented ignore.

Registry Notifications product checks:

```bash
products/notifications/scripts/check-checkpoint.sh
products/notifications/scripts/check-contracts.sh
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_migrate
```

The Notifications PostgreSQL suites fail, rather than skip, without
`NOTIFICATIONS_TEST_DATABASE_URL`; point it at a server whose databases you can
discard.

Document Store product checks:

```bash
products/documents/scripts/check-checkpoint.sh
products/documents/scripts/check-contracts.sh
DOCUMENTS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-documents --features postgres-test \
  --test postgres_startup --test postgres_operator --test postgres_operator_reads \
  --test postgres_operator_actions --test postgres_documents --test postgres_s3 \
  --test postgres_signed_in_reader \
  --test postgres_hooks
DOCUMENTS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-documentsctl --features postgres-test --test postgres_cli
cargo build --locked -p registry-document-generation
DOCUMENTS_TEST_DATABASE_URL=<disposable database> \
  REGISTRY_DOCUMENT_GENERATION_BIN="$PWD/target/debug/registry-document-generation" cargo test --locked \
  -p registry-documents --features postgres-test --test postgres_journey
```

The Document Store PostgreSQL suites fail, rather than skip, without
`DOCUMENTS_TEST_DATABASE_URL`, and `postgres_journey` also fails without
`REGISTRY_DOCUMENT_GENERATION_BIN`; point the URL at a server whose databases you can
discard.

Release source checks:

These checks require Python 3.11 or later.

```bash
python3 -m unittest release/scripts/test_registry_release.py
release/scripts/registry-release validate release/manifests/registry-stack-beta-28.yaml
release/scripts/registry-release audit release/manifests/import-map-2026-06-24.yaml
release/scripts/check-release-source-model.sh
python3 -m unittest release/scripts/test_check_release_source_model.py
```

Docs checks:

```bash
cd docs/site
npm ci
npm test
npm run check
```

If you cannot run a relevant check, say which command was skipped and why.

## Repeatable Builds And Generated Outputs

Release candidates are built once from an exact protected-main commit, a pinned
Rust builder image, and locked Cargo dependencies in
`.github/workflows/release-candidate.yml`. The candidate records SHA256 hashes,
OCI digests, SBOMs, and scan evidence before publication promotes the exact
bytes. Independent repeatability exercises are scheduled assurance work, not a
duplicate build in every ordinary Beta transaction. Public repeatable-build
evidence is recorded in
[`release/REPEATABLE-BUILDS.md`](release/REPEATABLE-BUILDS.md).

Site reference pages and data are ignored build outputs. Commit their authored
inputs and generators, then run `npm test` and `npm run check` under `docs/site`;
both generate the required outputs from a fresh checkout. See the
[docs contributor workflow](docs/site/README.md#generated-references).
Product-owned generated schemas, the CLI command catalog
`crates/registry-cli-docs/catalog.json`, and checked-in release snapshots still
belong in the source change and must reproduce the same bytes when regenerated.
Do not introduce generators that depend on
wall-clock time, unordered traversal, ambient local paths, network responses, or
unlocked dependencies unless the generated output is normalized or pinned so the
same source can reproduce it exactly.

## Security Reports

Do not open public issues or pull requests for suspected minimum-disclosure
failure, auth bypass, audit redaction failure, source connector data leakage,
signing key handling bugs, or other vulnerabilities. Follow
[SECURITY.md](SECURITY.md).
