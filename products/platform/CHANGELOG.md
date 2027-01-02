# Changelog

## Unreleased

- BREAKING: v0.64.0 requires a separate installation. Keep v0.63.0 and its
  data together. Use new databases and separate installer directories.
  Check `rstack --version`, `rstack components list` and `rstack doctor` before
  you send traffic to the new installation.

## 0.63.0

Install v0.63.0 from scratch in separate directories with new databases.
There is no supported upgrade from v0.62.0. Do not run `rstack update`
from v0.62.0 or run the installer over that installation.

- In `dev.yaml`, `preview.actors.<name>.documents` lets a page reserve a
  document, upload its bytes, view it and read the content of one version.
- With a call context signing key, Session signs a `Txn-Token` for every direct
  page call to a module that declares `product: documents`, also while no party
  is chosen. It names the person and the issuer they signed in with.
- BREAKING: `registry-session` requires `callContext.signingKeyRef` when
  people who sign in at an outside provider reach a module that declares
  `product: documents`. `check` and startup refuse the file without it, with
  `platform.session-runtime.call-context-key-missing`. Add the key as
  [Configure call context signing](../../docs/site/src/content/docs/configure/session.mdx#configure-call-context-signing)
  describes, then set `authentication.callContext` in the Document Store. Do
  both before the first of these people signs in. `check` and startup note the
  store's setting, `check --format json` as `documentStore`.
- `rstack identity generate thunderid` accepts `roles: []` for accounts and Session apps that need no permissions, so an office with only open Flow pages can omit `roles` from `service.yaml`.
- Session has modules for Flow. A module that declares `product: flow` is
  reached from a function with its service role, and Session signs the person who
  called into the `Txn-Token` of that call, with an identifier for this one
  context (`jti`) and whether the person signed in at an external provider
  (`rctx.signInExternal`). It also names the issuer of the person's product
  tokens (`rctx.productIssuer`). If the person acts for a party, the
  context and the audit entry name the party too, without a
  `Registry-Acting-For` header. Service calls to other products are unchanged.
  `rstack service check` and `registry-session check` refuse Flow under
  `asCaller`, because Flow takes no token of a person. For the same reason
  Session requires `signIns: []` on a Flow module.
- BREAKING: A page function that names roles admits only a person who holds one of them. Every page entry needs `roles`, and `[]` admits everyone on the listed sign-ins.
- A function learns which party a person chose to act for. On a page call,
  `ctx.chosenParty()` gives the register and ID of the party of that call, or
  `null` when the person acts in their own name. A function that does not call it
  behaves as before. Session does not check the mandate, so a function that
  writes as the service must have a register check it. Generate the gateway
  configuration with v0.63.0. With an earlier one, the call throws
  `function.party-unknown`.
- Session's audit marks a `function-swap` with `actingForOmitted: true` when the
  person acts for a party and the product, called as the service, did not learn
  it.
- `signIns: []` closes a module to every signed-in person also when a page,
  machine or webhook function reaches it with its service role. Only a public
  function or a development preview could use such a module before. Session still
  refuses it when a function lists the module under `asCaller`.
- Session refuses a sign-in at a separate provider if the `iss` claim of an
  exchanged product token is not `issuer.id`, letter for letter.
  If such sign-ins stop, set `issuer.id` to the name that the issuer writes
  into its tokens.
- `@registrystack/client/products/flow` is a typed client for Flow. Like the
  Notifications client, it is for servers and functions only.
- BREAKING: A function in `service.yaml` can reach Flow. List `flow` in its
  `asService.products` when the service has one Flow project, or the project ID
  when it has several, and give the role a `flow` access profile. A public
  function still reaches only BReg and Booking. The generated client has a
  `flow` member, so `flow` is now a reserved name. This affects services with a
  BReg project or an additional Evidence project called `flow`, and with a Flow
  project whose name is reserved or gives the same client member as another
  project.
  - Migration: give the project another ID in `service.yaml` and use it in the
    function lists, in role access profiles and in `dev.yaml`.
  - Confirm: `rstack service check service.yaml` passes.
  - Before:
    ```yaml
    products:
      breg:
        projects:
          flow: {path: registry}
    ```
    After:
    ```yaml
    products:
      breg:
        projects:
          river-flow: {path: registry}
    ```

- `rstack dev` can send Casework task events to a webhook function of the same
  service with `bindings.caseworkHooks`. The new `task-notices` example turns
  them into emails through Registry Notifications.
- Fixed: a preview that serves a review page and has only webhook or machine
  functions now starts. Before, it was refused because it looked for a page
  function.

- BREAKING: `rstack dev check` and `rstack dev start` refuse mistakes that
  before only stopped a run once its services were up:

  - A step of the `journeyFile` that expects success but calls a path the BReg
    project does not serve, sends a body member that path does not take, or
    leaves out one it requires, such as the `preconditions` of an Action that
    changes a stored Record. The message lists the paths or members that are
    valid. Use the `apiName` of a field, or its `id` in camel case when it has
    none.
  - A step of the BReg project's `tests/journeys.yaml` that states another
    `claims.principal` than the subject of its test person, when the run signs
    the tokens itself.
  - A Casework project whose review policies all read the BReg project through a
    context provider, while `dev.yaml` has no
    `bindings.caseworkContextProvider`.
  - A step that expects Booking to hold, book or change an appointment in a run
    that issues no task grant.

  Correct the step or add the binding the message names. The checks of a
  request to BReg or Booking leave a step that expects a refusal alone.
- `rstack dev check` says when a run with Booking has nothing that issues a task
  grant, so it can show free times but cannot book. The JSON report has
  `bookingTaskGrants: none-issued`.
- BREAKING: `registry-mcp` replaces `breg-mcp` and is now part of numbered
  releases. It stays experimental. It serves the same seven citizen tools
  through a binding of type `breg`. Start `registry-mcp` where you started
  `breg-mcp`, and change any client rule that matches the server name.

  It refuses a `BRegMcpRuntimeConfig` file and lists the changes. Write
  `apiVersion: id.registrystack.org/formats/platform/mcp-runtime/v1alpha1` and
  `kind: PlatformMcpRuntimeConfig`, and add a `name`. Move `registry`,
  `exchange` and `service` under `provider` of one entry of `bindings`, with
  `type: breg`, and give that entry a `name` and its `tools`. Rename
  `rateLimits.perCitizen` to `rateLimits.perPrincipal`. Set `logLevel` in the
  file, because `BREG_MCP_LOG` is not read.

  Under `roles` in `service.yaml`, write the `accessProfiles` key `mcp` instead
  of `breg-mcp`. A project in `service.yaml` cannot have the ID `mcp`.

  Audit entries use the schema `registry-mcp.tool-call/v1`, the event
  `mcp.tool_call` and new pseudonyms, so do not match people across the change.

- BREAKING: Use `booking`, `document-generation` and `notifications` for
  components, Session products and local IDs. In `service.yaml` and
  `dev.yaml`, replace the fixed fields `products.scheduling`,
  `products.render` and `products.messaging` with `products.booking`,
  `products.documentGeneration` and `products.notifications`. Use
  `externalBooking` for the external task grant. The `audiences` and
  `accessProfiles` maps refer to local IDs. For example, write
  `documentGeneration: {path: letters}` under `products` and
  `document-generation: [render]` under `accessProfiles`.

  Before regenerating a client, run `rstack service plan service.yaml` on a
  copy. Give any conflicting register a distinct service project ID and
  update its references. Keep external audiences and connection names.
  Review each explicit permission and issue credentials before starting
  writers. Leave the old project state directory, database volume, audit
  streams and key files with their installation. The original `.schedulingctl`
  and `.messagingctl` file suffixes still identify operator audit streams.
  Use the matching tool to stop an existing dev run. Start a separate one
  for v0.63.0.

- BREAKING: Service declarations and Session no longer accept Coordinator
  projects or function callers. Keep any installation that still serves open
  cases on its original version. New Flow projects start separately.
  There is no case migration.

  For an independent service, work on a copy of the source. Remove the retired
  project and its exclusive functions. Remove the corresponding runtime entries,
  caller keys and development bindings. Keep the existing permissions of
  other callers. For example, a function that already allowed a machine
  caller can retain it.

  ```yaml
  # Before
  callers: {machine: {roles: [dhis2-publisher]}, coordinator: {}}
  ```

  ```yaml
  # After
  callers: {machine: {roles: [dhis2-publisher]}}
  ```

  Check the revised file with `rstack service check service.yaml`. Verify
  each retained caller in the access report before starting the service.
  The [publisher example](examples/service-previews/dhis2-publisher/service.yaml)
  shows a machine caller with this role.

- The `delegate-invitation` example allows one `person-account` for each person
  and principal. To restore an ended link, set `active` on the existing Record
  instead of creating a second one.
  If you copied the project, add the same unique constraint. `bregctl apply`
  fails while the register holds two links for one person and principal, so
  correct each such pair before you apply. `bregctl plan` does not report them.
  The example lets nobody delete a link. As the registrar, change `principal` on
  the ended Record, or on one of two ended Records, to a value that no sign-in
  uses. After a failed `apply`, BReg does not serve until you run
  `bregctl migration reconcile --apply` with the same package and start BReg
  again. Then correct the links and apply once more.
- `service.yaml` accepts several Casework projects under
  `products.casework.projects.<id>.path`. One project under
  `products.casework.path` keeps its names, plan and generated client. With
  several, each role, `asCaller` and `asService` names a project by its ID. A
  role that says only `casework` is refused with
  `rstack.service.role-project`, so it never reaches the cases of an
  office it does not name. `rstack service plan` finds the project that
  declares each review policy, and refuses a policy that two of them declare
  for the same reviews (`rstack.service.review-policy-ambiguous`). The
  generated client has one member for each project, and its server and page
  options need a `routePrefix` for each. `rstack dev` still starts one Casework
  project and names the projects when a service has several. An earlier
  `rstack` cannot read a file that uses this form.
- BREAKING: `accessProfiles` in `service.yaml` has one key for each project.
  A service with several BReg or Evidence projects uses each project ID.
  The access report, `rstack service check` and `rstack dev`
  all read the profiles under this key. You notice this if:
  - a service has several BReg or Evidence projects, and a role says only `breg`
    or `evidence`. It is refused with `rstack.service.role-project`.
  - a role names the only project of a product by its ID. `rstack service check`
    now refuses it with `identity.deployment.unknown-product`, as
    `rstack dev check` does.
  - a project has the name of another product as its ID, for example an Evidence
    project called `breg`. It is refused with `rstack.service.product-id`.

  Migration: with several projects, replace the product name with the ID of each
  project the role needs. This includes the project that was there first:

  ```yaml
  # Before
  products: {breg: {projects: {births: {path: births}, land: {path: land}}}}
  roles: {clerk: {actorKind: human, accessProfiles: {breg: [staff]}}}
  ```

  ```yaml
  # After
  products: {breg: {projects: {births: {path: births}, land: {path: land}}}}
  roles: {clerk: {actorKind: human, accessProfiles: {births: [staff], land: [staff]}}}
  ```

  With one project, write the product name in place of its ID, for example `breg`
  in place of `births`. Rename a project that has the name of another product,
  also under `audiences` in `dev.yaml` and in `asCaller` and `asService`. A Flow
  project that uses a role for one of several projects takes the project ID as
  its provider alias. In a hosted deployment, use the same names under
  `audiences` in the deployment file.

  Confirm: `rstack service check service.yaml` passes, and
  `rstack service access-report service.yaml` lists the profiles you expect.
- Fixed: `rstack identity generate` accepts `asService.products: [casework]`
  when `service.yaml` names the only office by a path. It refused the function
  with `identity.deployment.unknown-function-product`.
- `rstack identity generate` accepts a function with
  `asService.products: [document-generation]`. It refused every such function
  with `identity.deployment.unknown-function-product`, because `service.yaml`
  names the project under `products.documentGeneration`. The function's client
  gets the scopes of the `document-generation` profiles that its role lists.
- `rstack service plan` reports every pair of a reviewed BReg Action and a
  Casework policy. Before, a second pair was refused with
  `rstack.service.review-ambiguous`. A service with one pair keeps
  `reviewWiring` in the JSON plan. A service with several has the list
  `reviewWirings` in its place. Actions can share a review authority when all
  their policies are in one Casework project. An authority that is also used by
  an Action with a policy elsewhere is refused with
  `rstack.service.review-authority-shared`, because one runtime binding would
  send both reviews to the same project.
- `rstack service check`, `rstack service plan` and `rstack dev check` give the
  warning `rstack.service.review-policy-elsewhere` when no Casework project of
  the service declares the policy that decides a reviewed BReg Action, and also
  when the service has no Casework project. An office outside the service can
  decide it, so `--deny-warnings` does not fail on this warning. When a project
  cannot be explained, `rstack.service.review-policies-not-compared` names it,
  and `--deny-warnings` fails on that one.
- Fixed: `rstack service check` and `rstack service plan` no longer warn about a
  role that names a system outside the service, under `partner` or under the name
  of its connection in a Flow project. Flow needs this entry. Any other name
  that is not a project of the service still gives the warning.
- Fixed: `rstack dev` and `rstack identity` accept the same role. They refused it
  with `identity.deployment.unknown-product`, so a service with a role for an
  outside system could not start in development or generate its identity
  configuration. The name of a connection is accepted when `service.yaml` lists a
  Flow project, and `rstack service check` compares the name. A role that a
  person or client holds still needs identity facts for each product it names.
- Fixed: when an `RSTACK_..._BIN` variable names a file that does not exist,
  `rstack service check`, `rstack service plan` and `rstack dev` name the
  variable instead of saying that the tool is not installed. When an owning tool
  does not finish in time, they say so instead of advising to compare releases.
  The codes and exit codes stay the same.
- BREAKING: `rstack service access-report` shows the store collections that a
  function receives, and `--since` and `--against` show a collection that is
  added or removed. You notice this if a function has `store` and you keep
  `access-report.txt` or a JSON report: the kept text is refused as out of date
  (`rstack.service.access-report-stale`), and a comparison with the earlier JSON
  report lists each collection as added.

  Migration: read the difference with `rstack service access-report service.yaml
  --since HEAD`, then write the kept text again with `rstack service
  access-report service.yaml --write`. Save the JSON report again.

  Confirm: `rstack service check service.yaml` passes.
- BREAKING: a warning that the owning tool gives about a project reaches the
  service report. `rstack service check` and `rstack service plan` give one
  warning for each such project, `rstack.service.project-warnings`, with the
  number of warnings and the command that shows them. You notice this if you use
  `--deny-warnings`: it now fails on them. A warning that the project accepts,
  that is advisory or that is about the deployment posture is not counted.

  Migration: run the command in the warning and correct the project, or accept
  the warning there if its tool allows that.

  Confirm: `rstack service check service.yaml --deny-warnings` passes.
- BREAKING: `rstack service check` compares the review connections of a
  service as `rstack service plan` does. You notice this if a Casework policy
  pins a review context that the BReg project no longer exports
  (`rstack.service.review-contract`), or a BReg Action selects a version,
  digest or source that the policy does not have
  (`rstack.service.review-unresolved`). It also finds a policy that two projects
  declare, a review authority that two offices share, and a reviewed Action that
  no person may submit. The check passed such a service before, and Casework
  then refused its reviews. The limits of a local run stay with
  `rstack service plan` and `rstack dev`.

  Migration: when the Action changed, run this command, read what it shows, and
  run it again with `--apply`. When the selection is wrong, correct
  `review.policy` or `review.source` in the BReg Action.

  ```sh
  caseworkctl provider refresh CASEWORK_PROJECT --provider-id PROVIDER \
    --breg-project BREG_PROJECT --action-id ACTION
  ```

  Confirm: `rstack service check service.yaml --deny-warnings` passes.
- `rstack service plan --declaration-only` gives a plan from `service.yaml`
  alone. It starts no product tool, so it works while a project has a fault or a
  tool is missing. Its JSON report has `"projectsChecked": false` and leaves out
  the review connections. Without the option nothing changes.
  `rstack service capabilities` names the option under `planOptions`.
- A diagnostic in a report can have `advisory: true`. It marks a warning that a
  correct project can keep, and `--deny-warnings` does not fail on it. The
  member is left out of every other diagnostic. Only the checking command sets
  it, never a project file.
- `rstack dev` connects several review pairs. `dev.yaml` accepts
  `bindings.bregReviewAuthorities` and `bindings.caseworkContextProviders`,
  with one entry for each authority and provider of the plan. Each entry has
  its own machine identity and credentials. A missing entry, an unknown entry
  or an identity that two entries share is refused. A status identity that can
  also use the status profile of another pair is refused as well. The single forms
  `bregReviewAuthority` and `caseworkContextProvider` do not change.
- BREAKING: `rstack service check` and `rstack service plan` run the offline
  check of every project that the service names, with the tool that owns it.
  Before, they accepted a service whose project its own tool refuses. They now
  exit 1 with `rstack.service.project-refused` for each such project and name
  the command that shows the owner's findings. They exit 3 with
  `rstack.service.project-check-failed` when a tool gives no compatible report.
  One run reports the findings of every part of the check. The commands also
  compare the access profiles of the service's roles with the ones the BReg,
  Casework and Notifications projects declare, and refuse a profile that no
  named project has (`identity.deployment.unknown-profile`).

  A tool that is not installed is the warning
  `rstack.service.project-not-checked`. A role that names no project of the
  service is the warning `rstack.service.profiles-not-compared`.
  `--deny-warnings` refuses both, and `service plan` accepts that option too.
  `service plan --format json` lists its warnings in `diagnostics`. The output
  names the products whose role profiles were not compared, because their
  offline check does not state them (`profilesNotCompared` in JSON). Check
  those roles with `rstack identity check`.
  - Migration: install the tool of each product the service names, for example
    with `rstack install flow`, or set the variable the warning names. Run the
    command in each refusal and correct the project or the role.
    The tools check for production unless `REGISTRY_STACK_POSTURE` is
    `development`.
  - Confirm: `rstack service check service.yaml --deny-warnings` passes.
- BREAKING: `rstack service check` and `rstack service plan` compare the
  provider contracts of each Flow project with the BReg and Casework projects
  of the service. A contract that `flow export` wrote for another version of a
  register or policy is refused with `rstack.service.action-contract-outdated`.
  The message says which Action or policy has changed, or that only something
  else in the register has. A contract that names no version is the warning
  `rstack.service.action-contracts-not-compared`. So is a contract for a project
  that the service does not have, but `--deny-warnings` does not fail on it,
  because another office can own that project.
  This covers record reads, immediate Actions, proposal steps, questions and
  decisions. The warning for a contract without a version says whether
  `flow export` can write it.
  - Migration: review the change, then write the contract again with the
    `explain` and `flow export` commands in the message, and run `flow test`.
  - Confirm: `rstack service check service.yaml --deny-warnings` passes.
- BREAKING: `rstack service check` and `rstack service plan` compare the values
  that Flow steps send to documents and messages with the templates of the
  Document Generation and Notifications projects of the service. They export
  the templates to a private temporary directory and run
  `flow check --template-contracts`. A step whose values the template does not
  accept is refused with `rstack.service.template-values-refused`. Names that
  only an installation can connect are the warning
  `rstack.service.template-names-differ`. A template, or a version of one, that
  the service does not have is the warning
  `rstack.service.templates-not-compared`. `--deny-warnings` does not fail on
  it, because another office can own the template. When Flow cannot use the
  exported templates, the same warning gives Flow's code for the cause, and
  `--deny-warnings` fails on it.
  - Migration: run the commands in the message, and correct the provider
    contract and the process, or the template.
  - Confirm: `rstack service check service.yaml --deny-warnings` passes.
- `registry-language-server` answers a question about one function, role or
  profile whatever the size of its service. Before, a service with more than
  512 links was refused. An answer that is too wide is cut, with the status
  `partial` and a reason. A selection can hold at most 8,192 files and 16 MiB, and each
  project at most 1,024 documents. A deeply nested Flow process no longer
  stops the language server.
- `rstack dev` runs a service that also names Flow projects. It starts the
  other products and leaves Flow out. `rstack dev start` runs `flow check` on
  each Flow project, and the start report and `rstack dev status` show the
  result and that the project is not started. A refused Flow project does not
  hold up the other products. `rstack dev check` also runs `flow test`, and
  refuses the plan when a Flow project or its examples do not pass. A role's
  Flow access profiles are not issued in the run. A service with only Flow
  projects is refused, with the command that tries its examples.

- `registry-platform-yaml`: a read reports every format mistake in a document
  at once. Before, it reported every unknown key but only the first value it
  refused, so a file with four wrong values took four runs. A mistake that
  only follows from another one is not reported. Some mistakes in a mapping or
  list are reported only after you correct another one there. A YAML syntax
  error, a wrong `apiVersion` or `kind`, a number too large to represent, or a
  `${...}` expression where none is allowed still stops the read, so correct it
  and check again. A read stops after more than 100 problems and says that there
  may be more.
  `Reader::read_for_rewrite` and `Document::decode_rewritten` give the same
  report for a product that expands shorthand before decoding.
- `registry-platform-config`: a check without `--environment` reports the
  other mistakes in a runtime file beside
  `platform.runtime-config.check-incomplete`. Before, it stopped at the member
  holding the expression.
- `registry-platform-audit`: a writer that closes releases its stream lock at
  once. Before, a process that was starting a child at that moment could be
  refused with `sink-locked` when it opened the stream again. A write that is
  still running keeps the lock until it ends, as before.
- On Linux, `rstack dev` keeps each loopback port it chose reserved until the
  product or application on it has stopped. Before, another program could take
  the port just before the start, which then failed with `EADDRINUSE`.
- `registry-platform-activation`: `stray_authority` also answers a default
  privilege that grants the runtime role `TRIGGER` on new tables, for a plan as
  for an apply. `default_trigger_grant` takes the layout and an optional role and
  replaces `default_trigger_grant_to_current_user`. Added: `owns_ledger` and the
  `refusal_codes!` macro.
- The generated schemas refuse a URL whose port is no port, a listener `bind`
  that is no address and port, a query or fragment in a hook destination URL and
  a CIDR prefix above the address length. The commands already refused them, but
  an editor accepted them.
- `rstack dev` refuses an `issuer` with a space before or after it, or with a
  backslash, as its schema states.
- BREAKING: Session refuses protocol and issuer-owned names in
  `me.claims`. If the browser needs a person attribute under a reserved
  name, rename the attribute at the issuer and in `me.claims`. Keep `sub`
  for the subject. The default list needs no change.
- BREAKING: `registry-session gateway envoy --verify-assembled` reads a member of
  the Envoy file as data by its place, not by its name alone. A filter or a map
  entry named `metadata`, `filter_metadata`, `typed_filter_metadata`,
  `json_format` or `static_layer` is configuration, and gets the same rules as one
  with any other name. So does the content of `typed_filter_metadata`. The
  verifier therefore refuses a `TypedStruct` in `typed_filter_metadata`, and a
  capital letter in a key outside the members that the
  [Session guide](https://docs.registrystack.org/configure/session/) lists, for
  example in a value of the `set_metadata` filter or in the `filter_metadata` of a
  per-route `fault` configuration. It now accepts capital letters in the
  `typed_json_format` of a file access log and, with a functions or review door,
  any `@type` in all the listed members.
  - Migration: write the typed message itself in place of a `TypedStruct`. Write
    Envoy's fields in snake_case. Write a key of your own in lower case, also
    where it is read. For any other finding, change the member that it names.
  - Confirm: `registry-session --runtime-config <runtime.yaml> gateway envoy
    --verify-assembled <envoy.yaml>` passes.
  - Before:
    ```yaml
    metadata:
      typed_filter_metadata:
        example.side:
          "@type": type.googleapis.com/xds.type.v3.TypedStruct
          type_url: type.googleapis.com/google.protobuf.StringValue
          value: { value: blue }
    ```
    After:
    ```yaml
    metadata:
      typed_filter_metadata:
        example.side:
          "@type": type.googleapis.com/google.protobuf.StringValue
          value: blue
    ```
- BREAKING: `registry-session gateway envoy --verify-assembled` requires a list
  in the lists that the check reads by place: `listeners`, `clusters`, `layers`,
  `filter_chains`, `filters`, `http_filters`, `access_log`, `upgrade_configs`,
  `mappers` and `request_mirror_policies`. It refuses a single object there, and a
  list inside the list, and names the member and its place. An empty (null) list
  is accepted. It reads a number and a boolean written as text, and a cluster
  `type` by its number, as Envoy does. It refuses a port or a status in another
  form, such as a quoted hexadecimal number. In a file whose name does not end in
  `.yaml` or `.yml`, which Envoy reads as JSON, it refuses a backslash in single
  quotes.
  - Migration: write a list, also for one entry. Write a text that has a backslash
    in double quotes, with each backslash doubled. Write a port and a status in
    decimal digits. Verify the file under the name that Envoy reads.
  - Confirm: `registry-session --runtime-config <runtime.yaml> gateway envoy
    --verify-assembled <envoy.yaml>` passes.
  - Before:
    ```yaml
    access_log:
      name: envoy.access_loggers.stdout
    ```
    After:
    ```yaml
    access_log:
      - name: envoy.access_loggers.stdout
    ```
- BREAKING: `registry-platform-audit`: `AuditDestinationError` states each refusal
  once for every product. Its text names `retentionDays`, as runtime files do, and
  never a configured value. `member`, `pointer` and `suggested_action` give the
  member and the fix. `basename_diagnostic` is removed, and so is the `stream` field
  of `PathNamesReservedCompanion`. `FileOnlyField.field` holds `retentionDays`, before
  `retainDays`. This concerns Rust code that uses the crate; runtime files do not
  change.
  - Migration: replace `error.basename_diagnostic()` with `error.to_string()`,
    `error.pointer()` and `error.suggested_action()`. Remove `stream` from patterns
    on `PathNamesReservedCompanion`. Compare `FileOnlyField.field` with
    `retentionDays`.
  - Confirm: `cargo check` of your crate passes.
  - Before: `if let Some((text, action)) = error.basename_diagnostic() { … }`
    After: `let (text, action) = (error.to_string(), error.suggested_action());`
- Refusals of the `audit` block of `registry-session` and `registry-mcp` state the
  rule and what to write instead. `registry-mcp` names the member to correct instead
  of `/audit` alone. For `registry-session`, a missing `retentionDays` is reported at
  `/audit`, with its line, and a `rotateBytes` out of range, or a file name that
  cannot be used, at that member instead of `/audit`. The codes stay the same.
- Fixed: a migration of the Session database stops after 5 seconds when another
  session holds a lock on one of its tables. Before, it could wait without limit
  and block every query that came after it. The error names the lock. End the
  other database session and start `registry-session` again. Nothing is changed
  until then.
- Fixed: `registry-compact` and `registry-service-runtime` log at every level when an
  event hook delivery is blocked or its payload is about to expire. `registry-compact`
  and `registry-mcp` log when a development posture loads a secret file that
  production refuses. Before, the log filter hid these warnings.
- With `--asset-dir`, the installer and `rstack` name every missing file of a
  step at once. The files of the components follow once the release manifest is
  there. Before, they named one file for each attempt.
- Fixed: `rstack dev check` refuses a BReg project without `tests/journeys.yaml`
  and a canonical review project that is not paired, as `rstack dev start` does.
  Before, it called them valid.
- `rstack <product> --help` prints the usage line, the arguments, the
  descriptions, the defaults and the allowed values of a command. Before, it
  listed only names.
- Fixed: the service client that `registry-generate` writes passes the type check
  of Deno. Before, Deno stopped with `TS7017` at the check that keeps the server
  client out of a page. The check itself is the same.
- `rstack dev start` says how to keep the data when a change of a BReg project
  needs a reviewed migration. Before, it named only `--clean`, which deletes it.
- Fixed: when a product tool refuses, `rstack dev` names its errors. Before, it
  listed the first six codes of any severity, so warnings could hide the only
  error.
- Fixed: `rstack` and its installer download a release behind a proxy that signs
  the traffic again. They trust the certificate authorities of the system trust
  store and of `SSL_CERT_FILE` besides the public ones.
  Certificates are still checked, and so are the signature and the checksums of
  the release. A refused certificate now names both ways out: the trust store, or
  files you download yourself with `--asset-dir`. It also says when the
  certificates of `SSL_CERT_FILE` could not be loaded.
- Before Coordinator retired, `registry-compact` let it finish its longest
  call before stopping. The timeout rose from 15 to 21 seconds with the
  default time for an outside call, and up to 131. `stopSeconds` in the
  answer of `--inspect` followed it.
- Before Coordinator retired, the Helm chart set
  `coordinator.terminationGracePeriodSeconds` to 31 by default and at
  least 25. Previously Kubernetes used its own 30 seconds.
- `registry-platform-dispatch` gives a leased job `claimed_at` and `time_left`,
  so that a consumer can count an attempt on its own clock.
- `registry-platform-yaml`: `circular_reference` finds a `$ref` of a JSON Schema
  that leads back to itself with the same value, or that cannot be followed within
  the schema.
- `registry-platform-httputil`: `BearerToken::caller_digest` tells whether two
  credentials name the same issuer and subject, without showing either.
- Added: `rstack` checks offline that the release workflow of this repository
  signed a release before it installs or updates a program. This covers
  `rstack install`, `rstack update`, `rstack update --dry-run` and the installer
  over an existing installation. If it cannot confirm the signature, it changes
  nothing and names the next step. No option turns the check off.
  - The v0.62.0 launcher does not check the signature. Follow
    [Check a release](../../docs/site/src/content/docs/operate/advanced/check-a-release.mdx)
    before the first installation of v0.63.0.
  - An installation of an earlier `rstack` has no saved signature. `rstack
    doctor` names the command that adds it. The same command replaces a saved
    signature that does not fit.
  - `crates/registry-rstack/install.sh` from a checkout installs v0.63.0 and
    later. For an earlier release it stops before any download and names the
    installer of that release.
  - The JSON reports of install, update and doctor state `publisher` and
    `signed_at`. Install and update also state `warnings`, for example for a
    release that is more than 60 days old. Doctor also states `notes`.
- BREAKING: `rstack update` and `rstack install` with `--asset-dir`, and the
  installer with `--asset-dir` over an existing installation, need the release
  file `registry-stack-vX.Y.Z-SHA256SUMS.sigstore.json` in that directory.
  Without it they change nothing and exit `3`. `rstack install` does not need it
  again once the installation has saved it. A first installation from
  `--asset-dir` goes on without the file, prints `Publisher: NOT CHECKED` and
  names the command that checks it.
  Download the file from the release page and put it beside
  `SHA256SUMS`. From v0.63.0, use the installed version for `vX.Y.Z` in
  `rstack --asset-dir DIR update --release vX.Y.Z --dry-run` (confirm exit `0`
  and `Publisher: checked`).
- Added: `registry-compact --restore-hold PRODUCT` serves a restored product
  without letting it send, retry or erase on its own, also when it is restarted
  after a failure. It holds BReg, Casework, Notifications, Booking
  and the Document Store. `all` holds every served product that sends on its own.
  Held products answer `200` on `/ready`. Before retirement, Coordinator also
  stored its hold in the database until a person released it with
  `coordinatorctl`, even across restarts without the option. It answered
  `503` while either hold stood. After an incomplete restore that could last
  indefinitely, so a liveness probe on `/ready` could repeatedly restart the
  shared process. Any hold beside an Evidence with `credentialStatus` is
  refused. `--inspect` reports `restoreHold`, and the log repeats a warning
  every five minutes. Beside a hold, the warning `NOT HELD` and `sendingBesideHold` in `--inspect` name the
  served products that still send on their own.

The following entries record work on the retired reviewed-notice recipe
and the business-registration recipe. Earlier-release upgrade steps are
for developer rehearsals only. Keep Coordinator cases on their original
installation.

- The reviewed-notice Compose recipe for `registry-compact` had an online backup
  and a restore drill. Both reference recipes let the local PostgreSQL
  superuser copy the cluster, kept 1 GB of write-ahead log (`wal_keep_size`)
  and created new instances with data checksums. The first start with the
  changed Compose file recreated the PostgreSQL container once. Before the
  restored copy started, the drill marked waiting notices with
  `messagingctl messages park-restored` and settled them to avoid duplicate
  delivery. Coordinator and the hooks of BReg and Casework resumed from
  the time of the backup.
- The reviewed-notice recipe for `registry-compact` had steps to serve its
  four products again after a lost server, first without sending. The line
  `REFERENCE_RESTORE_HOLD` in `REFERENCE_ENV` held back every start, in each
  shell and script, until a step removed it. Coordinator stayed held in its
  database until a person released it. The restore drill ran these steps.
- The reviewed-notice recipe for `registry-compact` had `operate`. It ran
  `coordinatorctl` on the running instance as the client `coordinator-operations`.
- The upgrade rehearsal for the retired reviewed-notice recipe had a
  command block for every step. It built the packages outside the running
  instance from its projects, including local changes. It switched the shell
  and Session digest and described recovery from a stopped instance's backup.
  It issued new tokens for the BReg schema test because the installation's
  tokens expired after 30 minutes.
- The reviewed-notice recipe for `registry-compact` kept the instance values
  in `REFERENCE_ENV` and set up a new shell from it. Both backups refused to
  run if the shell named a different project or release. The rehearsal kept
  the original file for recovery and added the four lines missing from the
  v0.62.0 and earlier formats.
- The reviewed-notice recipe checked certificate expiry daily and had a
  tested block to renew certificates on a running instance even after
  expiry. The block also worked with business-registration and OpenSSL 3.0.
- The reviewed-notice rehearsal counted open Coordinator cases with `operate`
  and required them to end first. It included commands to close the work of
  ended cases and erase their contents.
- The business-registration upgrade rehearsal builds the BReg package
  with a tested block that writes new test tokens. The tokens of the installation
  end after 30 minutes, so the schema test refused them after that.
- The reviewed-notice recipe checked when the issuer's two signing
  certificates expired and explained what happened afterwards.

- The Stack Kubernetes operator (`deploy/stack_operator.py`) adopts a physical
  copy: a base backup, a point-in-time recovery, a storage snapshot or a
  promoted standby. `adopt-restored --physical-copy` replaces
  `--backup-receipt`, because such a copy has no receipt. The operator checks
  the database ID, the active package and the activation, says what it cannot
  check, and always runs `claim-adopt` before BReg serves (#2760). Not run on a
  Kubernetes cluster yet, and not with a real physical restore: rehearse it
  before you depend on it. The same holds for the next two changes of
  `adopt-restored`.
- Every adoption runs `claim-adopt`, before BReg serves. If an adoption stops
  after Helm started BReg, run `stop`, then the same command.
  With `--backup-receipt` it refuses a database that its instance claim already
  names, unless the claim is newer than the backup.
- BREAKING: `adopt-restored` refuses values that serve Notifications, for every
  kind of restore, unless `--confirm-messages-settled` states that the messages
  that waited in the backup are settled. Notifications sends the ones that still
  wait. Set `notifications.serve: false`, adopt the copy, mark the messages with
  `notificationsctl messages park-restored` and settle them. Then turn Notifications on.
- `install` of the Stack Kubernetes operator reads the chart once, as `upgrade`
  does. A chart that somebody edits while the command runs no longer changes a
  later step of the same command.
- `deploy/one_host_config.py` refuses `:443` and a port with a leading zero in
  `--public-origin` and `--issuer-origin`, names the option and says what to
  write. Before, Session refused them later and named its own file.
- `deploy/one_host_config.py` refuses an empty entry in a one-line redirect
  list, which it removed without a word, and names the line when an origin
  member has no value or belongs to another deployment. It now accepts spaces at
  the end of a line, and a comment after a list, a quoted value or a key whose
  items follow.
- The Helm chart sizes and places the function egress proxy on its own, with
  `application.egressProxy.resources`, `nodeSelector`, `tolerations` and
  `affinity`. The defaults render as before.
- BREAKING: In the Helm chart, `application.relay.resources` no longer sizes the
  function egress proxy. The proxy uses its default size unless you set its
  own value for the fresh installation.

  Earlier chart

  ```yaml
  application:
    relay:
      resources:
        limits: {memory: 512Mi}
  ```

  Fresh v0.63.0 installation

  ```yaml
  application:
    relay:
      resources:
        limits: {memory: 512Mi}
    egressProxy:
      resources:
        limits: {memory: 512Mi}
  ```

  To confirm, render the chart with your values and read the resources of the
  egress proxy.
- `rstack dev` starts an application and a preview with the Node.js that a
  version manager's `node` shim runs, for example the shim of mise. It took the
  shim for the version manager's own program and stopped. A `node` on `PATH`
  that is not Node.js is refused with its path and what to do.
- `registry-session gateway envoy --verify-assembled` accepts two kinds of valid
  Envoy files that it refused: with a functions or review door, an `@type`
  written as data in `metadata.filter_metadata` or in the `json_format` of an
  access log or a reply body, and a field named `formatters` in the
  `typed_json_format` of a file access log. It still refuses an extension that
  runs code or taps traffic.

- Security: the reference Functions host image ships `musl 1.2.6-r5` from
  Alpine 3.24. It completes the fix for CVE-2026-107891 in `regcomp` and fixes
  OVE-20261229-0001 in the netlink code. An image build with the earlier pin
  stops, because Alpine no longer serves `1.2.6-r3`.

## 0.62.0

- `rstack service check`, `rstack dev check` and `rstack dev start` compare the
  BReg Action contracts that a workflow holds with the ones the BReg project of
  the same service generates. A contract that differs is refused with
  `rstack.service.action-contract-outdated`, which names the Action, the file
  and the command that writes the current contract. A contract that cannot be
  compared is the warning `rstack.service.action-contracts-not-compared`, which
  `--deny-warnings` refuses. The JSON reports list the equal contracts under
  `actionContracts`.
- `rstack dev` keeps the loopback ports of the products and of its token
  endpoints for a project that has a Coordinator and keeps its data, so that a
  live run continues after a stop and a start. This includes the token endpoint
  that a Coordinator uses to call functions of the project's own preview. If one
  of these ports is in use, the start refuses at once, names the port and exits
  with the class `operational`. `--clean` chooses new ports. A project that an
  earlier version ran gets its kept ports at the next start, so a run that waits
  from before can still be refused once.
- `rstack dev` starts a project that keeps its data and has several Coordinator
  projects whose connections use `authorization`. Before, the start was refused
  because they shared one issuer port. Now each keeps a port of its own.
- When a Coordinator refuses the start of `rstack dev` because of live runs, the
  message names up to five of them and says how to continue. The log of a
  product tool that fails now holds the tool's report as well as its error
  output.
- `registry-compact` names the first file that differs when a package does not
  match the project in `service.yaml`, and the workflow for Coordinator.
- `registry-platform-dispatch` no longer fails its expiry sweep on a requeued
  job that expires before its first attempt. It expired nothing and claimed
  nothing while such a job was there. The job now becomes `expired`.

## 0.61.0

- The `list_my_review_tasks` tool of `registry-mcp` now tells an assistant to
  follow `nextCursor` until none is returned. Before, its description did not
  say that more review tasks can follow the first page.
- Added: `registry-compact` serves the products a `service.yaml` declares from
  one process, in production posture by default. You run and update one program,
  and the products give up their isolation from each other: code in one can read
  the memory and credentials of the others and use Evidence's signing access.
  Each product keeps its own authentication, authorization, audit, TLS, secret,
  package and database role checks. On Linux, `--process` runs supporting
  services such as Session and Render beside it. Numbered releases include
  it from v0.61.0 for Linux amd64, and `rstack install compact` adds it. They
  also include it as a container image.
- Added: `registry-platform-predicate`, the shared predicate language: syntax
  tree, strict YAML reader, `$filter` parser, type checker, evaluator and
  `explain` wording.
- The `provision` report of a product with policy roles, today the Base
  Registry Engine, has two more fields. `policyRoles` lists the roles the
  package needs, each with `kind`, `profileId` and `roleName`.
  `retiredPolicyRoles` lists granted roles it no longer needs, each with
  `roleName` and `dropSql`. Run `dropSql` in the product database, because it
  takes back the role's `USAGE` on the PostGIS schema before `DROP ROLE`.
- `provision` grants an existing policy role to the runtime login when only
  that grant is missing, as after an interrupted script or a login that was
  dropped and created again. It still refuses a policy role with another
  membership, other attributes or a session default, and its messages say how
  to correct each.
- `provision` plans `USAGE` on the PostGIS schema for policy roles as its own
  step, `role.policy-postgis`.
- Fixed: `provision` issues the membership of the migration role in the `bbox`
  role when only that is missing beside an installed PostGIS, as after a
  restore onto a new server or a changed runtime login. It answered
  `platform.provision.extension-incomplete` before, also to a superuser. It
  still answers that when PostGIS is in another schema, or when the
  administrator may not issue the membership.
- A signed-in Session page can set `hashedAssetPrefix`, such as
  `/apply/assets/`, so browsers keep files whose names carry a content hash.
  Under the prefix, a `200` answer that is not HTML gets
  `private, max-age=31536000, immutable`, and a `304` names no cache header.
  Every other answer of a signed-in page stays `no-cache`, and so does a page
  that does not set the key. Before you set it, make sure that every file
  under the prefix gets a new name when its content changes, and that the
  page host answers a missing file with `404`. Browsers keep these files for
  up to a year, also after you remove the key.
- `stage-runtime.sh` in the business-registration example now keeps the staged
  `secrets` folder private to its owner. Before, other accounts on the machine
  could list the file names in it, but not read the files. For a deployment
  staged earlier, run `chmod 700` on that folder.
- In the business-registration Compose example, Session waits until PostgreSQL
  is healthy. Before, Session could start first and stop when the whole host
  started at once, as in a restore. If you copied the example, add
  `depends_on: {postgres: {condition: service_healthy}}` to `session`.
- `rstack dev` starts Coordinator workflows from the BReg hooks of the same
  project, and keeps undelivered events over a restart. BReg holds an
  event whose trigger you removed until you restore it. `rstack dev start`
  refuses while BReg keeps an event for a hook that you removed or changed, and
  says how to settle the event.
- `rstack dev` starts a project that sets `externalBreg.taskGrant`.
  `sourceIssuer` now takes the same `https://` identifier as the access
  profile in `registry.yaml`. Before, the run accepted only a loopback HTTP
  address there and BReg accepted only `https://`, so no value worked. If
  `dev.yaml` has the loopback address, replace it with the profile's
  `sourceIssuer`. `statusUrl` and `tokenEndpoint` still need numeric loopback
  HTTP addresses.
- `registry-platform-hooks` adds `DeliveryWorker::with_destination_loops`,
  which sends to each URL destination from a loop of its own, so an
  address that never answers delays only its own deliveries. The first loop
  keeps the maintenance and the named local deliveries, and one more loop
  sends what is in neither list. An idle additional loop slows down to one
  claim per second. The loops need the
  index `delivery_schema::queue_index_spec` declares, so that a claim does not
  read past the waiting deliveries of the others. A worker without them keeps
  its single loop, as Document Store and Scheduling do.
- Existing databases of Document Store and Scheduling do not change. A new one
  accepts up to 100 attempts in its delivery tables. Their own setting still
  ends at 20.
- `registry-platform-hooks` adds `DeliverySeams::keeps_last_failure_reason`,
  off by default. A product that turns it on keeps the reason of the last
  failed attempt on a waiting or expired delivery, and `DeliveryStatus`
  returns it as `last_failure_reason`.
- Set `directBrowserAccess: false` on a Registry Session module to keep
  product calls behind a declared `asCaller` function. The module's sign-in
  restrictions and the product's permissions still apply. Existing
  configurations continue to allow direct calls as before.
- Generated TypeScript server clients can read a BReg project's
  caller-filtered package and action summary with `registryMetadata()`.
  The helper is also available on a function's declared BReg caller client.
- `registry-platform-hooks` no longer strands open deliveries when a
  destination's delivery budget changes. A retained URL delivery is pinned to
  its recipient: the destination id, the URL, its transport and private ranges,
  and the signing key reference. A changed attempt timeout or attempt count
  applies to later captures, and a delivery already captured keeps its own. When
  the recipient itself changed, the worker leaves the delivery blocked: it stays
  pending, spends no attempt, is sent nowhere, and continues once a deployment
  has that recipient again. Before, the worker spent its attempts and
  dead-lettered it. `DeliveryService::blocked_deliveries` reports blocked
  deliveries with their reason, `DeliveryService::blocked_destinations` does so
  for a product that runs no local handler and may start with them, and
  `DeliveryStatus` gains `blocked_reason`.
  `HookDestination` gains a required `accepts` method. The recorded digests are
  unchanged, so deliveries captured by v0.60.0 are read the same way. A product
  that computes its own binding digest keeps its whole binding pinned until it
  calls `UrlDestination::with_digest_for_budget`.

- `rstack dev stop` returns once the run has released its project, so a
  `start` right after it no longer answers "a live development run holds this
  project". `stop RUN_ID --clean` waits up to 10 seconds for a run that has
  just ended by itself.
- `rstack dev check` lists the declared rules for which no journey step expects
  a refusal: access profiles, Actions with guards, row boundaries or a required
  review, unique constraints, and Casework stages that exclude a person. The
  JSON report has them in `rulesWithoutRefusalStep`. The list is information.
  It changes no exit status, and a rule missing from it is not proven tested.
- A step in the `journeyFile` may name an access profile its person does not
  hold when every status it accepts is a refusal, so a journey can show that
  the person is turned away. The profile must be one the product declares.
  Messages about a step's person and profile now name both and say which of
  profile, scopes or purpose differs.
- `rstack dev start` on kept development data runs a Base Registry Engine
  (BReg) project's tests again when the tests, the compiled project, `dev.yaml`
  or `service.yaml` changed since they last passed. Before, an edit to
  `tests/journeys.yaml` alone was not tested. The tests use a rehearsal
  database, so a failure stops the start and leaves kept data as it was.
- `rstack dev start` says when a skipped development journey has no pass for
  the current configuration. The journey keeps `result: skipped` and gains
  `skipReason: configuration-changed` and an `action` in the JSON report. The
  human report prints the count and the commands that test it again, and says
  that `--clean` deletes the development data.
- `rstack dev` names the claim when a function's service role holds a BReg
  access profile that reads a claim the function's identity cannot carry.
- `registry-platform-postgres` adds `set_runtime_session_defaults` (30-second
  `statement_timeout` and `idle_in_transaction_session_timeout` startup options
  prepended before caller URL options) and `migration_lock_timeout_sql`
  (`SET LOCAL lock_timeout = '5s'`). `registry-platform-config` adds
  `PooledDatabaseConfig` and `DatabasePoolConfig`
  (`database.pool.maximumConnections`, `2` to `128`, default `10`).
- `registry-platform-httputil`: `ExchangeAuthorization::upstream` accepts an
  owned or `Arc`-shared `PrivateKeyJwt` exchange provider, and
  `with_fetch_url_policy` applies to that context's exchanges without changing
  a shared provider. `registry-mcp-edge` delegation and the
  `registry-casework-breg` delegated display exchange now build one exchange
  provider at startup, so each delegated call skips the key probe and reuses
  one connection pool to the token endpoint. Every call still performs its own
  RFC 8693 exchange; no exchanged token is shared across calls.
- `registry-platform-hooks` (`DeliveryWorker`) logs a rate-limited warning,
  `error_code = "hooks.delivery.backlog_near_expiry"`, when it claims a
  delivery with a quarter or less of its payload retention left, so an
  operator learns that a destination is draining slower than retention before
  its oldest events expire undelivered. The warning carries durations and a
  suppressed-claim count only, at most once every 5 minutes per worker.

- `registry-platform-hooks`: a new delivery schema stores up to 100 attempts
  for one event instead of 20 (`MAX_DELIVERY_ATTEMPTS`). `install` leaves an
  existing schema as it is, and `delivery_schema::widen_attempt_limits` raises
  its limits when a product asks for it. Document Store and Scheduling do not
  ask, and keep their 20 attempts at most and 8 by default on new and existing
  databases.
- `registry-platform-dispatch` (`DispatchWorker`) and `registry-platform-hooks`
  (`DeliveryWorker`) now run lapsed-lease recovery and undispatched-job expiry
  sweeps on a periodic maintenance cadence (immediately on the first tick, then
  at most once every 2 seconds across all worker lanes, draining up to 64
  lapsed leases and 64 expired jobs in a maintenance transaction before the
  claim transaction) instead of on every claim. Direct `Dispatcher::claim`,
  `Dispatcher::dispatch_once`, and `DeliveryService::deliver_once` calls also
  run that bounded maintenance transaction (up to 64 lapsed leases and 64
  expired jobs) before claiming, and due jobs whose own captured policy has
  expired are still expired inline without being leased.
- Reference PostgreSQL deployment (`deploy/postgres/postgres.yaml`) sets a
  memory request of `1 GiB` and a memory limit of `4 GiB` (with `256 MiB`
  `/dev/shm` and `/tmp`, `max_connections=200`, `shared_buffers=512MB`,
  `effective_cache_size=2GB`, `random_page_cost=1.1`, and `jit=off`). Applying
  this manifest restarts the single PostgreSQL pod. Check that the node has
  1 GiB unreserved and that any memory quota allows it, or the pod will not
  start. The business-registration Compose example adds matching `256m`
  `shm_size` and PostgreSQL defaults (`shared_buffers=256MB`,
  `effective_cache_size=1GB`).
- Session sign-in admission is serialized per schema so the per-person and
  store session caps cannot be exceeded. A sign-in waits at most 3 s for the
  admission lock and is then answered busy.
- The webhook `DeliveryWorker` now drains back-to-back deliverable hooks
  without sleeping `WORKER_POLL_INTERVAL` between deliveries, keeping the
  100 ms sleep on idle polls and errors.
- Dispatch and webhook retention pruning use set-based `unnest` / `ANY($1)`
  deletes instead of per-row loops, and Dispatch returns `attempt_started_at`
  and `transaction_timestamp()` inline from lease and claim queries.
- Product PostgreSQL pools now apply `registry_platform_postgres::set_socket_defaults`
  for TCP keepalive intervals, `tcp_user_timeout`, and a 5 s `connect_timeout`
  when unset.
- BREAKING: `registry-platform-hooks` and `registry-platform-script` remove
  the `wasm` feature and executor. Settle outstanding local deliveries under
  their original package before upgrading. For products that support local
  hooks, port each WASM handler to a reviewed Rhai script with a single
  public `handle(ctx)` entry point. Set `type` to `rhai`, replace `module`
  with `script` pointing to the new file, keep `abi: registry.hook-handler/v1`,
  and rebuild the package. Rust consumers should enable `rhai` on
  `registry-platform-hooks` for local execution and remove the `wasm` feature
  from both dependencies. URL handlers are unchanged.
- BREAKING: `rstack dev` browser previews always sign people in through
  Registry Session. The per-actor loopback origins, the gateway's
  server-held actor credentials, `/_rstack/actor` (now 404) and the
  `previewActors` and `previewSignInNotice` run report fields are removed,
  and a preview without the Session executable refuses to start. Run
  `rstack install session` or set `RSTACK_SESSION_BIN`. A page reads who is
  acting from `/session/me` (claim `rstack_dev_actor`), a script reads the
  run report's `signInAs` list, and each person signs in at the one preview
  address in their own private window.
- BREAKING: A function migration file may not contain its own transaction
  control (`BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT` and similar). The
  preview build and the reference host refuse it with `migrations.failed`
  before any unapplied file runs. Remove the statements: the runner already
  runs each file in one transaction. If a deployed database already applied
  the file, the host then refuses the edited file with `migrations.changed`:
  record the new digest with
  `UPDATE public.registry_migrations SET sha256 = '<sha256sum of the file>' WHERE version = <n>;`
  in that connection's database, then restart. This is safe only when the
  edit removed the transaction statements and nothing else. The reference
  README gives the steps.
- BREAKING: The preview build refuses a function migration file over 1 MiB.
  Split a file no deployed database has applied into smaller files. A file
  a deployed database already applied cannot be split without its moved
  statements running again, so there is no supported path for it in this
  release: keep building that service with the earlier release and open an
  issue.
- BREAKING: A service store value may nest at most 100 levels of arrays and
  objects. A deeper value is refused with `store.invalid-value` before it is
  sent, on every store. The reference connection renderer refuses a store
  with an empty `collections` list, as the host already does.
  Flatten deeper values. Replace `store: {collections: []}` with a list
  naming the collections you use, such as `store: {collections: [leases]}`.
  Run `rstack service check service.yaml` and test a write to each collection.
- BREAKING: `rstack identity` refuses a repeated value in a list claim, such
  as `review_districts: [north, north]`, with `config.duplicate-item` at the
  later copy, as every other set list in the identity deployment file is
  refused, and the deployment schema declares `uniqueItems` for a list claim.
  List each value once before upgrading.
- BREAKING: Session refuses to start when its runtime role does not find
  `sessions`, `pending_sign_ins` and `review_tokens` in the schema the
  migration role prepared, finds them in another schema, or cannot read
  them. Earlier releases started in those cases and then failed every store
  call or used the other tables. A search order that names another schema
  first still starts when no schema ahead of the prepared one holds tables
  of the same names. Give the runtime role schema usage, put the prepared
  schema first on its `search_path` and restore read access. Start
  `registry-session --runtime-config FILE` and confirm a fresh sign-in.
- BREAKING: Upgrading Session from v0.60.x to v0.61.0 signs everyone out
  once and ends sign-ins in progress. Stop the old process and back up its
  database first. v0.60.x refuses to start on that database afterwards.
- Session accepts a review bearer only when its sealed session holds it.
- Session checks the absolute session deadline from the sealed session.
- The Compose reference host's Casework run follows one signed call across
  Session's journal and the BReg and Casework audit files by its
  `registry-call-id`, and proves that a caller-supplied call id or
  `traceparent` neither replaces the minted id nor joins the call to another.
- `rstack identity generate thunderid` types each `userTypes` attribute from
  the products' identity facts, so an attribute a product declares as
  `string-array` is a list in the generated user type before any user of
  that type exists. Users in the deployment file no longer change the type.
  To change a user type generated as a string, regenerate, deploy the
  resources, restart ThunderID, then give each user who still holds a string
  a list.
- The `dhis2-publisher` service preview example delivers final BReg
  statistical releases to DHIS2 from a machine function under a release-only
  service role. It replaces the values it owns on a corrected final and
  removes them on a withdrawal or a newly withheld cell, and stops for a
  person when ownership or authority is uncertain.
  `prepare-service-preview-locks.mjs` pins every example that has a
  `package.json`.
- `rstack dev` preview routes read BReg statistics: `{dataset}:live`,
  `:exact`, `/releases`, `/releases:series`, `/releases/{period}` and
  `/releases/{period}/versions/{version}`. Each route is checked against the
  published dataset and the actor's read grant before any process starts,
  and a route that publishes or withdraws a release, or uses a method BReg
  does not serve, is refused. The gateway relays product answers up to
  BReg's 8 MiB document cap and keeps BReg's `Repr-Digest` header, so a page
  or a function reading statistics through its service role sees what it
  would see deployed. A function's product call whose answer is larger gets
  502 `function.upstream-failed`, whether the function was called by a page
  or by a machine.
- `rstack dev` preview routes can read the release definitions of a BReg
  statistical dataset, `{dataset}/releases:definitions`, with the
  `read-releases` grant. Refs #3373.
- `rstack identity generate` accepts a function's `store` list, so a
  service that declares a service store can generate its identity.
- The business registration reference explains a webhook timeout (503
  `function.timeout` with `Retry-After: 1`, safe to redeliver under the same
  `webhook-id`), how it differs from a cut stream, and how to read a call's
  `function-end` entry in Session's audit journal, where `ended: deadline`
  means no report reached Session in time. The `rstack dev` guide says which
  path a webhook handler sees under `rstack dev` and on the reference host.
- The reference function host opens the service store within 30 seconds
  whatever the store functions' deadlines. While serving, each phase of a
  store operation (a pool slot or a new connection, then its query) waits at
  most the shortest deadline of a function that uses the store, connecting
  at most 30 seconds, and a function sees `store.unavailable` when a wait
  runs out. A connection whose query timed out is discarded.
- `rstack dev` explains that a migration edit, even one reverted, pauses
  rebuilding until the run is stopped and started.
- `rstack dev` no longer repeats the `accessProfile` value of a journey step's
  path in a refusal when the value is not a local identifier, so text pasted
  there by mistake stays out of the output.
- `rstack identity` refusals of a user or machine client claim now name the
  claim (`/users/0/claims/review_districts`) and, for a list value, its
  position. A list given for `ouHandle` or `registry_actor_kind` is refused
  with `identity.deployment.claim-type` instead of the unknown-unit or
  unknown-actor-kind code. `identity.deployment.claim-not-in-role` and
  `identity.deployment.claim-outside-role-products` also point at the claim.
  Machine client claim values are bounded when the deployment is checked.
- Generated ThunderID resources write numeric-looking claim values such as
  `"01"` and `"true"`, and YAML 1.1 boolean words such as `no` and `on`,
  quoted, so ThunderID's YAML reader keeps them strings. The tests assert
  the written bytes.
- Session's readiness answer and each store cleanup batch take at most 5
  seconds in all, the wait for a PostgreSQL connection included. A
  connection that stops answering is closed and replaced, and Session
  recovers without a restart. Every cleanup sweep, the review bearer sweep
  included, has PostgreSQL end its statement by that deadline, and a batch
  that runs out of time logs `a session store cleanup batch ran out of time`.
  Checks waiting for the same session's renewal no longer hold renewal slots
  or connections that other sessions' renewals need.
- Session's start names the fix for refused credentials or a refused host
  rule, a missing database, a missing schema and a migration role without
  `CREATE`. Cleanup logs the count of unreadable expired sign-ins, as it
  does for sessions.
- The Session guide gives sizing guidance for `session.maximumSessions` and
  `session.maximumPendingSignIns`, measured by hand at 10,000 and 1,000,000
  stored rows. No query or index changed.
- BREAKING: `registry-platform-config::claims` holds the two shared lists of
  claims that never carry authority: `PROTOCOL_CLAIMS` and the issuer-owned
  claims (`ISSUER_OWNED_CLAIMS` and the `registry_grant_` prefix). An identity
  facts document, an `rstack dev` plan and a first-party exchange assertion
  refuse both lists, with one exception: `identity`, which a first-party
  assertion carries and an `rstack dev` plan may give a person. An identity facts document refuses no name it accepted before.
  An `rstack dev` plan newly refuses `act`, `may_act`, `cnf`, `nonce`, `scp`,
  `sid`, `at_hash`, `c_hash`, `sub_jwk`, `authorization_details` and
  `registry_approver`. A first-party exchange assertion newly refuses
  `client_id`, `azp`, `cnf`, `scp`, `may_act`, `nonce`, `sid`, `at_hash`,
  `c_hash`, `sub_jwk`, `authorization_details`, `registry_assertion_issuer`,
  `registry_posture` and `registry_approver`. Before upgrading, rename the
  claim at the issuer. An identity facts refusal now names the
  list that refuses the claim. `identity_facts::RESERVED_CLAIM_NAMES` is
  gone: use
  `claims::PROTOCOL_CLAIMS` and `identity_facts::ISSUER_PROFILE_CLAIMS`.
- BREAKING: Rust API only. `registry-platform-oidc`
  `ClaimNames` no longer implements `Deserialize` or `Serialize`, so no
  configuration format can read it. Every product reads the task-grant and
  contextual claims under the fixed `registry_*` names of
  `ClaimNames::default()`.
- [Tokens, claims and headers](../../docs/site/src/content/docs/reference/tokens-claims-and-headers.mdx)
  lists each token type, claim, grant and identity header the products read,
  what it may decide and the key that renames it. A drift check generates its
  tables from the Rust source.
- The dispatch core reads a job back after a failed `COMMIT` under
  `FOR UPDATE` with a 500 ms lock wait, so a commit still in flight is waited
  for instead of journaled refused; a wait past the bound is unfinished
  (#1604).
- BREAKING: Every TLS connection a runtime, CLI or client binding makes now
  offers the hybrid post-quantum key exchange `X25519MLKEM768` first and falls
  back to a classical group for a peer without it. rustls runs on `aws-lc-rs`
  for the whole workspace, installed once through
  `registry_platform_crypto::tls::install_default_provider()`.
  `registry-manifest` installs the provider of rustls itself, without the FIPS
  module, because it ships as one bare file. Operators:
  - Regenerate the Session gateway (`registry-session gateway envoy`): the
    generated listener now sets `ecdh_curves: [X25519MLKEM768, X25519, P-256]`,
    and Envoy offers only classical groups without it. An assembly generated
    before this change still works. `--verify-assembled` accepts it, but refuses
    it together with `--checked-route`. The new listener needs a standard Envoy
    build that has the group.
  - An ingress you run in front of Registry Stack needs the group for browser
    traffic to use it (Traefik on Go 1.24 or later offers it by default).
  - PostgreSQL 17 negotiates a classical group. PostgreSQL 18 with
    `ssl_groups` and an OpenSSL that has the group can negotiate the hybrid one.
  - FIPS builds (the Adapter job's RabbitMQ host) offer `X25519MLKEM768`,
    P-256 and P-384, not X25519.
  - TLS clients now also accept server certificates signed with ECDSA P-521,
    ECDSA with SHA-512, and ML-DSA. Trust roots, hostname checks and mTLS are
    unchanged, and `registry-platform-x509` document chains keep their previous
    algorithm list.
  - The `rstack` launcher keeps a classical key exchange for its release
    downloads, which are checked against their digests.
  Integrators embedding the Rust client crates: a process that installed a
  different rustls provider before our clients run now gets
  `TlsProviderConflict` instead of a silent mix of providers. SFTP sources offer
  `mlkem768x25519-sha256` first.
- A key set fetched from an OIDC issuer is read key by key. A key the runtime
  cannot use, such as an ML-DSA (`AKP`) or X25519 key, is skipped and counted
  instead of failing the whole set, and a token whose `kid` names it is refused.
  Key sets an operator writes stay strict.
- Session call contexts (`Txn-Token`) can be signed with ML-DSA-65 (RFC 9964)
  as an opt-in. ES256 stays the default. Put an `AKP` private JWK with
  `alg: ML-DSA-65` in `callContext.signingKeyRef`, and
  `call-context public-jwks` prints its public key. The new
  `registry-session call-context generate-key --output <file>` writes a fresh
  owner-only key (`--algorithm es256` by default, or `ml-dsa-65`). Products
  that verify call contexts accept ES256 and ML-DSA-65 keys in their pinned key
  set, and a token verifies only under the algorithm of the key its `kid`
  names.
  `registry-platform-crypto` parses, signs and verifies ML-DSA-44, ML-DSA-65
  and ML-DSA-87 JWKs. Client assertions still refuse ML-DSA keys.
- BREAKING: Check each declared `jwksSource.uri` before startup.
  Use a key endpoint the issuer network policy permits and verify startup.
  `registry-platform-oidc` gains `OidcError::policy_refusal`, the operator's
  text for an issuer network policy refusal (the endpoint and its remedy,
  never the address), including a host name that resolves to loopback. BReg,
  `breg-mcp`, `registry-mcp`, Casework, Scheduling, Messaging, Document Store,
  Coordinator, Adapter, Render and `evidence-oid4vp` now carry it into their
  startup refusal, as the 0.42.0 entry promised, and check a declared
  `jwksSource.uri` against the policy at startup, so a cloud metadata or
  link-local key endpoint refuses startup instead of the first key fetch.
  A name that does not resolve yet is still reported at the key fetch.
  Evidence, the OID4VCI service and Session still report a refused declared
  `jwksSource.uri` at the key fetch (#2138).
- `registry-platform-dispatch` (`Dispatcher`) gives up the connection a failed
  claim, maintenance or finish commit ran on before it takes another one to
  read the outcome back, so as many failed commits at once as a pool has
  connections no longer block each other and record a readable outcome as
  `unknown` or unfinished. After an uncertain failure the session is closed.
- BREAKING: Before upgrading, set `audit.retentionDays` (1 to 36500) in every
  Session and `registry-mcp` runtime file that writes audit to a file,
  including files that omit `audit.destination`. Use `90` to keep the previous
  default. Omit it with `destination: stdout`, which refuses it. A file
  destination without it now fails `check` and startup: the Session check names
  `/audit/retentionDays`, and the `registry-mcp` check reports
  `platform.mcp-runtime.audit-invalid` at `/audit` and says to add
  `audit.retentionDays`. Add the value and start again. A value below `90`
  deletes older sealed files at the first start.
  `registry-platform-audit` (`AuditDestination::from_settings`) applies the
  same rule to file audit in Adapter, BReg, `breg-mcp`, `breg-review`,
  Casework, Document Store, Evidence, `evidence-oid4vci`, `evidence-oid4vp`,
  Messaging, Render and Scheduling.
- BREAKING: `registry-mcp` and Session's machine callers now refuse access
  tokens carrying `registry_assertion_issuer`. Neither has an
  `assertionIssuers` setting, so give those callers a token the issuer grants
  directly, without a token exchange. Tokens without the claim are unaffected.
- `registry-platform-oidc`: the logged remedy for a refused assertion authority
  now names `assertionIssuers` and says which services cannot admit such a
  token. Production answers a development-marked exchanged token with
  `platform.task-grant.development-assertion` before it checks the assertion
  authority. `TokenVerifier::leaving_assertion_issuer_to_source` is for a
  service that presents the same token to a source that decides the authority.
- `rstack dev` now admits the clients of an external sign-in preview in the
  Evidence deployment target, with their assertion authorities. Evidence
  refused their exchanged tokens before.
- BREAKING: Implement `LentClient` for custom `DispatchStore` or `DeliverySeams` clients.
  `DispatchConnection` and its `registry-platform-hooks` alias
  `DeliveryConnection` are now `Box<dyn LentClient>`. Implement `close` to end
  the session. `PooledClient` and `Box<tokio_postgres::Client>` already do this.
- Registry Session logs why it refused a machine or Coordinator bearer:
  `request refused` with the reason in `failed_check` and a fixed `remedy`
  where one exists, never the token or a claim value. The answer is still a
  `401 session.refused` that does not name the reason.

- BREAKING: The reference Helm chart refuses to render shared Secrets and
  storage claims once you set `functions.connections`,
  `functions.provided.secretName`, `functions.provided.operation.adminSecretName`,
  `functions.secretName` or `serviceRuntime`. Two services cannot use the same
  Secret or claim, and one service cannot use it twice, for example for its
  runtime and its migration. A Functions Secret must serve nothing else. Several connections can share one
  Secret, and several ingresses one TLS Secret. v0.60.0 accepted shared ones.
  Run `helm template` with your values before the upgrade and give each one
  named by `Use a separate secret` or `Use a separate storage claim` its own.

## 0.60.0

- BREAKING: Before upgrading, [configure `session.store`](../../docs/site/src/content/docs/configure/session.mdx#set-up-the-session-database)
  with a dedicated PostgreSQL database, separate migration and runtime roles
  and a 32-byte sealing key. The first deployment signs everyone out once.
  Sessions and pending sign-ins survive later restarts. Keep one replica.
- Functions can receive [inline webhooks](../../docs/site/src/content/docs/configure/session.mdx#inline-webhooks).
  Declare `delivery: inline`, choose `standard-webhooks` or `path-token` and
  provide the verifier secret. Make writes safe to repeat.
- Session's `function-end` journal entries now distinguish why Session closed
  the call (`ended`) from how the host reports the answer ended (`answerEnded`).
  Allow the new field in journal readers and handle its absence.

- BREAKING: Pages that send `Registry-Acting-For` must
  [choose the party through Session](../../docs/site/src/content/docs/configure/session.mdx#act-for-a-party).
  Remove caller-supplied `Registry-Acting-For`, `Registry-Acting-For-Actor`,
  and `Txn-Token` headers. Send `Registry-Client: page` on every request
  in this flow.
  Before choosing, read the parties list through the configured BReg module.
  Send the list's `register` and the selected `party`
  to `PUT /session/acting-for`. Wait for `204` and confirm the exact pair
  in `GET /session/me` before acting. Send `DELETE /session/acting-for`
  to clear the choice.
- BREAKING: Before upgrading `registry-session`, configure
  [call context signing](../../docs/site/src/content/docs/configure/session.mdx#configure-call-context-signing)
  for existing functions that admit any non-public caller (`page`, `machine`,
  `coordinator` or `webhook`), even if nobody acts for a party. Set
  `callContext.signingKeyRef` to a dedicated `secret:file/` reference for
  a private ES256 P-256 JWK. Without it, Session refuses the configuration
  with `platform.session-runtime.call-context-key-missing`. Public-only
  functions need no key, but choosing a party always requires one.

- `registry-platform-oidc` adds the [`POST /v1/mandate-checks` contract](../../docs/site/src/content/docs/reference/mandate-checks.mdx)
  and client. The register authenticates the service separately and matches
  a `ForwardedCallContext` to the person, register and party. Direct
  verification still checks the bearer hash and target audience. The client
  makes one attempt per uncached source within a shared 10-second budget.
  A missing route, invalid answer or timeout makes the check unavailable.
  Accept `mandate-check` in readers of the shared refusal checks.
- [`rstack dev` generates the mandate binding](../../docs/site/src/content/docs/configure/run-a-project-with-rstack-dev.mdx#document-store-mandate-checks)
  without an authored runtime file. Use `issuer: run` and match
  `representation.register` to the BReg project ID. For each register,
  provide exactly one dedicated service identity in `people` with one scope
  and one profile whose `permissions.mandateChecks` covers every source
  named across its policies. Leave `clientCredentials` unset. A run can
  start without a preview. In a preview, a page function reads the party's
  documents through `ctx.asCaller.documents`.

- BREAKING: `registry-session` refuses any non-public function whose `asCaller`
  or `asService.products` names a module declaring `product: evidence-oid4vp`
  with `platform.session-runtime.function-product-not-callable`, matching the
  nine callable product kinds in the `service.yaml` compiler (public
  `asService.products` continues to fail with
  `platform.session-runtime.function-public-product`, and public `asCaller`
  continues to fail with `platform.session-runtime.function-public-caller`).
  Migration: remove `evidence-oid4vp` modules from `functions.entries.*.asCaller`
  and `asService.products`. Keep `product: evidence-oid4vp` on a
  dedicated-audience module only for page routes under admitted native sign-in
  kinds, or call `evidence-oid4vp` from a standalone portal outside Session
  functions (using a non-delegated per-person token, or a shared service actor
  outside Session functions under external scope-free sign-in kinds while the
  scope hold stays in force).

- Registry Session now refuses an external sign-in when the exchange
  response `scope` or the product token's `scope` or `scp` claim names fewer
  scopes than it requested for that audience, as it already did for more.
  It also refuses an exchange that states no scope anywhere when scopes
  were requested. Make sure the issuer returns the requested scopes in the
  response or the token.
  See [Configure a separate sign-in provider](../../docs/site/src/content/docs/configure/session.mdx#configure-a-separate-sign-in-provider).

- One identity deployment can include several instances of a product.
  Name each instance's audience under `audiences` in the deployment file and
  repeat `--facts FILE` on `rstack identity generate thunderid`.
  `identity.facts.duplicate-product` now applies only when you supply the
  same product and audience twice.
  The merge reports `identity.facts.instance-unnamed` for a missing name,
  `identity.deployment.unknown-audience` for an audience absent from all facts
  files and `identity.deployment.audience-name-taken` for a name another
  product already uses.
  The deployment file refuses a malformed `audiences` entry with
  `identity.deployment.invalid-audiences`.
  `rstack identity check` accepts `--session-runtime-config FILE` with
  `--facts` and then runs the same Session checks as generation. With `--facts`
  alone, a deployment that lists Session exchange clients is no longer refused
  with `identity.session.exchange-grant-unused`. The check reports the warning
  `identity.session.runtime-not-checked` instead.

- BREAKING: With `--session-runtime-config FILE`,
  `rstack identity generate thunderid` and `rstack identity check` judge the
  call context verifier of each product instance that a function without
  `callers.public` reaches through `asCaller` or `asService.products`.
  Product facts writers now
  record `callContext`, so regenerate facts written by an earlier release.
  Facts without `callContext` are refused with
  `identity.session.call-context-verifier-missing`: configure
  `authentication.callContext` in the product, then regenerate its facts.
  A reached module whose product and audience no facts file states is
  refused with the same code, naming the module: supply that product's
  facts. Facts whose `callContext` has `type: reused` are refused with
  `identity.session.call-context-key-reused`: give Session a call context
  key of its own, then regenerate the product's facts. The facts writer
  compares keys by thumbprint and records only the result. It reads only
  key files it can reach where it runs, so you mount nothing new. Keys
  fetched at run time and key files it cannot read are not compared, and
  that is no finding. With `--facts` alone and no Session exchange clients,
  `rstack identity check` reports `identity.session.runtime-not-checked`
  once at `/functions` in `service.yaml` when a function without
  `callers.public` exists. See
  [the identity configuration guide](../../docs/site/src/content/docs/operate/advanced/generate-identity-configuration.mdx#how-the-inputs-fit-together).

- A user in the identity deployment file can hold a list of strings under
  `users[].claims` for a claim the product facts declare as `string-array`,
  such as the districts a case officer reviews. List the claim in the
  application's `tokenAttributes` to carry it in the user's access token.
  A value of the other type is still refused with
  `identity.deployment.claim-type`, and `ouHandle` stays a single unit handle.
  See
  [the identity configuration guide](../../docs/site/src/content/docs/operate/advanced/generate-identity-configuration.mdx#give-a-staff-user-several-values).

- **Breaking (#3002, #3030).** The development and reference hosts pass
  successful function answers through as produced, preserving `Content-Encoding`
  and `Content-Length` without decoding or enforcing the old 4 MiB cap.
  Hosts no longer return `function.answer-too-large`. Honour the caller's
  `Accept-Encoding` and treat a cut answer as an unknown outcome.
  `limits.bodyBytes` (1 MiB by default, 1 byte to 8 MiB) still bounds requests
  and buffered error bodies (HTTP 400 and above), counting bytes as sent.
  An oversized error or one that fails to finish within `timeoutSeconds`
  becomes `503 function.busy` with `outcomeUnknown: true`.

- Without `limits.stream`, finish the whole answer within `limits.timeoutSeconds`.
  This defaults to 10 seconds (1 to 60 for page or public callers, 1 to 900
  otherwise). For longer answers, add `stream: {}` under `limits` and send the first
  non-empty chunk within `timeoutSeconds`. The gap between chunks is limited
  by `idleSeconds` (default 30, range 1 to 900). From admission,
  `maximumSeconds` caps the total (default 60, at least `timeoutSeconds`,
  at most 900 or 60 for public callers). Make product calls within
  `timeoutSeconds` or set `limits.stream.productCalls: true` to allow them
  until `maximumSeconds`.

- In `rstack dev`, a two-second margin lets the binding return
  `function.timeout` before the first byte even without `limits.stream`
  (504 for page and public callers, 503 for machines and Coordinator).
  Uploads, handlers and product calls get no extra time.

- `rstack function call` requests `Accept-Encoding: identity` and prints only
  complete, unencoded answers up to 4 MiB. For other codings it leaves stdout
  empty and exits 3 with `function-answer-encoded` unless an unknown outcome
  takes precedence. An oversized or incomplete 2xx answer without a confirmed
  outcome also exits 3 as unknown. Reuse the same `--key` on retry. Use an
  HTTP client on the machine route for streams, larger answers or encoded bodies.

- Set `provided: true` on a function's PostgreSQL connection in the Compose
  example to create its database and login before the application starts.
  To provision connections directly, run `rstack service provision` with the
  exported manifest and repeat `--provided` for each connection. Use
  `--admin-url-file` or `--admin-url-env` to apply the SQL, or `--print-sql`
  to review it without connecting.

- Provision a PostgreSQL database and login per function connection with
  `provided: true` in the Helm chart. Run the printed script for fresh
  databases or a separate provisioning Job before upgrading. The reference
  server reserves `rw_` roles for `db_` databases. Check existing role names
  before upgrading. Removing a connection keeps its database and role.

- Fix the mapped PostgreSQL relay Pod label so the reference database's
  NetworkPolicy admits it. Both mapped and provided PostgreSQL relays now
  carry the database-client label. Generic TCP relays do not carry it.

- Keep a function's cursors, leases and records of handled events in
  `ctx.store` (#3000). Declare `store: { collections: [...] }` in
  `service.yaml` and list each function's collections under
  `functions.<id>.store`. Functions that list the same collection share it.
  Each collection offers `get`, `put` (with `ifAbsent`, `ifVersion` and `ttl`
  in whole seconds), `delete` (with `ifVersion`) and `list`. A failed
  condition gives `null` or `false`, and an expired entry is absent to every
  operation. Errors are a `StoreError` with `store.invalid-key`,
  `store.invalid-value`, `store.too-large` or `store.unavailable`. A store
  write followed by an error answer makes the call's outcome unknown unless
  the handler reports `outcomeUnknown: false`. A store write whose answer was
  lost always does. `rstack service check` refuses a listed
  collection the service does not declare with
  `rstack.service.function-unknown-collection` and warns about an unused one
  with `rstack.service.collection-unused`. `store` is no longer a reserved key.
  `rstack dev` keeps the store in memory for the run, so it survives a
  function reload and starts empty at the next `rstack dev start`. Test with
  `memoryStore({ now })` from `@registrystack/client/functions/testing`. Each
  `fakeContext` has its own store unless you pass one as `store`. The
  reference Compose recipe provides the store as one PostgreSQL database per
  service, with the step that provides connections, and its host refuses to
  start without the store's mapping. A store needs the
  `connections-admin/admin-database-url` file even in a service without
  provided connections, and the renderer refuses to render until it exists.
  The Helm chart's provisioning Job stages the `service-store` credential
  and passes `--store` when the manifest declares a store.
  A secret may not be named `service-store` in a service that declares a
  store.

- `rstack dev start` now runs declared `postgres` connection migrations
  automatically at startup from the preview's staged raw bytes, before starting
  the preview runtime. The supervisor migrates every declared `postgres`
  connection in connection-name order (including connections that no function
  lists) as each connection's derived non-admin role over verified TLS using
  the run's own CA, while each function still receives only its listed
  connections on `ctx.connections`. Per-connection status lines are written to
  `<run>/logs/supervisor.log` only, leaving `rstack dev start` stdout and
  `report.json` unchanged. Ephemeral development databases are removed on stop
  or failed start, and in-run migration apply is left out: editing a declared
  migration folder sets `functionReload.restartNeeded` to
  `restart needed: migration files changed` until you stop and restart the run.
  Migration failures exit 1 (`domain`) for `migrations.changed`,
  `migrations.missing`, `migrations.out-of-order`, and `migrations.failed`, and
  exit 3 (`operational`) for `migrations.locked`,
  `migrations.untrusted-certificate`, and `migrations.unreachable` (with
  development-specific guidance for connection failures and the standard
  `; logs kept at <path>` suffix after the code when logs are retained).

- BREAKING: Function `postgres` connections on `ctx.connections` now deliver a
  frozen `PostgresConnection` object instead of a string, with verified TLS by
  default in both `rstack dev` and deployment. Pass the connection object as
  your driver's only argument. Use `new pg.Pool(ctx.connections.ledger)` with
  `node-postgres` (`pg`) or `postgres(ctx.connections.ledger)` with
  `postgres.js`. When dialing a relay by DNS name, `node-postgres` sends the
  relay name in the TLS handshake (SNI) while certificate verification still
  checks the mapped database identity. Use `postgres.js` if SNI routing depends
  on the database name. `tcp` connections are unchanged (`{ host, port }`).

- BREAKING: Custom Rust providers built against `registry-mcp-edge` must add
  `trace: Option<&TraceContext>` to `Provider::list_tools` and update direct
  calls, `Invocation` literals and exhaustive patterns. Use `None` without
  inbound context. See [Upgrade a Rust provider](../../crates/registry-mcp-edge/README.md#upgrade-a-rust-provider).
  Runtime configuration stays unchanged.
- Before upgrading either MCP gateway or BReg Review, allow optional
  `record.traceId` on both request and response entries in the existing
  [v1 audit journals](https://docs.registrystack.org/configure/breg-mcp/#trace-ids-in-the-audit-journal).

- BREAKING: The shared `api` and `connection use` commands in `bregctl`,
  `caseworkctl`, `coordinatorctl`, `discoveryctl`, `evidencectl`,
  `messagingctl`, and `schedulingctl` (and the equivalent `rstack <product>`
  forms) move `--project` to an optional trailing positional `PROJECT`
  argument (`CFG-CLI-1`). Passing `--project` exits `2` with no compatibility
  alias. `PROJECT` selects which project's saved default connection to use or
  update. Omitting `PROJECT` starts the product-marker search in the current
  directory and walks ancestor directories. On `api`, explicit `--url` or
  `--connection` skips project lookup. Migration: replace
  `<ctl> api <PATH> --project <PROJECT>` with `<ctl> api <PATH> [PROJECT]`
  and `<ctl> connection use <NAME> --project <PROJECT>` with
  `<ctl> connection use <NAME> [PROJECT]`. Check: run `<ctl> api --help` and
  `<ctl> connection use --help` and confirm `[PROJECT]` is shown without
  `--project`.

- BREAKING: `rstack update` renames `--preview` to `--dry-run` with no
  compatibility alias (`--preview` now exits `2`), and its
  `registry.rstack.update.v1` JSON report renames `preview` to `dryRun`
  (`true` for `--dry-run`, `false` for a default update). `schema_version`,
  remaining fields, default update behavior, read-only preview without an
  exclusive mutation lock, and release integrity checks are unchanged.
  Migration: replace `--preview` with `--dry-run` and read `dryRun` instead
  of `preview` in JSON consumers. Example: change
  `rstack update --release vX.Y.Z --preview` (JSON `"preview": true`) to
  `rstack update --release vX.Y.Z --dry-run` (JSON `"dryRun": true`).
  Checks: run `rstack update --help` (confirm `--dry-run`, no `--preview`)
  and `rstack --format json update --release vX.Y.Z --dry-run` (confirm
  exit `0`, `"dryRun": true`, `"activated": false`).

- Release manifests from `v0.60.0` validate structured `warnings` entries in
  `registry-release validate`, `validate-current`, `validate-current-ci`, and
  `prepare`. Every entry requires `code`, `classification`, and `detail`
  (non-breaking gate entries allow only those three fields). Breaking
  (`breaking-*`) entries additionally require affected `products`, `surface`,
  imperative `action` steps, `check` confirmation commands, a `notes` value
  matching a `###` heading under `## Compatibility and upgrade` in
  `release/notes/v<version>.md`, and a before-and-after `example` when
  `surface` is `configuration`. For each `products/*/CHANGELOG.md`, both
  validation and `registry-release draft-notes` read the matching version
  section exclusively when present, and fall back to `Unreleased` (plain or
  bracketed) only when that version section is absent. Validation refuses a
  manifest with no `breaking-*` entry when any selected section contains a
  `- BREAKING:` line, while leaving manifests before `v0.60.0` unchanged.
  `draft-notes` lists matching committed `- BREAKING:` lines under its
  compatibility TODO and labels fallback entries as `from Unreleased`.

- PostgreSQL configuration loaders now report `config.removed-key` instead of
  `config.unknown-key` for the `testOnlyPlaintext` key removed in `v0.56.0`.
  `/database/testOnlyPlaintext` applies to BReg, Casework, Scheduling,
  Messaging, Document Store, Coordinator, Adapter facade runtime files, and
  `evidencectl` store provisioning files. `/store/testOnlyPlaintext` applies
  to Adapter ingestion job runtime files. Each value-free diagnostic reports
  the source file, line, and column and directs operators to remove the key.
  Leave `database.transport` (`store.transport` for Adapter jobs) unset or set
  to `verified-tls` to keep the unchanged verified TLS default. Use
  `loopback-plaintext` only for loopback or Unix-socket connections.

- Changed: `rstack` forwards `--format junit` to `breg test` and `casework test`.

- Security: the reference Functions host image ships Node 24.24.0 on Alpine
  3.24.4, which fixes 16 Node advisories reported against 24.22.3, among them
  CVE-2026-143941, CVE-2026-143942, CVE-2026-143943 and CVE-2026-143948,
  rated High. The reference compositions run the same Node release.

## 0.59.0

- Set `emailVerified` on a native `rstack dev` preview person in `dev.yaml` to
  give pages and service functions an explicit `email_verified` value of
  `true` or `false`. Omit the key to leave the claim out of the ID token.

- BREAKING: `rstack dev check` now refuses a Casework review binding when BReg
  metadata identifies a reviewer profile that cannot read every required
  review-context field. Grant the approved fields to that profile, or change
  the BReg review context. Rebuild the BReg package. If the contract changed,
  copy the exported schema into Casework and update the contract ID, revision
  and exact file digest in each affected policy. Then pair again with
  `--apply` and recompile the review policy.

- Native `rstack dev` previews give each signed-in test person a synthetic email address
  derived from their local person ID, such as `applicant@example.invalid`. Pages and service
  functions can read it through Session. The shipped local SMTP and HTTP provider bindings
  keep preview messages on the machine in Mailpit or the loopback mock.

- BREAKING: Resource servers now refuse sender-constrained access tokens
  (tokens carrying a `cnf` claim) with `OidcError::SenderConstrained`
  (`failedCheck: sender-constraint`) and delegated access tokens (tokens
  carrying an `act` or `may_act` claim) by default with
  `OidcError::DelegationNotAccepted` (`failedCheck: delegation`) inside
  `TokenVerifier::verify`, `TokenVerifier::verify_with_peer_policy`, and
  `IssuerSet::verify` through the shared `refuse_sender_constrained` and
  `refuse_delegated_token` helpers. No product checks a proof of possession,
  so `cnf` is refused on both plain and delegating verification paths.
  Products answer HTTP 401 with their
  own existing credential-refusal code (not always `invalid_token`), and record
  `failedCheck: delegation` or `failedCheck: sender-constraint` in development
  refusal bodies and refusal counters.
  Only products that declare delegation admit tokens carrying `act` through
  `IssuerSet::verify_with_delegation`: Base Registry Engine (BReg) when
  `trustedActors` is configured and Registry Casework's delegated staff reader
  when `delegatedStaffReaders` is configured. Non-object `act`, empty `{}`
  `act`, nested `act`, and `may_act` claims are always refused before any
  product predicate runs, and the decision keys on `act`/`may_act` rather than
  `registry_actor_kind`. `IdentityFacts` adds `delegatingClients`, the client IDs
  that `bregctl` derives from admitted `trustedActors` clients and `caseworkctl`
  from admitted `delegatedStaffReaders` clients. An empty or absent list
  exempts no client. A non-empty list on any other product fails with
  `identity.facts.delegation-unsupported`. A client outside `allowedClients`
  fails with `identity.facts.client-not-admitted`.
  `rstack identity generate` refuses
  any machine client holding a token-exchange grant (including
  `sessionExchangeClients` for products outside their `products` list) admitted
  by `allowedClients` (including `allowedClients: unrestricted`) of any product
  that omits that client from `delegatingClients`
  (`identity.deployment.delegating-client-not-allowed`),
  except where the product itself declares that it accepts exchanged
  assertions from that client (its listed `sessionExchangeClients`, an
  `institutional-grant` or `first-party` exchange profile declared on that
  product, or the product being that exchange's bootstrap audience). The
  generated mapping for such an exchange adds no delegation claim. At runtime
  the product refuses any token carrying `may_act` or `cnf`. It refuses `act`
  unless its own delegation policy admits the actor for that client.
  Upgrade note: Document Store, Messaging, Scheduling, Render, Adapter,
  Evidence, `evidence-oid4vci` and `evidence-oid4vp` newly refuse a token
  carrying `act` or `may_act`. Casework newly refuses `act` on requester
  profiles that do not require a person, and `may_act` everywhere. Coordinator
  newly refuses `may_act` (it already refused `act`). BReg newly refuses
  `may_act` and a malformed or nested `act` at verification. The MCP edge and
  Registry Session's machine door already refused `act` and `may_act`. Every
  product except Evidence newly refuses a token carrying `cnf`. Callers that
  hit one of these receive HTTP 401. Ask the provider for a bearer access
  token without `cnf`, and use a direct token where the product declares no
  delegation. Remove exchange-capable clients from
  `allowedClients` (or list explicit clients instead of `unrestricted`) on
  products that refuse those clients, or move those callers to a client
  without a token-exchange grant, and re-run `rstack identity generate` to
  confirm no client fails `identity.deployment.delegating-client-not-allowed`.

- BREAKING: `registry-session` refuses a module or function request whose
  `Sec-Fetch-Site` is `same-site`, on every method, as it already did for
  `cross-site`. Every other request meets the same checks as before. A page on
  a sibling subdomain counts as another site, so serve pages that call modules
  from `publicOrigin`.

- BREAKING: `registry-session` refuses a sign-in hop whose access token `sub`
  is missing or differs from the verified ID token's `sub`, and ends a session
  whose renewal returns an access token or ID token for another subject.
  Either refusal revokes the refresh token the issuer returned. A kind that
  signs in at `issuer` needs a provider that puts the same subject in both
  tokens. A provider whose access token subject differs, for example one that
  issues a subject per application, signs in as a separate sign-in provider
  instead, whose ID token Session exchanges at `issuer`.

## 0.58.0

- `rstack service check` now reads the Session file named by `session` in
  `service.yaml` as a `PlatformSessionRuntimeConfig` document, validates page
  modes (`public` vs `signIn`), page keys, module ID uniqueness, gateway route
  name uniqueness, and route prefixes (cleanliness, reserved Session, function,
  and release paths, exact-match root rule, and duplicate canonical prefixes),
  and reports declared public pages in `publicPages[]` (`prefix`, `match`,
  `public: true`, `reachable`: `full` or `partial`, and `shadowedBy` naming any
  longer module or signed page under that prefix) with matching human summary
  lines. `publicPages` is emitted as `[]` when `service.yaml` names a `session`
  file with no public pages, and omitted when no `session` file is named.
- BREAKING: `rstack service check` now refuses a Session file named in
  `service.yaml` that is unreadable or over 1 MiB
  (`rstack.service.session-input`), or lacks the `apiVersion` and `kind`
  envelope, such as an empty file or a bare `pages:` list
  (`config.missing-envelope`), matching `registry-session check` and
  `rstack service session-functions`. It also refuses invalid page modes,
  unknown page keys, duplicate module IDs, gateway route-name collisions,
  environment expressions, retired keys, and conflicting route prefixes. A
  prefix root page (`prefix: /` without `match: exact`), which `rstack dev`
  previews accept, is refused because Session refuses it outside a development
  preview; set `match: exact`. Previously `rstack service check` did not read
  the Session file.
- BREAKING: `rstack service session-functions` (with and without `--check`)
  shares the same route validation and now also refuses invalid prefixes
  (`rstack.service.invalid-prefix`), `/registry-call-pass` overlaps
  (`rstack.service.release-path-overlap`), invalid page modes
  (`rstack.service.page-mode`), unknown page keys (`config.unknown-key`),
  duplicate module IDs (`config.duplicate-id`), and gateway route-name
  collisions (`rstack.service.route-name-collision`), reporting all route
  findings together.
- `rstack dev` adds the `productTokens` client of each external sign-in kind
  whose Session module targets a Document Store entry to that Document Store's
  `allowedClients`, and binds it in `assertionIssuers` to the run's local
  stand-in issuer, so the exchanged token is accepted. Document Store runtime
  verification, production configuration and `rstack identity generate` are
  unchanged.

## 0.57.0

- BREAKING: Require a `sessionExchangeClients` entry (`id`, `identityProvider`,
  `products`, `roles`) in `PlatformIdentityDeployment` for every external
  sign-in kind when running `rstack identity generate thunderid
  --session-runtime-config FILE`. Existing scope-free hosted deployments must
  add one entry per external sign-in kind with `roles: []` and list every
  product whose audience that kind reaches. The generator checks pairing,
  provider identity, audience equality, human claim-free non-exchange roles,
  exact per-audience scope equality, client admission, and profile scope
  isolation in one run, replaces `identity.session.exchange-scopes` with
  `identity.session.exchange-grant-unenforced` on ThunderID 1.0.3, records
  `sessionExchangeClients` in `identity-receipt.json`, and prints a
  plain-language summary line per entry.
- Registry Session refuses the whole sign-in when an external product token
  exchange returns an unrequested scope in the token response `scope` parameter
  or the JWT `scope` claim, including any scope returned on an empty scope
  request.
- `rstack service session-functions` validates external sign-in kinds against
  `sessionExchangeClients` in `identity-receipt.json` instead of refusing them
  as missing `sessionApps`, and maps `callers.page.roles` to external sign-in
  kinds through the receipt.
- The reference Functions host exempts each mapped connection relay `host:port`
  from the egress proxy automatically alongside the products door, so `fetch`
  and `node:http` calls over a `tcp` connection reach their approved relay
  directly while inherited proxy environment variables remain discarded.
  The Helm chart and Compose reference READMEs also clarify that the egress
  proxy is the default HTTP client route rather than a same-namespace loopback
  boundary.
- The `--public-origin` refusal message now names the real condition: services
  with an authored Session file (public pages, public functions or an external
  sign-in) are unsupported. Previously it mentioned only standalone applications
  and external sign-ins.
- On an HTTPS public origin the per-run Session cookies carry the `__Host-`
  prefix and the development issuer cookie carries the `__Secure-` prefix. HTTP
  loopback names are unchanged.
- The preview gateway validates relayed issuer `Set-Cookie` attributes on HTTPS
  (requires `Path=/_rstack/issuer`, `Secure`, `HttpOnly`, and no `Domain`) and
  refuses a loopback `Host` on requests with browser signals or on issuer and
  session paths.
- The docs now state that the preview host is inside the trust boundary, that
  the gateway port is not stable across runs, and correct the proxy cookie
  wording.
- Registry Session adds `product: evidence-oid4vp` on module declarations,
  requiring a dedicated verifier audience (never `person` or `personAudience`).
  Service functions can open OpenID4VP presentation sessions as the signed-in
  resident through `asCaller` for native sign-in kinds, with
  `registry-call-caller` `subject` and `issuer` matching the swapped verifier
  token's `sub` and `iss`. External sign-in kinds keep a shared service actor
  until external product-token exchange grants enforce scopes.
- `registry-platform-authcommon` adds the product-scoped `FailedCheck::TokenSubject`
  (`token-subject`, admission class, HTTP 403) refusal check.
- Registry Session adds `rateLimits.globalPublic` (`requestsPerMinute` and
  `burst`, bounds 1 to 1,000,000, default 900 a minute and burst 300) to size
  the shared unsigned bucket for public pages and public functions
  independently of `rateLimits.globalSignIn` and `session.maximumPendingSignIns`.
  To keep today's public limit, set `globalPublic` to your current
  `globalSignIn` values.
- `rstack service check`, `rstack dev`, and `rstack identity generate` now make
  public BReg browse and scope review explicit. A public function that reaches a
  BReg `list` grant with no `requiredFilters` is refused by `rstack service check`
  and `rstack dev` (`rstack.service.function-public-browse`) unless
  `callers.public.browse: owner-approved` is written in `service.yaml`, and
  writing `browse: owner-approved` when the function reaches no BReg browse list
  is refused (`rstack.service.function-public-browse-unused`). Each selected
  public BReg profile must also require at least one scope that no non-selected
  profile in the project requires, enforced by `rstack service check`
  (`rstack.service.function-public-authority`), `rstack dev`
  (`rstack.dev.invalid-role-assignment`), and `rstack identity generate`
  (`identity.deployment.public-function-authority`). `rstack service check`
  reports each reached list's `mode` (`search` or `browse`) and `minimumLength`.
  When upgrading existing public functions, add a dedicated scope to each
  selected public BReg profile and regenerate the deployment identity, and
  either add `requiredFilters` to each reached BReg `list` grant or write
  `callers.public.browse: owner-approved` in `service.yaml`.
- BREAKING: `rstack service access-report` (`RStackAccessReport`) now includes
  each reached product's `accessProfiles` for the selected service role on both
  `identities[]` and `functions[].asService`, reports added or removed profiles
  in `--since` and `--against` comparisons, sets `personCanStartServiceCall` to
  `true` for public functions that act as a service, records public browse
  approval (`Public browse lists: approved by the owner` or `not approved`),
  and labels public function concurrency as `Concurrent public calls (all
  visitors share one caller)`. Regenerate kept `access-report.txt` files with
  `rstack service access-report --write`, and regenerate saved JSON baselines
  from earlier releases (or compare with `--since`).
- `rstack dev` supports mixed Session sign-in kinds in live local previews.
- Read the local preview function pointer through a single `O_NOFOLLOW` file
  handle to remove check-then-read races, and expand GitHub Actions CodeQL
  coverage.
- The Stack Kubernetes operator (`deploy/stack_operator.py`) resumes interrupted
  commands without manual cleanup by fencing operations with a Kubernetes Lease
  and verifying Job and NetworkPolicy ownership before mutation. Operator Roles
  must grant `list` on Jobs and NetworkPolicies and `get` and `update` on Leases
  as documented in `deploy/OPERATIONS.md`.

## 0.56.1

- From v0.56.1, the Stack release inventory includes the reference Functions
  host image, `ghcr.io/registrystack/functions-host`. Use the verified release
  digest to pin the host for a checked bundle.
- Source builds use Alpine musl on a scratch base. The shell-free image defaults
  to UID and GID 65532 and starts Node with the egress preload. Running the
  host from source needs a Node 24 release with `http.setGlobalProxyFromEnv`.
- Experimental `rstack dev start --public-origin` serves shared development previews through a local HTTPS reverse proxy.
- Registry Session accepts an HTTPS `publicOrigin` with `cookieNamespace` under
  `development-loopback` in development posture.
- The public-origin preview supports shared Session previews on the built-in development issuer.
  It refuses services with an authored Session file, and the preview host is inside the trust boundary.
- BREAKING: The reference Helm chart serves an application whose checked
  manifest declares no functions with its page listener only, and refuses a
  `functions` upstream or function connections for it at render. Migration:
  remove them, and pin a v0.56.1 host, preferably the published
  `functions-host` image at the digest in the verified release manifest, or one
  rebuilt from this release, in the same upgrade. A host built from v0.56.0
  exits without a functions door.
  `deploy/one_host_config.py --chart-pages` prepares the chart's Session
  runtime file and gateway from the service's own Session inputs.
- The reference chart mounts a pre-staged BReg package from a relative claim
  directory with `breg.package.subPath` and `breg.operation.candidate.subPath`.
  The single-server `prepare_local.py` recipe refuses them.
- The reference chart's `session.upstreams` accepts `target: coordinator`, and
  refuses it unless both the Session and Coordinator NetworkPolicies are enabled.
- Reviewed Helm service bundles can include Coordinator with
  `deploy/helm_service_bundle.py --coordinator-runtime`. The Stack operator
  activates it once with the `apply-initial` Coordinator Job kind, which needs
  the v0.56.1 Coordinator image, and records an immutable activation receipt
  before it opens the Session front.
- The Stack operator's `install`, `upgrade`, `stop` and `adopt-restored`
  refuse a release that serves Coordinator outside a reviewed Coordinator
  bundle, before changing anything. Set `coordinator.serve` to `false` first.
- The reference chart adds an opt-in `evidenceOid4vp` workload for the
  Evidence OpenID4VP verifier. Its Ingress routes only the wallet-facing paths,
  and it takes secrets by Kubernetes Secret name only.

## 0.56.0

- Registry Session can serve public pages and functions without sign-in.
  Public mode is opt-in. A page with `public: true` admits unsigned `GET`
  and `HEAD`. A function with `callers.public: {}` runs under its own
  `asService` role with an issuer client dedicated to that role. It reaches
  only its declared BReg and Scheduling products, through a pass bound to
  its declaration digest. A sign-in cookie adds no authority to a public
  function, and each product still decides what the public identity may
  read. Session admits every public request, including page assets,
  through one bucket shared by all visitors. The bucket is separate from
  sign-in and uses the `rateLimits.globalSignIn` limits. Enforce per-client
  limits, connection limits and request-body timeouts at your ingress.
  Session writes one `registry-session-public-audit/v1` record per
  function, declaration, outcome and UTC minute, with counts and no visitor
  data. Generated gateway configuration and the reference host omit public
  requests from access logs. Run `rstack service check` again after you
  activate a changed BReg package or change issuer grants.
- Registry Session can serve an exact signed-in page at `/` with
  `match: exact`. Session refuses `match: exact` on any other prefix with
  `platform.session-runtime.exact-page-requires-root`.
  `rstack service session-functions --check` refuses an overlapping root
  prefix and names `match: exact` as the fix. It refuses two modules or
  pages with the same prefix with `rstack.service.duplicate-prefix`.
- Review declared function authority with `rstack service access-report`. Keep
  `access-report.txt` beside `service.yaml` to require a current report when
  checking the service or exporting its preview. Preview exports include
  `access-report.json` in the bundle digest.
- Local preview sign-in pages make the next action visible, and the Registry Session signed-out page links back to sign-in for a configured application page.
- External Session sign-in and the local eSignet stand-in accept audience-specific product token scope lists, including separate Casework and BReg source scopes.
- BREAKING: Remove the test-only `testOnlyPlaintext` key from PostgreSQL
  configuration. Delete it and use `database.transport: loopback-plaintext`
  (`store.transport` for Adapter jobs) for a database on the same host.
  Leave the transport unset to use verified TLS. Private network plaintext
  requires `private-network-plaintext` and development posture.

## 0.55.1

- Development previews with live Casework context use one application address. Registry Session checks the signed-in reviewer and supplies BReg authority for the configured source profile.
- Authored eSignet sign-in works locally with synthetic people. Subjects remain stable across restarts with kept data.
- BReg GIS journeys keep the authored query. Generated TypeScript Record and page helpers request JSON on mixed-media routes.

## 0.55.0

- Supported local service previews use one sign-in address through Registry Session.
- Page functions can use scoped service grants for the product bound to their declared function role.
- Opted-in service identities can request scoped development tokens. Framework previews can use a shared application origin and reload built pages.
- Managed Evidence accepts bounded BReg integer facts at the authored limits.

## 0.54.0

- Registry Session supports external OIDC sign-in and resource-bound product token exchange.
- Development previews support an Evidence source over the run's BReg, status by project, and a retained issuer address.
- Function callers receive confirmed no-write outcomes across the reference host, Session and local preview.

## 0.53.0

- BREAKING: Configured audit journal basenames are limited to 193 bytes.
  The limit leaves room for operator companion streams and their recovery files.
  Basenames use ASCII letters, digits, dots, underscores, and hyphens.
  They cannot start with a hyphen or two dots,
  contain `.torn-stage-`, start with `.audit-torn-`, or end with a reserved
  companion suffix such as `.torn`, `.lock`, `.seq`, `.seq.tmp`, or an
  eight-digit segment suffix. The reserved-name checks ignore ASCII case.
  Reopen a stream with the exact spelling of its active path. Recovery
  repairs an extra staging hard link to the stream's canonical archive and
  reports other staging files by name and size for operator inspection.
  To migrate a refused name, choose an unused compliant basename. Stop audit
  writers, operator commands and shippers, and keep a rollback copy. Move the
  active file, numbered segments, `.seq` and any `.torn` archive together.
  Repeat for operator companion streams and their separate sequence files.
  Keep and inspect ambiguous staging files. Update readers and shippers before
  resuming. See [Migrate an audit journal basename](../../crates/registry-platform-audit/README.md#migrate-an-audit-journal-basename).

- BREAKING: Configure deployed Casework in session mode for live source reads.
  Set `sourceReads` on the Session module. Casework receives the reviewer's
  Casework bearer and presents it to the private review door. Session
  validates the live session and supplies the reviewer's BReg token for
  the configured profile. The `rstack dev` actors preview configures current-source
  Casework in session mode and starts a run-private loopback review door.
  Casework presents the actor's Casework credential and the door uses the
  same actor's BReg credential on the three profile-bound source reads.
  Session rejects `sourcePair`, `senderListener` and `gateway.service.senderPort`.
  The chart rejects `session.caseworkSender`.
  The sender problems `session.request-timeout`, `session.upstream-unavailable`
  and `session.upstream-timeout` have been removed.

- The TypeScript package's `functions` entry uses the service's generated
  handler types and exposes only the secret names that function declares.

- TypeScript function tests can use `fakeContext` for explicit product stubs
  and `expectRetrySafe` to compare answers to the same keyed call.

- TypeScript functions can throw `FunctionProblem`. The binding maps Session
  and product failures to function problems. Its retry status and uncertainty
  reflect the caller kind and calls the function dispatched.

- Pages can use `functions.attempt(name)` to keep the same key across uncertain
  answers. The invoker retries calls the host did not start, and confirms a
  signed-out session with `GET /session/me`.

- TypeScript functions derive stable idempotency keys from the caller and
  incoming call key. A keyed product write uses its operation and call order
  by default. Functions can name a write with `ctx.idempotencyKey` or request
  a fresh key for one write.

- Session admits declared machine and Coordinator callers on a dedicated
  function route. It verifies the function audience, scope, client and token
  claims, then audits the admission before giving the host a call pass.
  Machine writes require an idempotency key.
- Session swaps function passes for the declared service identity's token
  for each destination audience. It audits service swaps before returning
  the token and limits a person's page calls once per call that uses
  service authority.
- The functions and review listeners refuse loopback binds. They accept a
  Unix socket or a private network address. The gateway strips all case
  variants of the reserved Session cookies.

- Generate and check Session's functions block with
  `rstack service session-functions`. It uses the checked service declaration,
  the deployment's Session modules and sign-ins, and the identity receipt.
  Regenerate older receipts for services with functions to include their
  caller bindings. `rstack identity check` now validates identity receipts.

- A running service preview issues functions-audience tokens for CLI and
  Coordinator callers and gives functions their declared `asService` clients.
  The machine door applies the declared caller roles and requires an
  idempotency key for writes. `rstack function call` prints the key it
  generates when `--key` is omitted.
- TypeScript functions receive the verified machine `clientId`. The binding
  carries `Retry-After` on a service identity rate limit and reports whether
  an earlier write may have landed.

- Session can use `sourceReads` on a Casework module. A private gateway
  listener checks the person's Casework bearer against live sessions, then
  forwards an allow-listed review read to the configured BReg cluster.
  Each indexed-bearer decision is audited before the door answers.
- Session audits refusals on live function passes even when the request
  reaches the wrong path or carries a cookie or source-profile header.
- Session requires tokens for a configured Casework source audience to carry
  exactly that audience at sign-in and renewal.

- Preserve hosted function signing keys across identity generations with
  `--reuse-keys-from`. Rotate with `--rotate-function-key` and retire a
  previous public key with `--retire-function-key`.
- Generated function caller files declare their secret providers and exact
  client assertion audience. The default caller and Session role keys are
  written to separate directories. Regenerate caller files and set the
  declared file root when deploying them to another host.
- The default function caller receives scopes for machine functions
  declared without roles. Machine functions that list roles admit clients
  holding one of those roles.

- Hosted identity generation reads `publicOrigin` and client
  `coordinatorProject` bindings from `identity-deployment.yaml`. It renders the
  functions audience and scoped machine clients, creates a signing key for
  each function service role, and writes the default caller's
  `function-caller.yaml` beside its private key.
- The issuer projects `registry_actor_kind: service` on every client with a
  functions grant, including Coordinator clients in a deployment whose
  product facts omit the claim.
- `rstack function call` sends a machine request using a generated caller
  file selected by `--caller` or `RSTACK_FUNCTION_CALLER`. It prints the
  function response body and maps the HTTP result to the launcher exit codes.

- TypeScript function handlers receive valid future caller `via` tokens unchanged.
  The generated person and service types allow comparisons with new tokens.

- The local preview enforces each function's declared request size, timeout,
  and concurrency limits from the bundle manifest. Overlapping calls above
  either concurrency limit receive `function.not-started` with `Retry-After: 1`.
  TypeScript function bindings reject requests larger than `bodyBytes` and
  answers that declare a larger `Content-Length`. The local gateway separately
  limits collected answers to 4 MiB after decoding, and answers
  `function.timeout` when an upload or answer reaches the call deadline.

- Functions in an actors preview can reach Adapter, Documents, Evidence,
  Messaging, Render and Scheduling through the synthetic actor's product
  grant. Coordinator and Evidence use the service's authored function
  reference on the pass door. The preview checks each declared secret has
  an owner-only development value before starting the function host.
  TypeScript function bindings generate a typed client for each declared
  product. Adapter and Render clients are server-only. The preview refuses
  plans where an admitted actor lacks a grant to a product the function uses.

- BREAKING: `adapter` and `render` are reserved generated client member names.
  Rename a BReg, Coordinator or Evidence project whose generated client member
  uses either name.

- `rstack dev` runs several BReg, Coordinator or Evidence projects from one
  service, with isolated storage, audiences, and product credentials. A
  function addresses each project by its declared reference.

- BREAKING: `functions` in `service.yaml` is a mapping of function IDs to
  their declarations. The list form is refused with
  `rstack.service.function-list-form`, which shows the mapping. A declaration
  names `asCaller`, the service products the function reaches as the person
  who calls it, and `callers`: `page`, with optional human `roles`,
  `machine`, with optional service `roles`, and `coordinator: {}`, which
  admits every Coordinator project of the service. Without `callers`, any
  signed-in person may call the function from a page, and the service file
  warns with `rstack.service.function-any-signed-in-person`, as it does for
  `page` without `roles`. A function names a BReg project by its project ID,
  the service's one Coordinator or Evidence project as `coordinator` or
  `evidence` and each of several by its project ID, and any other product by
  its kind. A kind written where the service names its projects is refused
  with `rstack.service.function-product-spelling`, which names them.
  Coordinator and Evidence project IDs cannot produce reserved client members,
  except for a project named after its own kind. Distinct BReg, Coordinator,
  and Evidence project IDs must produce distinct camel-case client members.
  `asCaller` needs a person among the callers: a function only machines or
  Coordinator call is refused with
  `rstack.service.function-as-caller-without-person`. It may also name
  `asService`, a service `role` and the `products` the function reaches as
  the service. The role needs an access profile for each product's kind, and
  a function with `asService` must declare its callers. `secrets` lists the
  secret names it receives, each 1 to 63 lower-case letters, digits and
  hyphens, starting with a letter. `outbound` lists the host names it calls
  outside the service, and nothing enforces it yet. `limits.timeoutSeconds`
  bounds one call: 10 seconds by default, at most 60 with a page caller and
  900 otherwise. `limits.bodyBytes`, 1 MiB by default and at most 8 MiB, and
  `limits.concurrency`, 8 calls at once per caller and 32 in all by default,
  are checked in the service plan and applied by `rstack dev`. A service with functions
  must name its `service.publicService`. Every product and role resolves in
  the same file, an empty list is refused, and `rstack service plan` reports
  every finding at once under a `rstack.service.function-*` code.
  `rstack service check` prints the warnings, and refuses them with
  `--deny-warnings`. For a browser preview, `rstack dev check` and
  `rstack dev start` also report these warnings from `service.yaml`.
  `rstack dev check --deny-warnings` refuses them.
  `callers.webhook`, `schedule`, `store`,
  `limits.stream`, `limits.rounds` and `limits.serviceCallsPerMinute` are
  reserved and refused with `rstack.service.function-not-available`. A
  function may not call Discovery.
- BREAKING: `preview.functions` and `preview.coordinatorFunctions` are
  removed from `dev.yaml`. The preview serves every function with a page,
  machine or Coordinator caller. A function with a page caller is the
  page's, and only the actors holding one of its page roles may call it.
  Coordinator may call only a function with a machine or Coordinator caller,
  and plays every such caller under `rstack dev`. A call stops at the
  function's declared timeout. In an actors preview, `rstack dev` binds each
  function's `asService` role to the products the function declares.
  The preview reports any product it cannot route in a `service.yaml` error.
  `preview.secrets` maps each secret name a served function declares to a
  `secret:file/<file>` reference under `fixture/`.
  `rstack dev` copies each value into an owner-only run file, which only the
  functions that declare the secret receive. A declared secret without a
  value refuses the preview, naming the function and the secret.
- BREAKING: the preview manifest names the service in `serviceId`, from
  `service.publicService`, and lists each function as an item instead of a
  name: its `id`, its module as `entry`, the `secrets` it declares, and its
  `timeoutSeconds`, `bodyBytes` and `concurrency`. `rstack dev
  export-preview` refuses a manifest without a valid `serviceId`, so a
  service that exports its preview names `service.publicService`.

- BREAKING: under `rstack dev`, a function call gets a call pass instead of
  the person's credential. A function's `index.ts` exports
  `defineFunction(name, handler)` from `generated/server.ts`, replacing
  `defineFunction(handler)`. The name is the function's folder name, and the
  run refuses a module that names another function. `defineFunction`
  returns the function's module, with `handle(request, host)` and
  `notStarted(request)`. The handler is `(request, ctx)`. For a function a
  page calls, `ctx.asCaller` holds one typed client per product it declares,
  acting as the person. Each client sends its calls with the pass to the
  preview's internal listener at `/products/<product>/`, which swaps the pass
  for the person's credential for that product. `ctx` also holds the
  `caller`, the function's own `secrets` under their declared names, the
  call's `deadline` as a `Date` with `timeLeft()`, a `signal` that aborts
  shortly before the deadline, `afterResponse` for work after the answer,
  the `callId`, `log` with `debug`, `info`, `warn` and `error`, `basePath`
  and `version`. A pass works only on the internal listener, only for the
  function's declared products, and until its deadline or until the binding
  ends the call after the answer and its `afterResponse` work. The listener
  answers as the session service's pass check does, with a marked
  `session.call-ended`, `session.restarted` or `session.refused` problem.
  It refuses a `Cookie` or `Registry-Source-Profile` header and a product
  path with an empty, `.` or `..` segment, a backslash, or an encoded `/`,
  `\`, `.` or `%`. Each actor holds at most 16
  live passes, and the preview answers busy above that. The handler never
  sees the pass or a credential, nor a `Registry-*` or `X-Envoy-*` header.
  Function calls take any method, subpaths under `/api/functions/<name>/`
  and queries. The handler sees that public URL. Request bodies can be as
  large as the function's `limits.bodyBytes`. A function's answer keeps its own headers and cookies, except the
  session service's cookies and any `Registry-*` header. It gets the call's
  `Registry-Call-Id` and, unless it sets its own, `Cache-Control: private,
  no-store` and `nosniff`. A handler that throws gets 500 `function.failed`,
  and one that has not answered by the deadline gets 504 `function.timeout`.
  An answer body that has not ended by the deadline is cut there with an
  error, so the call still ends on time.
- Under `rstack dev`, the gateway reads a function's answer up to 4 MiB once
  decoded. A larger answer gets 500 `function.answer-too-large`, and an
  answer whose content coding does not decode gets 500 `function.failed`,
  where both were 502.
- Under `rstack dev`, the gateway removes every `Registry-Call-*` header a
  page sends or a function answers, and sets the call's own: the pass, a
  call ID of 32 lowercase hex characters that is also the trace ID of the
  call's `traceparent`, `Registry-Call-Timeout` with the milliseconds left,
  and `Registry-Call-Caller` with the caller as base64url JSON. For a page
  call that is the person the run signs in as the actor: subject, issuer and
  sign-in kind, with no claims, from the run's own records and never from a
  credential. A preview with page functions names its actor.
- Under `rstack dev`, a call pass has the session service's form, `rsp1_`,
  the run's boot ID, `_` and 43 base64url characters. The binding ends it
  with `DELETE /registry-call-pass` on the internal listener, which answers
  204 for any pass of that form.
- Under `rstack dev`, each function's call deadline and host timeout follow
  the function's declared timeout: at most 60 seconds with a page caller and
  900 seconds otherwise, or 10 seconds when it declares none. A page function
  the plan restricts to some actors answers any other actor's call with 403
  before a pass is minted.

- `rstack service plan` reports a native BReg and Casework review pair from the
  projects in `service.yaml`. The report includes the exact context contract.
  The development plan can reuse the authority, Action and provider from that
  pair. Keep its producer selection and local identities in `dev.yaml`.
  Existing development plans with full bindings remain supported.
- `registry-session` gives a page's call to a service function a call pass
  instead of a token. A runtime file declares a `functions` block with an
  optional `serviceId`, `passes` (live passes per session, default 16, per
  function, default 64, and in total, default 1024) and `entries`, a mapping
  keyed by each function's id, each with its `prefix` `/api/functions/<id>`,
  `callers.page.signIns`,
  `timeoutSeconds` (1 to 60, default 10) and `asCaller`, the
  `{product, module}` pairs it reaches as the caller. A function needs a
  loopback `passCheckListener`, `gateway.service.passCheckPort`,
  `gateway.internalDoors.functions` (`unix:<path>` or `<address>:<port>`)
  and `gateway.functionHost.address`. No module or page prefix may sit
  under `/api/functions` or hold `/registry-call-pass`. Every method of a
  function call must come from the service's own page. The check mints the
  pass (`rsp1_`, an id drawn at each start and 43 base64url characters,
  held only as a digest), records the admission, and sets
  `registry-call-pass`, `registry-call-id` (32 hex), `registry-call-timeout`,
  `registry-call-caller` and `traceparent` with no token. The host calls a
  product at `/products/<product>/...` on the gateway's internal door with
  the pass as its bearer and `registry-function-authority: caller`, and the
  pass door swaps it for the person's token to that product's module while
  the session lives, recording each swap. A pass that ended answers
  `session.call-ended`, one from before a restart `session.restarted`. A
  call or swap the audit journal cannot record is refused.
  `DELETE /registry-call-pass` gives a pass back early and answers 204 for
  any pass. Every answer to a function call, the service's refusals
  included, carries one `Registry-Call-Id`, and the gateway removes any the
  host writes.
- `registry-session gateway envoy` writes `internal-listener.yaml`, a
  `registry-session-pass` cluster and a `registry-session-functions`
  cluster when the file declares functions. A function route keeps the
  public path, waits the function's timeout plus 2 seconds, never retries,
  adds `nosniff` and carries no bearer.
  `--verify-assembled` requires the internal listener exactly as generated
  and refuses anything else that names the pass or function host cluster
  or reaches the pass check listener or the internal door. The head filter
  removes every `registry-call-*` header both ways when functions are
  declared.
  The checked route inventory lists each function under `functions`, apart
  from the modules, with its prefix, the sign-in kinds that may call it and
  the modules it reaches, and its sign-in digest covers them.
- The generated cookie strip now also removes any `Set-Cookie` that names
  one of the service's cookies from an upstream's answer. The service's own
  routes keep setting and clearing them.

- Update Wasmtime LTS to 48.0.11 in the platform executor and BReg handler SDK
  for RUSTSEC-2026-0633 to RUSTSEC-2026-0643 and RUSTSEC-2026-0646 to
  RUSTSEC-2026-0648.

- In `dev.yaml`, a preview actor's product routes take `put` and `delete`
  lists beside `get` and `post`, and a path may hold one `{requestId}`
  segment for Casework review requests.

- Tightened: `--verify-assembled` reads `%CEL(...)%`, `%TYPED_CEL(...)%`
  and `%COALESCE(...)%` (in any letter case) as copying a credential,
  because they reach a header without naming it, and refuses them. It also
  refuses `%SECRET(...)%` and `%FILE_CONTENT(...)%`, which write out a secret
  or a file, and every `formatters` entry except the metadata and query-less
  request header formatters. This holds for `access_log` and `upstream_log`
  formats anywhere in the file and, in a manager serving the public
  authority, for local reply mappers and body format, host and per-route
  filter configurations, and headers added above the generated routes. The
  CEL access-log filter and `%ENVIRONMENT(...)%` stay allowed.
  A host that set a refused member on that virtual host must move it to a
  separate virtual host. A refused route configuration, manager or router
  member, a host local reply mapper or a `body_format` must move to
  a separate connection manager on its own listener. Host code must move to
  a separate Envoy process.
- BREAKING: every connection manager that routes to a Session cluster must
  set `normalize_path: false`, `merge_slashes: false` and
  `path_with_escaped_slashes_action: KEEP_UNCHANGED` (or `REJECT_REQUEST`),
  and no `path_normalization_options`. `--verify-assembled` refuses
  otherwise. `--standalone-out` writes these values. Regenerate a standalone
  file written by an earlier binary, and add the three settings to a
  hand-assembled gateway.

## 0.52.0

- In `dev.yaml`, `preview.coordinatorFunctions` selects functions callable only by Coordinator.
  The generated `defineFunction` binding passes the authenticated caller kind as its third
  argument. Coordinator calls receive a request without the `Authorization` header and a
  credential-free client that refuses registry operations before dispatch.

- BREAKING: Runtime and migration PostgreSQL URLs with `sslmode=require` or
  `sslmode=verify-full` are refused under a plaintext transport. Set
  `database.transport` to `verified-tls` to use TLS, or remove `sslmode` from
  the URL to keep the configured plaintext transport.

- BREAKING: Provisioning and `rstack dev` refuse `sslmode=verify-ca` in administrator URLs.
  Use `sslmode=verify-full` to verify the server certificate chain and hostname.

- PostgreSQL URLs accept `sslmode=verify-full` for transports that verify the server certificate chain and hostname. Unsupported modes, including `verify-ca`, receive a value-free diagnostic naming `sslmode` and the accepted values.

- BREAKING: Generated configuration posture summaries in JSON reports now use
  sentence wording, starting with an uppercase letter and omitting the final
  period. Migration: replace matches on the `summary` text with exact matches
  on the setting's stable `code` field. For example, match `code` equal to
  `platform.posture.jwt-access-token` in `explicitProductionSettings`.
  Use `summary` for display and `pointer` to locate the setting.

- A refused token whose `aud` claim does not name the issuer entry's
  `audience`, or whose `exp` time has passed, now carries a fixed remedy on
  the operator's `request refused` log line, naming the `aud` claim and the
  entry's `audience`, or the `exp` claim. Every runtime that verifies tokens
  through the shared issuer set logs it. The remedy names keys and claims,
  never a value.

- Add `rstack dev export-preview PROJECT --output DIRECTORY`. It checks and builds a project's service preview without starting a service, and writes exactly the preview manifest, each compiled function and every file of the manifest's `staticOutput` into a new directory, refusing an existing path or a project without a preview. It prints the bundle digest beside the manifest's `declarationDigest`. The bundle digest is the lowercase hex SHA-256 of a compact UTF-8 JSON array of `["path","sha256"]` pairs, one per file, with the path relative to the bundle using `/` and the file's lowercase hex SHA-256, sorted by the bytes of the path. Two exports of the same source give the same bytes wherever the project and the state directory are. The business-registration reference host pins this digest, computed the same way over every bundle file.

- The preview manifest leaves out `product.project`, the absolute path of the BReg project it was built from, so its bytes no longer depend on the build location. Nothing read the member.

- `createHolderActionHandler` takes an optional `{ onOutcome }` hook that receives one outcome per answer: its class, its checked attempt key and its HTTP status, never a submitted or prepared value or the credential. The hook may be async; a throw or rejection is logged and leaves the answer unchanged.

- BREAKING: every provision tool reads `caBundleRef` (`/database/caBundleRef`,
  or `/store/caBundleRef` for `adapterctl job provision`) with the one CA
  bundle reader the runtimes and `rstack dev` use, `pem_roots` in
  `registry-platform-postgres`, when it reads the runtime file. A bundle that
  holds no usable certificate is refused at the member in both modes, with
  `platform.provision.ca-bundle-no-certificate`, `ca-bundle-invalid-pem` or
  `ca-bundle-unusable-certificate`. `--print-sql` no longer plans over such a
  bundle, and apply reports these codes at the member where it reported
  `platform.provision.admin-ca-invalid` with an empty path.
  `admin-ca-invalid` remains for a TLS provider or platform root failure.
  Migration: scripts that match `admin-ca-invalid` for a bad bundle match the
  `ca-bundle-*` codes. The reader ignores text outside the certificate
  blocks in any encoding, so provision now accepts a bundle with a Latin-1
  comment, as the runtimes did. It also skips a leading byte-order mark, so
  every runtime and provision tool now trusts the first certificate of a
  BOM-prefixed bundle, which the runtimes refused or skipped before. Every
  provision tool now words a secret or public-document refusal with its
  reason and the fix the error names.

- BREAKING: every `provision` tool reports a database member's secret or
  public-document refusal with one shared code per refusal kind, at the
  member's pointer: `platform.provision.secret-reference-invalid`,
  `secret-provider-disabled`, `secret-providers-invalid`,
  `secret-unavailable`, `secret-file-unsafe`, `public-document-unsafe`,
  `public-document-private-key`,
  `secret-unreadable` and `secret-value-invalid`, all under
  `platform.provision.`. A URL secret that is not UTF-8 text is
  `secret-value-invalid`, with a message that names the encoding, and a
  secret provider refusal carries the same code at `/secretProviders`, except
  in `bregctl`, which reports it as a refused runtime file. Migration: scripts that match these refusals by code
  replace `config.refused` (`bregctl`, `documentsctl`, `messagingctl`,
  `schedulingctl`, `adapterctl provision` and `adapterctl job provision`),
  `coordinator.runtime-config.refused` (`coordinatorctl`),
  `casework.runtime.secret-unavailable` (`caseworkctl`), and
  `evidence.store-provision.secret-unavailable`,
  `evidence.store-provision.url-invalid` and
  `evidence.store-provision.secret-provider` (`evidencectl provision`)
  with the new codes. `bregctl provision` reports an unreadable database URL
  or CA bundle at its member rather than as `breg.runtime.secret` with an
  empty path, and `caseworkctl provision` writes the plain member pointer
  rather than prefixing it with `runtime.yaml:`. The codes are listed in the
  errors reference.

- A `provision` tool's human output names the fix for a refused secret file
  or public document once, on its `next:` line. The JSON `message` no longer
  repeats the `suggestedAction`. Runtime refusals keep the fix in their one
  message.

- BREAKING for Rust callers of `registry-platform-config`: `SecretError` removes
  `PublicDocumentNotText`. Migration: remove its arm from exhaustive matches
  and handle invalid CA bundles through the caller's CA bundle errors.

- Publish the `ghcr.io/registrystack/registry-session` container image and its candidate-bound security evidence from v0.52.0.

- The default refusal recorder publishes 45 shared checks. Only BReg adds
  `membership` as an admission check, for a total of 46.

## 0.51.0 - 2026-12-03

- `rstack dev check` refuses incompatible owner reports and mismatched identity facts.
  For Messaging it also checks the staged package, runtime input and tool around facts generation.
- Add `@registrystack/client/holder-function`, a pre-1.0 subpath export of the existing `@registrystack/client` package with no new package name. A trusted host uses `createHolderActionHandler` to invoke one generated BReg Action for a signed-in person, with a declared function that only prepares the input. The function receives one projected value and a signal, never the Request, the bearer or a product client, and runs in the host's process, so the binding minimises arguments for trusted, reviewed code and does not isolate it.
- BREAKING: `dev.yaml` declares its products with the same mapping as `service.yaml`, and `rstack dev` refuses the list form with `rstack.dev.products-list`. Migration: replace each `- {product: KIND, project: PATH, audience: AUDIENCE}` entry with `products.KIND.projects.KIND.path: PATH` for `breg`, `coordinator` and `evidence`, or `products.KIND.path: PATH` for the other products, and move the audience to `audiences.KIND: AUDIENCE`. A directory has one inventory: when its `service.yaml` declares `products`, keep only `audiences` in `dev.yaml`. `service.yaml` also accepts `adapter`, `discovery`, `documents`, `render` and `scheduling` projects.
- The file secret provider accepts `mountPolicy: compose-native`, an explicit
  production setting that also admits a root-owned, single-link regular file
  with mode exactly `0444`, the Docker Compose secret mount shape, under the
  declared root. Startup, `check` (including `registry-mcp check` and
  `registry-session check`) and the `provision` tools report
  `platform.posture.compose-native-secret-mount`. The default rule still
  refuses that shape, and writable files, other owners, extra links and paths
  outside the root stay refused in every case. Registry Evidence and both
  wallet adapters refuse the setting, and saved CLI connections and task
  connection files do not accept it.
- Every runtime reads a static JWKS (`jwksSource.documentRef`, BReg
  `trustedJwksRef`) and every CA bundle (`caBundleRef`, Messaging
  `tlsTrustProfiles.*.bundleRef`) as a public document, and so do the
  `provision` tools for `database.caBundleRef`: group and other may read the
  file, with no setting. Owner, link, write and walk checks still apply, and
  the document is still parsed before use. A refused public document is
  described with public-document wording.
- BREAKING: a public document (a static JWKS or a CA bundle, including
  `caBundleRef` read by the `provision` tools) that holds an armored private
  key block (PEM, OpenSSH or OpenPGP) is refused, even when the file is
  owner-only. Migration: if `caBundleRef` named a combined certificate and
  key file, split the key into its own secret file and point
  `caBundleRef` at the certificates alone.
- Every provision tool refuses a CA bundle that is not UTF-8 text at its
  `caBundleRef` member (`/database/caBundleRef`, or `/store/caBundleRef` for
  `adapterctl job-provision`) when it reads the runtime file, so
  `--print-sql` no longer prints a plan for a binary bundle. Apply still
  parses the PEM and refuses a bundle without a certificate. Every provision
  tool now words a secret or public-document refusal with its reason and the
  fix the error names.
- The shared runtime blocks document publishes `StrictSecretProvidersConfig`
  and `StrictFileSecretProviderConfig`, the secret providers without
  `mountPolicy`. The Evidence OID4VCI and OID4VP runtime schemas embed them,
  so the published contract does not offer a member those runtimes refuse.
- BREAKING for Rust callers of `registry-platform-config`: `SecretError` gains
  `UnsafePublicDocument`, `PrivateKeyInPublicDocument` and
  `PublicDocumentNotText`, and `ProvisionInput` gains `explicit_settings`.
  Migration: add arms for the three variants to exhaustive matches (`SecretFileCheck::public_message` and
  `public_suggested_action` give their text), and fill `explicit_settings`
  from `PostureReport::explicit_setting_notices`.
- Numbered releases ship `registry-session` for Linux amd64, Linux arm64 and
  macOS arm64. It is a standalone release asset: `rstack` does not install it,
  and it has no installer or container image. Upgrade: `rstack update` from
  v0.44.0 to v0.50.0 refuses this release, because those `rstack` versions do
  not recognise the `registry-session` asset. Run this release's `rstack`
  installer as for a first installation, naming the components you use.
  Later updates work from this release.
- `rstack dev` can attach to PostgreSQL on an isolated development network
  when the administrator URL selects `transport=private-network-plaintext`.
  The runner pins the checked numeric address in the generated product URLs.
  Verified TLS remains the default. Production and `provision` keep their
  existing transport rules.

## 0.50.0 - 2026-12-01

- BREAKING: Projects with authored development people must replace their grants with roles defined in `service.yaml` and assigned under `people.<id>.roles` in `dev.yaml`. See the [Stack migration notes](../../release/notes/v0.50.0.md#service-roles).
- `rstack dev start` can launch local previews for explicitly selected actors in synthetic registry projects.
- Configuration ownership diagnostics name the expected owner without relying on an external program.

## 0.49.0 - 2026-12-01

### Operator and application changes

- Runtime images overlay Debian 13 `libzstd1 1.5.7+dfsg-1+deb13u1` to fix
  CVE-2026-124851.

- BREAKING: The TypeScript client removes `private-network-plaintext` and `allowedPrivateCidrs` from its Fetch transport options. Construction throws a `TypeError` if JavaScript passes the retired transport or a defined CIDR value. Migration: remove these options and use HTTPS for remote endpoints or HTTP on loopback.

- BREAKING: Mutable pinned fetch requests require HTTPS or loopback HTTP. Migration: Move explicitly allowed headerless, non-loopback HTTP reads to `ValidatedFetchUrl::read_only_get`.
- BREAKING: Use hyphens in shared hook diagnostic codes. `hook.causation.child_missing_parent` → `hook.causation.child-missing-parent`, `hook.causation.child_not_chained` → `hook.causation.child-not-chained`, `hook.causation.child_own_parent` → `hook.causation.child-own-parent`, `hook.causation.hop_beyond_ceiling` → `hook.causation.hop-beyond-ceiling`, `hook.causation.invalid_id` → `hook.causation.invalid-id`, `hook.causation.root_carries_parent` → `hook.causation.root-carries-parent`, `hook.causation.root_not_own_root` → `hook.causation.root-not-own-root`, `hook.declaration.abi_missing` → `hook.declaration.abi-missing`, `hook.declaration.abi_unknown` → `hook.declaration.abi-unknown`, `hook.declaration.before_phase_remote_handler` → `hook.declaration.before-phase-remote-handler`, `hook.declaration.id_duplicate` → `hook.declaration.id-duplicate`, `hook.declaration.id_empty` → `hook.declaration.id-empty`, `hook.envelope.bad_shape` → `hook.envelope.bad-shape`, `hook.envelope.invalid_revision` → `hook.envelope.invalid-revision`, `hook.envelope.not_canonical` → `hook.envelope.not-canonical`, `hook.envelope.not_canonicalizable` → `hook.envelope.not-canonicalizable`, `hook.envelope.not_strict_json` → `hook.envelope.not-strict-json`, `hook.envelope.payload_too_large` → `hook.envelope.payload-too-large`, `hook.envelope.time_not_normalized` → `hook.envelope.time-not-normalized`, `hook.message.bad_shape` → `hook.message.bad-shape`, `hook.message.not_canonical` → `hook.message.not-canonical`, `hook.message.not_canonicalizable` → `hook.message.not-canonicalizable`, `hook.message.not_strict_json` → `hook.message.not-strict-json`, `hook.message.output_too_large` → `hook.message.output-too-large`, `hook.proposal.answer_conflict` → `hook.proposal.answer-conflict`, `hook.proposal.no_principal` → `hook.proposal.no-principal`, `hook.proposal.outcome_refused` → `hook.proposal.outcome-refused`. Migration: match the new codes.
- BREAKING: `rstack dev` reads the `RStackJourneys` companion named by `journeyFile`. Starters write `dev-journeys.yaml` at the project root. Migration: rename `scenarioFile` to `journeyFile`, move the companion to `dev-journeys.yaml`, and set its `kind` to `RStackJourneys`, `apiVersion` to `id.registrystack.org/formats/rstack/journeys/v1alpha1`, and list key to `journeys`.
- `rstack dev` checks the PostgreSQL 17 minimum when provisioning over TLS and reports the provisioning step when retained database objects differ from the expected setup.

- BREAKING: Registry MCP refuses a runtime configuration file that another account can change. Migration: make the file and its directories owned by root or the runtime account and not writable by others.
- Add `@registrystack/client/mcp` for explicit Registry MCP initialization, tool listing and tool invocation using the shared TypeScript transport and error type.
- `provision` and `rstack dev` attach support `loopback-plaintext` using the runtime's loopback host rule in both development and production postures, pinning the connection to the checked numeric loopback addresses, refusing non-loopback hosts, transport/sslmode disagreements, and `private-network-plaintext` execution (`platform.provision.transport-unsupported`), and emitting `database.transport: loopback-plaintext` with `sslmode=disable` product URLs when `rstack dev` attaches with `sslmode=disable`.
- BREAKING: Production runtimes refuse bearer tokens marked `registry_posture: development`. In production, `registry-session` refuses marked ID and access tokens during sign-in and renewal. Migration: For local runs that accept `rstack dev` tokens, use `REGISTRY_STACK_POSTURE=development` or `--posture development`.
- `registry-session` defaults to production and requires development posture for `listener.tlsTermination: development-loopback`. Both listeners mark development responses and the audit journal records the declared posture.
- `rstack dev issuer <PROJECT>` serves a loopback-only ES256 development issuer from `dev.yaml` with `GET /oauth2/jwks` and `POST /oauth2/token` supporting `private_key_jwt` `client_credentials` and RFC 8693 `token-exchange`, marking every issued token with `registry_posture: development`.
- Render authoring and HTTP callers move to `RenderProject` and `/v1/document-types`. See the migration in the Render changelog.
- `rstack identity` covers every product that writes identity facts and passes the selected issuer entry to each writer. Generation can require an exact issuer URL before writing output.
- BREAKING: In `registry-mcp-edge` (and the gateways built on it: `registry-mcp` and `registry-breg-mcp`), a valid token whose caller is not admitted (its actor kind or its client) answers HTTP 403 `forbidden` without a `WWW-Authenticate` challenge instead of HTTP 401 `invalid-token`, and both live key-source outages and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `temporarily-unavailable`. Migration: Treat HTTP 403 on valid tokens as caller admission failure rather than retrying token acquisition, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: `rstack dev` removes `caseworkContext` from person entries in `dev.yaml` and always issues one scalar-audience token per granted product, automatically configuring `humanSourceAuthentication.audience` on paired Casework context providers, sending `Registry-Source-Authorization` on Casework journey steps that declare `Registry-Source-Profile`, and emitting a `casework-source` companion header file from `rstack dev token`. Migration: remove `caseworkContext` from `dev.yaml` and give each reviewer separate `breg` and `casework` grants with each product's own scopes.
- Add `IssuerSet::verify_with_delegation` to `registry-platform-oidc` so a product can identify a verified delegated token and settle it as a declared agent regardless of copied or declared caller kind, leaving `IssuerSet::verify` unchanged.
- BREAKING: `registry-mcp` and `registry-mcp-edge` use a named issuer map. Migration: Move `issuer`, `jwksSource`, `allowInsecureHttp`, `algorithms`, `allowedClients`, `scopeClaim`, and `maximumTokenLifetimeSeconds` from `resourceServer` into `resourceServer.issuers.<id>` and give each entry an `audience`. In Rust, replace `registry_mcp_edge::token_verifier` and single-issuer `ResourceServerOptions` fields with `issuer_entry` and `ResourceServerIssuerOptions`.
- BREAKING: `registry_mcp_edge::ServerOptions` requires `posture: PostureReport`. Tokens carrying only OpenID Connect scopes (`openid`, `profile`, `email`, `address`, `phone`, `offline_access`) without a declared caller kind are refused before scope checking with HTTP 403 `forbidden` (`actor-kind`). Migration: Supply the runtime posture and declare `actorKind` or `clientActorKinds` for identity-only callers, or give their tokens the required resource scope.
- Production `registry-mcp` and `registry-mcp-edge` refuse bearer access tokens carrying `registry_posture: "development"` with `401` and problem code `platform.task-grant.development-assertion`. In development posture, pre-tool RFC 9457 refusal bodies include `failedCheck` naming the failed check.
- BREAKING: the shared crates no longer carry the Version 1 delivery signature. Migration: verify deliveries with the Standard Webhooks headers.
- The ThunderID journey example acquires task grants only through its own numeric loopback issuer and a numeric loopback Casework service.
- Managed runs create and report new project keys on restart. If a recorded key is missing, the runner names the file and recommends a clean start. BReg reports also recommend a clean start for retention-related refusals.
- Managed stop with `--clean` holds the project lock through cleanup and can use the ID of a stopped or expired run. Clean retries succeed when there is nothing left for the run ID. An early stop names when to retry, and a stalled supervisor names the recovery and clean commands.
- Managed development runs treat an empty Docker daemon ID as unknown and keep checking volume generations.
- Development state requires an absolute directory. Managed volumes record the canonical project path and state root.
- Lost managed run recovery finishes when the PostgreSQL container is gone and reports any remaining rehearsal objects.
- Managed development runs recheck the PostgreSQL volume generation after attaching it.
- External developer issuers and BReg fixture endpoints require numeric loopback HTTP.

- Quote paths in runtime configuration ownership and permission repair commands.
- Runtime configuration ownership refusals name the runtime account when it resolves and explain that changing ownership may require `sudo`.
- The TypeScript Registry delivery verifier refuses a signed top-level `posture` member. Use the Standard Webhooks entry points for generic payloads.
- Runtime checks and startup logs report loopback HTTP issuer and JWKS endpoints as explicit production settings.
- Development allows group-writable runtime configuration paths. Ownership and permission refusals identify the first failing path and how to fix it.
- Loopback plaintext database transport reports a bracketed-host diagnostic when it refuses a bracketed IP literal.

- Managed runs skip previously successful journeys until the authored journey changes. A restart reports skipped journeys and names `--clean` when a changed journey conflicts with kept data.
- Managed development volumes are bound to a private per-user project state directory. A missing volume on the same Docker daemon moves the old state to a timestamped orphan directory and reports its path. Switching Docker daemons requires switching back or starting with `--clean`. Use `rstack dev stop RUN_ID --clean` to remove the managed volume and state after stopping.
- Managed restarts validate retained files before opening them and refresh run-specific PostgreSQL TLS and Messaging gateway credentials. Only Coordinator projects with authenticated workflow connections retain their local issuer port.

- `rstack dev` supports an explicitly declared external issuer.

- Managed Coordinator runs reuse their local connection issuer address so workflows already waiting can resume after a restart.

- Scheduling restarts apply the authored package and retain the running environment's records unless the project's records.yaml changed.

- Starting the standalone canonical-review Casework template identifies the missing facility-registry pair and gives the pairing command before PostgreSQL starts.

- Managed `rstack dev` projects keep their PostgreSQL data, audit journals and keys across stops. Start with `--clean` to clear a stopped project's development data. Runs using a supplied PostgreSQL server still drop their databases and roles at stop.
- The TypeScript client exposes the development response mark and accepts `refuseDevelopmentPeer: true` to refuse development peers.

- CI checks which crates can link development and test tooling and selects development runner tests when any host changes.

- `rstack dev` writes each product's run issuer as the one entry, `main`, of its issuer set, so BReg, Messaging, Scheduling, Documents, Coordinator, the Adapter and Render read the runtime files a run generates.
- A peer policy that refuses development checks each comma-separated `Registry-Posture` value in every header field. An exact `development` value after trimming whitespace marks the response as a development peer.

- Checks with `--deny-warnings` still list development-only settings accepted under a development declaration.

- `DatabaseConfig::permitted_transport` checks database hosts against the
  declared transport and returns the numeric addresses each host was checked
  as, looking up each host name once.
  `DatabaseConfig::permitted_transport_with_resolver` and
  `check_database_hosts` take the resolver as an argument. The new
  `registry-platform-postgres` crate keeps `tokio-postgres` out of
  `registry-platform-config`: its `postgres_connection` returns the
  `tokio-postgres` configuration that dials only those addresses under a
  plaintext transport, and `loopback_postgres_connection` does the same under
  `loopback-plaintext` for a caller with no database block. A keyword host written as an IP address in
  brackets, such as `host=[::1]`, that the transport otherwise permits and the
  driver would dial is dropped from the pinned list, and when no other host is
  left the connection is refused with `DatabaseTransportError::BracketedHost`.
  With `load_balance_hosts=random`, the random choice is over each checked TCP
  address and each Unix socket entry, not over the hosts as written.

- The TypeScript client README gives the matching `bregctl` release requirement and shows the incompatible-version diagnostic.

- Generated TypeScript services export a Proposal type for each register member, such as `FacilityProposal`, with that member's Action types.

- `rstack client generate --help` explains which project inputs need a compiler and where the command looks for it.
- `rstack client generate` uses only the compilers its inputs require. Precompiled Adapter projects use `generated/openapi.json` directly. If the selected release lacks a required compiler, the generator reports `rstack.client.bregctl-missing` or `rstack.client.adapterctl-missing` with the install command.

- `rstack client generate` reads the generator entry in the installed `@registrystack/client` package, including pnpm installations, and refuses entries outside that package.

- Running the service generator from an unbuilt checkout now tells you to run `npm run build`.

- The service generator checks the selected bregctl version against the client version before compiling a project.

- A page whose signed-in caller is refused by the registry displays an account-specific access message.

- Generated service imports resolve in standard TypeScript Node16, NodeNext, and Bundler projects.
- The service generator reports that it requires Node.js 24 or later when run with an older version.
- The generator requires an application-local `@registrystack/client` installation and prints installation guidance when it cannot resolve the package.

- BREAKING: The Rust-backed Node package moved to `@registrystack/client-node`.
  The `@registrystack/client` name now installs the Fetch-based browser and edge client.
  Migration: Replace the old `@registrystack/client` dependency with `@registrystack/client-node` and update native-client imports to `@registrystack/client-node`.
- `rstack client generate` runs the application’s local `registry-generate` with the BReg CLI resolved by `rstack`.
- Signed deliveries have the same form in both postures.

- The shared `provision` command reports every runtime loader diagnostic in text and JSON and exits 1 on refusal.

- Fetch-based TypeScript clients, generated from each registry's contract, are
  in `clients/typescript/`. They use Fetch and WebCrypto and have no runtime
  dependencies. Their tests run on Node 24 and Deno, and the browser build has
  a manual smoke page. Every
  generated module exports a `Client` typed to that registry's operations.
  The Fetch client accepts HTTPS or loopback HTTP.
  Operations that declare `Idempotency-Key` send the caller's key or a generated one.
  The Messaging and Scheduling
  receipt lookups, listed by contract and route, require the original key.
  A dispatched write whose outcome could not be established
  is marked `outcomeUnknown`. `describeError` returns a fixed sentence chosen by
  reason and status, never text from the answer, and shows a refused guard's
  label only from the caller's `guardLabels`. Operations authenticated by a
  Standard Webhooks signature send the caller's exact signed bytes and no
  bearer credential. Page methods exist only for read operations.
  `verifyDelivery` and `verifyRequest` in `webhook.ts` check a Standard
  Webhooks delivery from raw headers and body, or from a Fetch request. They
  require one `application/json` content type, refuse a body over 1 MiB, and
  `verifyRequest` checks the headers before it reads the body.
- The TypeScript clients have a page mode. `token` is optional, and without
  it a client sends no `Authorization` and sends cookies with
  `credentials: 'same-origin'`. With a token it sends `'omit'`. The client
  sends `Registry-Client: page` on session-bound calls, from the exported
  `registryClientHeader` constant. Bearer calls and public anonymous operations
  omit that header. The session-bound page client calls the page's own origin.
  A matching `session.expired` 401 with `Registry-Session-Answer: 1` is reason
  `sign-in-expired` with `outcomeUnknown: false`. A matching
  `session.unavailable` 503 with that header is an unreachable service with
  `outcomeUnknown: false`. Any other page-mode 401 is reason `configuration`. A 412 is
  reason `stale` in
  both modes. Every call, page method, Action and byte transfer takes
  `{ signal }`.

- TypeScript clients have one factory pair for each service, in a generated
  file under `clients/typescript/generated/services/`. `createRegistryClient`
  is for a page and takes no `token`. It sends no `Authorization`, uses
  `credentials: 'same-origin'`, sends `Registry-Client: page`, and offers no
  Coordinator and no Messaging. `createRegistryServerClient` requires a
  `token`, omits cookies, does not send `Registry-Client`, offers every
  installed product, and refuses to construct where `globalThis.document`
  exists. The register's methods are at the top level and each installed
  product's client is at `registry.<product>`, all over one transport. Product
  modules export their `Client` class, built from a `Transport`, and no
  factory. `node generate-service.ts` generates a service file.

- TypeScript client uploads accept a `Blob` or `File` and send it as given.
  A byte transfer, an upload or a download, treats `timeoutMs` as an idle
  deadline that restarts while bytes move, and waits one second more for each
  16 KiB it sends. It reads the whole answer unless the call sets
  `maxResponseBytes`. JSON and text calls keep the 10-second deadline and the
  8 MiB cap.

- Generated BReg TypeScript clients have a `list` method typed from each list
  operation's query profiles, read from `x-registry-queryProfiles` or
  `x-registry-queryProfile`. `where`, `orderBy`, `select`, `count` and `top`
  accept only what the chosen profile allows, and a profile's optional
  `requiredFilters` makes one of its equality-filter alternatives required. The
  client checks the same rules before sending and refuses with a `TypeError`
  that names the property and profile, never a filter value.

- BREAKING: Registry MCP and MCP Edge refuse HTTP issuers in production.
  Migration: Configure an HTTPS issuer, or declare development for a test deployment that needs HTTP.
- BREAKING: MCP Edge's Rust resource and issuer accessors return a result and take an optional development witness.
  Migration: Pass the witness returned by the runtime loader and handle the refusal. For production callers, pass `None`.
- BREAKING: Registry MCP's Casework and BReg bindings refuse development-marked peers in production and accept them in development.
  Migration: Use production peers with a production gateway, or declare development for the gateway in a test deployment.
- Coordinator uses the shared OIDC issuer set and caller-kind checks. Each
  issuer entry declares its own audience, key source and client rule.

- Coordinator checks report explicit production settings per issuer.
  Development refusal bodies include the shared `failedCheck` member.

- BREAKING: Coordinator refuses both an identity-only token without a declared
  caller kind (`IdentityOnly`) and a token whose actor-kind claim contradicts
  the configured kind (`ActorKindConflict`) with HTTP 403
  `operation.not-authorized` before scope checking. The identity-only check
  also applies when the caller's policy requires only OpenID Connect scopes.
  Development responses name `actor-kind` in `failedCheck` for both cases
  and the operator log gives the corresponding remedy. Migration: Declare an
  actor kind for the issuer or client or issue a token with a resource scope.
  Align any actor-kind claim with the declared kind.
- BREAKING: Registry Adapter uses the shared caller issuer set, access token
  type, scope claim and caller-kind checks. The facade and payment runtime
  read named issuer entries under `oidc.issuers`. Each entry has its own
  signing keys and client list, and all entries share the one audience the
  effective contract publishes. Startup, `adapterctl check`, provisioning and
  engine load refuse the top-level `oidc.issuer`, `oidc.audience`,
  `oidc.jwksSource`, `oidc.allowInsecureHttp` and `allowedClients` keys and
  name the issuer entry where each now belongs. Migration: Move those
  settings to `oidc.issuers.<id>`.

- Every Adapter payment 401 carries a `WWW-Authenticate: Bearer` challenge,
  as the facade's 401 already did. Adapter development refusal bodies include
  the shared `failedCheck` member.

- `adapterctl generate identity-facts` writes the caller requirements of one
  Adapter issuer entry. `--payments-config` adds the payment connections'
  clients and scopes, and `--issuer` selects the entry when the runtime has
  more than one.

- With one issuer entry, the Adapter journal keeps the caller's subject as
  its caller reference. With two or more entries, the reference is a SHA-256
  digest of the verified issuer and subject, so equal subjects from different
  issuers stay distinct.

- BREAKING: Hook activation refuses a URL, transport or private range with the code
  and member `check_url_hook_destination` reports for the same destination.
  Before, a URL the fixed destination policy refused (a name under
  `localhost`, `localhost.`, or port zero) and a URL with a query or a
  fragment were refused as `InvalidDestination` with no code or member.
  `UrlHookActivationError::DestinationRefused` is a struct variant with `destination`, `code`, `member`, `message` and
  `suggested_action`, `UrlHookActivationError::code` returns
  `Option<&str>`, and the new `pointer_under(block)` gives the member's
  JSON pointer. `InvalidDestination` now names only an internal
  inconsistency. Migration: Match the new variant and handle an optional code
  and a member-specific pointer.

- BREAKING: A URL hook destination over https to a loopback address literal
  (`127.0.0.0/8`, `[::1]`, or an IPv4-mapped loopback such as
  `[::ffff:127.0.0.1]`) or the exact name `localhost` is admitted in
  every posture, as the object store admits it. Before, `https://localhost`
  was refused at activation and an https loopback literal was refused at
  every send. The destination is pinned to loopback addresses as an http
  loopback destination is: a literal is dialled as written, and `localhost`
  only when every address it resolves to is loopback.
  `check_url_hook_destination` admits the same URLs. A name under
  `localhost`, the absolute name `localhost.`, and port zero are still
  refused. `FixedDestinationPolicy::from_selected` freezes such an event
  selection under the new `DestinationProfile::LoopbackHttps`. Data and
  credential destinations are unchanged: `localhost` over https is refused
  when the policy is built and a loopback literal is refused at send, and
  either slot refuses the `LoopbackHttps` profile with the new
  `DestinationPolicyError::LoopbackHttpsRequiresEventDelivery`. Migration:
  Add `LoopbackHttps` to exhaustive matches on `DestinationProfile` and
  `LoopbackHttpsRequiresEventDelivery` to matches on `DestinationPolicyError`.

- `registry-session check` refuses page prefixes that derive the same
  gateway route name, such as `/a/b/` and `/a-b/`, with
  `platform.session-runtime.route-name-collision`. The finding points at
  the second prefix and names both. Runtime validation and gateway generation
  share the route-name derivation, so this clash is reported before generating
  the gateway fragments. Generated names and fragment bytes are unchanged.

- The session runtime schema accepts module and page prefixes without a
  trailing slash. Such a prefix covers its exact path and descendants at a
  segment boundary: `/api/functions/renew` covers
  `/api/functions/renew/x`, but not `/api/functions/renewal`.
  Prefixes ending in `/` keep their existing meaning.
  The runtime refuses `/a/b` and `/a/b/` as one prefix and reserves
  `/session` and its descendants at segment boundaries.
- The generated Envoy local reply answers 503 `session.unavailable` with
  `registry-session-answer: 1` when the service cannot be reached on its
  own `/session/` routes. A host route's 503 is unchanged.
  Splice both generated local-reply mappers first, in their generated order,
  and rerun `gateway envoy --verify-assembled`.
- The session runtime refuses a module or page whose `prefix` and
  `upstream.prefixRewrite` disagree on the closing `/`, with
  `platform.session-runtime.prefix-rewrite-slash-mismatch`: `/a/b` with
  `/v1/` would turn `/a/b/x` into `/v1//x`. A rewrite of `/` needs a prefix
  that ends with `/`. The runtime schema states the same rule.
  `--verify-assembled` also refuses a host `prefix` route that reaches a
  prefix without a closing `/` through a query, such as
  `/API/functions/renew?`.

- Add `registry-session`, a source-build-only supporting service beside an
  Envoy gateway. It holds a person's access and refresh tokens on the server,
  gives the browser an opaque HttpOnly cookie and answers the gateway's
  per-call check. Sessions live in memory in one replica. It is neither an
  identity provider nor a token issuer, and an unset `SESSION_FIRST_RELEASE`
  keeps it out of release builds and publication.
- The session service reads `PlatformSessionRuntimeConfig` at
  `id.registrystack.org/formats/platform/session-runtime/v1alpha1`, with
  separate public and check listeners. `check --identity-receipt` compares
  its person audience, member product ids and sign-in audiences with the
  identity generator's receipt, and reports `platform.session-check.receipt-malformed`
  for a non-string receipt entry. The runtime uses
  `issuer.attemptTimeoutMilliseconds`, `session.idleLifetimeSeconds`,
  `me.claims` and `rateLimits.perPerson`. The global sign-in bucket
  defaults to 900 requests a minute, burst 300.
- `registry-session gateway envoy` writes deterministic filter, route,
  cluster and local-reply fragments. `--check` compares them and
  `--verify-assembled` checks an assembled static Envoy configuration.
  `gateway.hostFilters` names every host filter except the router.
  `upstream.keepHostFilters` retains selected filters after the session
  check on module or page routes. Every other host filter is switched off
  there, and all are switched off under `/session/`. Reserved service
  filter names are refused with `platform.session-runtime.reserved-host-filter`.
- Session problems use `session.*` codes and type URIs under
  `https://id.registrystack.org/problems/registry-platform/session/`.
  `registry-session-answer: 1` distinguishes those answers from product
  responses. Sign-out ends the local session, queues refresh-token revocation
  and sends a top-level browser navigation to the declared end-session
  endpoint. Provider session termination depends on the provider.
- `registry-platform-httputil` adds `ClientSecretClient` and
  `ClientSecretConfig` for confidential authorization-code, refresh and
  revocation requests with `client_secret_post`. It returns
  `IssuedTokens` and `IssuedTokenParts` with a redacted, zeroizing
  `RefreshToken`. Each call is one bounded request, and the caller owns
  token storage and renewal.
- The identity deployment accepts `sessionApps`, with product lists and
  post-logout return URIs. Generated applications use authorization-code and
  refresh-token grants with PKCE. The receipt records each application's
  distinct audiences, with the person audience first and the rest sorted.
- `rstack identity generate thunderid` writes `front-gateway/envoy.yaml`, a
  static Envoy configuration for the identity provider's front gateway. The
  gateway listens on 8080 and forwards allow-listed requests to
  `thunderid:8090`. It answers 403 `identity.method-override-refused` when a
  request carries a method-override header.
- Every token attribute in generated identity output comes from the
  deployment file, a declared federated issuer or the generator. Every
  generated user type carries `allowSelfRegistration: false`, every browser
  and session application `isRegistrationFlowEnabled: false`, and every
  output holds `front-gateway/envoy.yaml`. The deployment file has no member
  that turns registration on.
- The hosted identity generator accepts `personAudience` for `breg` and
  `documents`. Member products must admit explicit client lists and use
  disjoint scope names. Non-BReg members cannot state exchange profiles or
  institutional-grant assertion issuers. The receipt records the shared
  audience and its member products.
- BREAKING: every access profile reachable by a browser or session
  application must require a scope no other profile of that product requires.
  The refusal is `identity.deployment.profile-without-own-scope`.
  Standard scope names are refused on every audience with
  `identity.facts.standard-scope-name`. Migration: Assign a distinct resource
  scope to each profile reachable through the application and request that
  scope from the issuer.
- Identity machine clients declare `side: registry` or `side: host`.
  Only a registry-side machine client may receive an exchange profile.
  An omitted side counts as host, and interactive applications cannot
  receive exchange profiles.
- `rstack dev` plans accept `personAudience`. BReg joins by declaring
  the same audience, including when it checks task grants. Casework,
  Messaging and Evidence keep separate audiences. Declaring the plan
  member alone does not change a product's runtime.
- `rstack identity generate thunderid --documents-runtime-config FILE`
  includes the Document Store's identity facts from its runtime and package.
  `RSTACK_DOCUMENTSCTL_BIN` selects an explicit `documentsctl` binary.

- Evidence, OID4VCI and OID4VP configure caller issuer sets with
  issuer-specific audience, key source, token type, scope claim and client
  admission. Evidence metadata lists every configured caller issuer.

- OID4VCI reports the insecure issuer HTTP opt-in under
  `platform.posture.insecure-issuer-http`, replacing
  `evidence.posture.insecure-offer-issuer-http`.

- Evidence records `actorKind: unspecified` in audit entries when the verified
  caller has no resolved actor kind.

- OID4VP reports an invalid issuer configuration as
  `evidence.oid4vp.invalid-issuer`. Key source outages still use
  `evidence.oid4vp.issuer-unavailable`.

- Every URL hook delivery is signed with Standard Webhooks. The signature is
  `v1,<base64>` over `webhook-id`, `webhook-timestamp` and the exact body
  bytes, joined by periods, with HMAC-SHA-256. `webhook-id` is the envelope
  id, which stays the same on every retry and replay, and `webhook-timestamp`
  is the Unix time of the attempt. `registry-platform-crypto` adds
  `delivery_signature::sign`, `verify`, `verify_authenticity`, `DeliveryKey`,
  `DeliveryKeys` and `distinct_delivery_keys`. A key is 32 to 64 exact bytes,
  never trimmed or decoded, and text that starts with `whsec_` is refused. A
  delivery is fresh within 300 seconds before or after the receiver clock.
  `DeliveryKeys` holds the current key and an optional previous key. The
  header lists the current key's signature first, then the previous key's.
  Shared vectors in `standard-webhooks.json` pin the bytes, and
  `scripts/test_standard_webhooks_vectors.py` checks them with an independent
  implementation.

- BREAKING: the shared URL hook destination block takes
  `hmacSha256KeyRef` and an optional `previousHmacSha256KeyRef`. The previous
  reference is outside the binding digest, so adding or removing it during
  rotation does not change the digest a pending delivery pinned. Activation
  reads both files as exact bytes and refuses a key it cannot use. The
  refusal names the full path, such as
  `destinations.hooks.<id>.hmacSha256KeyRef`, the byte count and whether the
  file ends in a newline, and never a key byte. It also refuses two
  destinations that resolve to the same bytes and a previous key equal to the
  current key. Each of those messages names both paths and says to write 32
  new random bytes to a separate secret. In `registry-platform-hooks`,
  `UrlDestinationParts` takes `keys` in place of `hmac_sha256_key`,
  `UrlDestination::with_hmac_sha256_key` becomes `keys`,
  `DeliverySignatureFields` carries only `id`, `timestamp` and `body`, and
  `UrlHookActivationError` has `SigningKeyUnavailable`, `InvalidSigningKey`
  and `RepeatedSigningKey` in place of `InvalidSigningMaterial`. A hook
  delivery no longer carries the Version 1 headers or `Idempotency-Key`.
  Migration: Configure the HMAC key references, verify Standard Webhooks at
  the receiver, use `webhook-id` for delivery identity, and update the
  affected Rust constructors and error matches.

- The request template `EventDestinationRequestTemplate::signed_event_delivery`
  sends exactly five headers, `accept`, `content-type`, `webhook-id`,
  `webhook-timestamp` and `webhook-signature`, and forbids an
  authorization header.

- `registry-platform-hooks` adds `receiver::verify_hook_delivery` for
  receivers. It requires one value for each header and `content-type` of
  `application/json`, verifies the signature over the exact body bytes, checks
  the 300-second window, parses the envelope, and then requires the envelope
  `id` to equal `webhook-id`. `receiver::verify_delivery` still reads
  Version 1 deliveries.

- The documentation site publishes
  [Receive signed deliveries](https://docs.registrystack.org/reference/delivery-signing/),
  which covers the headers, key generation, the window, deduplication by
  `webhook-id` and key rotation. `products/platform/examples/delivery-receiver-go`
  is a standard-library Go receiver, and CI runs its tests against the shared
  vectors.

- Outbound destination types.
  `registry-platform-loopback` adds `TransportClass` (`VerifiedTls`,
  `LoopbackPlaintext`, `PrivateNetworkPlaintext`), the checks
  `private_address_eligible` and `private_range_eligible` (RFC 1918, RFC 6598
  and `fc00::/7`), `PrivateRange` (parsed from `address/prefix`, with
  `contains`) and `MAX_PRIVATE_RANGES` (16). Eligible does not mean admitted:
  `100.100.100.200` and `fd00:ec2::254` are eligible, and a caller refuses a
  cloud metadata address first. `registry-platform-config` adds
  `DestinationTransport` (`verified-tls`, `loopback-plaintext`,
  `private-network-plaintext`) and `PrivateRanges`, the `allowedPrivateCidrs`
  list. Only `private-network-plaintext` is an explicit production setting
  (`platform.posture.destination-private-plaintext`), reported without a
  value and never refused. A range list holds canonical network addresses
  once each, at most 16, each inside private space and never a cloud metadata
  address on its own. A range that contains a metadata address is accepted. A
  repeated range is refused at decode as `config.duplicate-item`. Every other
  refusal carries its own code in the diagnostic, with a fix, from
  `PrivateRanges::check` and `PrivateRanges::check_file`:
  `platform.destination.range-malformed`,
  `platform.destination.range-not-private`,
  `platform.destination.range-not-canonical` or
  `platform.destination.too-many-ranges`. `PrivateRanges::ranges` returns the
  ranges only when none is refused.

- `registry-platform-httputil` selects each outbound destination's transport
  in one place. `select::select_destination(url, transport, ranges)` returns a
  `SelectedDestination`, or a `DestinationSelectionError` whose `code()` and
  `fix()` repeat no configured value. https selects verified TLS, http to a
  loopback host selects loopback plain text, and http to any other host is
  refused until the configuration declares `private-network-plaintext` with
  its ranges. Every refusal has its own code:
  `platform.destination.unsupported-scheme`,
  `platform.destination.private-network-not-declared`,
  `platform.destination.private-network-requires-ranges`,
  `platform.destination.transport-scheme-mismatch`,
  `platform.destination.transport-host-mismatch`,
  `platform.destination.literal-outside-ranges`, the four range codes above, or
  `platform.destination.credential-requires-protected-transport`.
  `select::select_cases()` is the shared table of rows each product renders
  into its own block. The outbound families consume a selection through
  `FixedDestinationPolicy::from_selected`, `ServiceBaseUrl::selected` and
  `OutboundClientBuilder::destination`, and a credential-free fetch through
  `select::validate_selected_fetch`. It returns a `SelectedFetch` pinned to
  the addresses it admitted, whose `get` sends one GET with the caller's
  `Accept` and timeout and nothing else, so no credential can be added to it.
  Over https the fetch admits each answer as a fixed https destination does:
  a private answer needs a listed range, and a cloud metadata, always-denied
  or other non-global answer is refused. An explicit loopback literal and
  `localhost`, pinned to loopback, are admitted. A consumer that moves from
  `FetchUrlPolicy::strict()` to a selection therefore refuses a CGNAT
  (`100.64.0.0/10`) answer that `strict()` admits today. The way out is to
  list the range in `allowedPrivateCidrs`.

- BREAKING: Platform-built outbound clients refuse credential slots over
  private plaintext. Migration: Use HTTPS or loopback HTTP for credential
  destinations and update exhaustive Rust matches for the errors below. A secret a caller writes into a free header or a body
  is the caller's to keep off private plain text.
  `select::select_credential_destination` refuses such a selection, and
  `SelectedDestination::admits_credentials` is the one predicate.
  `FixedDestinationPolicy::new` refuses the credential slot over private plain
  text with `DestinationPolicyError::CredentialRequiresProtectedTransport`. A
  send in any slot that carries an authorization value, an AWS signature or a
  script API key over private plain text is refused before anything is
  resolved. `OutboundClientBuilder::destination` never builds a client for a
  private plain-text selection, and `ServiceBaseUrl::selected` refuses one. A
  client built for an https selection is https-only: a plain-http request,
  to the selected name or to an address literal, fails before anything is
  resolved or dialled.
  `transport_protects_the_credential` is the credential selector with nothing
  declared. `DestinationSendError` adds
  `CredentialRequiresProtectedTransport` and `DestinationNameMismatch`, so an
  exhaustive match needs both arms. The non-exhaustive
  `OutboundClientBuildError` adds `DestinationAddressDenied` and
  `CredentialRequiresProtectedTransport`, and `FetchUrlError` adds
  `DestinationAddressDenied` and `Request`.

- BREAKING: `OutboundClientBuilder::destination(&selected)` confines a client's name
  resolution to its selection. The client resolves only the selected host
  name and refuses any other name with `DestinationNameMismatch` before it is
  looked up. Every answer must be one the selection admits: loopback for
  loopback plain text, and never a cloud metadata or always-denied address
  for https, judged after the IPv4-mapped, IPv4-compatible (`::/96`), 6to4
  (`2002::/16`) and well-known NAT64 (`64:ff9b::/96`) forms are decoded.
  Other translation prefixes, such as local-use NAT64 (`64:ff9b:1::/48`), are
  not decoded, so reaching a metadata address through one needs a translator
  on the path that the deployment controls. Over https
  a private answer needs no range, so a selection's ranges have no effect on
  a client. An address literal is checked when the client is built, where an
  explicit loopback literal is admitted over https while a name that answers
  loopback is refused. `destination()` returns a
  `DestinationClientBuilder`, whose `try_build()` returns a
  `DestinationClient` and never a raw `reqwest::Client`.
  `DestinationClient::execute` sends a request only to the selection's own
  scheme, host and port and refuses any other with
  `DestinationClientError::OriginNotSelected` before anything is resolved or
  dialled, so an address literal or `localhost`, which no resolver sees,
  cannot carry a caller's credential elsewhere. A `Host` header that names
  another authority, or a second `Host` header, is refused with
  `DestinationClientError::HostNotSelected` before anything is dialled. A
  matching `Host`, such as the object store's signed one, is sent. The value
  is read with a bounded grammar rather than normalized as a URL, so an
  empty port, a percent-encoded byte, or an IPv4 address not in dotted
  decimal is refused even when it would normalize to the selected host. A
  written port is compared as a number, so `receiver.example:000443` matches
  a default https selection. A
  name is compared as written, root dot included, so an endpoint such as
  `https://objects.example./` or `https://objects.0xrelay/` passes its own
  signed `Host`. Only one root dot is read: a `Host` whose last label is
  empty after it, such as `objects.example..`, is refused, even against a
  selection spelled the same way. Migration: Build a `DestinationClient`
  with `try_build()`, handle its errors, and send requests to its selected
  origin with a matching `Host` header if one is needed.

- `registry-platform-objectstore` selects the bucket URL and the verifier URL
  with `select_credential_destination` and builds each client through
  `.destination()`. `http://localhost` is now accepted beside the loopback
  literals. A cloud metadata or always-denied literal over https is refused at
  activation with `InvalidConfiguration`, and an explicit https loopback
  literal is admitted. A virtual-hosted bucket under `http://localhost` is
  refused, since `bucket.localhost` is not loopback.

- BREAKING: The shared URL hook destination block takes `transport` and
  `allowedPrivateCidrs`. `private-network-plaintext` reaches a receiver inside
  the declared ranges and is reported as the explicit production setting
  `platform.posture.destination-private-plaintext`. The binding digest covers
  `transport` only for private plain text and the ranges only when listed, so
  a destination that declares neither keeps its digest.
  `registry-platform-hooks` adds `check_url_hook_destination` and
  `check_url_hook_destination_file`, which report every refusal activation
  would make: each refused range at its entry, the selector's code at
  `transport` or `url`, and at `url` a query or fragment, an https URL naming
  a name under `localhost` or `localhost.`, or port zero. Scheduling and
  Documents call this check during offline runtime checks and at startup.
  `UrlDestinationAddress` adds `selected` and `UrlDestinationError` adds
  `Refused`, which carries the selector's refusal. The generated platform,
  Scheduling and Documents runtime schemas carry both configuration members.
  Migration: Declare the transport and CIDRs for a private HTTP receiver.
  In Rust, build the address with `url_destination_address_selected` and
  handle `UrlDestinationError::Refused` and the hook activation refusal above.

- `registry-platform-config` re-exports `declared`, `declared_from`,
  `PostureError`, `POSTURE_ENV` and `DEVELOPMENT`, so a product resolves its
  declared posture without its own dependency on `registry-platform-posture`.
  The shared `provision` arguments take an optional `--posture` for the
  product to pass to `declared` before it reads its runtime file.

- Every new audit journal line carries the writer's declared `posture`,
  either `development` or `production`. `AuditWriter::open` and
  `AuditWriter::from_line_sink` take the declaration. Their
  `_without_posture` forms record production. Audit readers accept older
  lines without the member and refuse malformed posture values.

- Caller contract: `registry-platform-oidc` verifies against a set of issuers.
  `IssuerSet::new` takes the entries and the `ClaimNames` the kind claim is
  read with. It refuses two entries that name one issuer, compared as parsed
  URLs, as `IssuerSetError::DuplicateIss`, and invalid claim names as
  `IssuerSetError::InvalidClaimNames`. `IssuerSet::verify` refuses a credential
  that is not three dot-separated segments with a readable header and a JSON
  object payload as `OidcError::MalformedToken`. It then matches the token to
  one `IssuerEntry` by its exact `iss`, read before any key is fetched, and
  verifies it only with that entry's verifier. An `iss` no entry names is
  `OidcError::IssuerNotConfigured` (the `token-issuer` check). A refusal is a
  `CallerRefusal` that carries the `OidcError` and, from `OidcError::remedy`,
  a sentence for the operator's log line that names the setting keys to look
  at and never a value. `IssuerSet::verify` returns a `VerifiedCaller` that
  carries the entry id, the verified token and a `CallerKind`.

- Caller contract: the caller kind of a verified token is `Declared` (the
  operator stated it for the client, else for the issuer), `Claimed` (the token
  carries the kind claim) or `Unspecified`. The client is the allowed client
  the token matched, else its `azp`, else its `client_id`. A kind claim that
  differs from the declared kind is refused as `OidcError::ActorKindConflict`,
  and one that cannot be read as `OidcError::ActorKindMalformed` (both the
  `actor-kind` check). A token that grants no scope and whose kind is not
  `Declared` is refused as `OidcError::IdentityOnly` (the `actor-kind` check),
  so nothing admits an identity-only token unless the operator declares the
  client's kind. A claimed kind does not count, and the OpenID Connect scopes
  `openid`, `profile`, `email`, `address`, `phone` and `offline_access`
  (`OPENID_CONNECT_SCOPES`) grant nothing. `caller_kind` and
  `refuse_identity_only` are the two steps.

- Caller contract: `AuthorizationAuditEvent` accepts the actor kind
  `unspecified`. A product records a caller whose kind is `Unspecified` under
  that kind, rather than leaving the event out or writing another kind.

- Caller contract: `jwks_document_provider_requirements` reads the static
  key set document of every entry under `authentication.oidc.issuers`. Where
  any entry names a `secret:env/` or `secret:file/` document, the schema
  requires `secretProviders` with that provider, as the runtime does.

- Caller contract: a `TokenVerifier` whose access-token type set holds `JWT`
  refuses a token that carries a `nonce`, `at_hash`, `c_hash` or `s_hash`
  claim, or a `typ` claim equal to `ID`, as `OidcError::IdTokenPresented` (the
  `token-type` check). There is no setting to turn it off.
  `TokenVerifierConfig::refuses_id_token_markers` reports it. `TokenVerifier`
  gains `issuer`.

- Caller contract: `registry-platform-oidc` builds an issuer entry from the
  shared configuration block. `TokenVerifierConfig::for_caller_issuer` takes a
  `CallerIssuerCore`, the allowed algorithms and, for a `from-package` or
  `from-access-profiles` client rule, the resolved client list. It applies the issuer,
  the audience, the access-token type set, the scope claim and the client rule,
  and the product adds its own members. Without a resolved list, a
  `from-package` or `from-access-profiles` rule is refused as `UnresolvedClients`.
  `access_token_types` maps `accessTokenType` to its type set,
  `DeclaredKinds::from_core` reads `actorKind` and `clientActorKinds`
  (refusing both at once as `ActorKindTwice`), and `ActorKind` converts from
  `DeclaredActorKind`.

- Caller contract: `registry-platform-config` adds `Stated<T>`, the twin of
  `Gated<T>` for an explicit production setting. It never refuses. It records
  the setting with its pointer and position, and the loader hands each one to
  `PostureReport::record_explicit`, so the startup log lists it.
  `collect_posture_settings` returns both lists, and
  `collect_development_settings` stays as a wrapper over it. The generated
  schema marks a stated member with `x-registry-explicit-production`.

- Caller contract: `registry-platform-config` adds the shared `CallerIssuers`
  block. An entry holds a `CallerIssuerCore`: the issuer, its audience and key
  source, `accessTokenType` (`at+jwt` by default, `JWT` explicit), `scopeClaim`
  (`scope` by default), `allowedClients`, and an optional `actorKind` or
  `clientActorKinds`. The explicit settings are
  `platform.posture.jwt-access-token`, `platform.posture.scope-claim`,
  `platform.posture.unrestricted-clients`, `platform.posture.issuer-actor-kind`
  and `platform.posture.client-actor-kinds`. `CallerIssuers::check` reports
  `platform.oidc.no-issuer`, `platform.oidc.duplicate-issuer`,
  `platform.oidc.client-in-two-issuers`, `platform.oidc.actor-kind-twice`,
  `platform.oidc.actor-kind-for-unadmitted-client`,
  `platform.oidc.audience-is-a-client` and
  `platform.oidc.scope-claim-reserved`. `CallerIssuers::check_file` gives the
  same findings for an offline check of a runtime file, with each position,
  the first entry or listing as `related`, and no comparison of a member the
  check did not substitute. `client-in-two-issuers` points at the second
  listing of the client. `CallerIssuers::check_one_audience` and
  `check_one_audience_file` report `platform.oidc.audiences-differ` at each
  entry whose audience differs from the first entry's. A product runs them
  only for a setting that checks every token against one audience, such as
  task-grant status. A product that resolves `from-package` or
  `from-access-profiles` clients runs the client kind and audience findings again
  over the resolved list. The client types are `AllowedClients` (list or
  `unrestricted`), `ClientList`, `AccessProfileClients` (`from-access-profiles` or a list, used by Coordinator)
  and the existing `PackageClients`, each a `ClientRule`. `clientActorKinds`
  keys are client identifiers, so an empty key is refused. The shared-blocks
  schema holds `CallerIssuerCore` over each client type and `CallerIssuers`.

- Coordinator grants in `rstack dev` use one local profile per OAuth client. The profile ID and client ID are independent.

- Caller contract: `registry-platform-httpsec` adds `bearer_challenge`, the
  `Bearer` value every 401 carries, and, with the `refusal-trace-id` feature,
  `refusal_detail::name_failed_check`. Under the development posture the layer
  adds a `failedCheck` member to a JSON refusal body that carries a refusal
  note. It keeps `Content-Length` equal to the rewritten body. When the body
  cannot be read, it logs the error at debug level and returns an empty body
  with no stated length. In production it returns the response untouched and
  does not read the body. The `refusal-trace-id` feature now enables the
  refusal recorder of `registry-platform-authcommon`.

- Caller contract: `registry-cli-report` adds `Report::explicit_settings`. A
  `check` report lists explicit production settings as
  `explicitProductionSettings` after `posture`, each with `code`, an optional
  `file`, `pointer`, `line` and `column`, and a value-free `summary`. The list
  is not a diagnostic, so `--deny-warnings` does not change.
  `ExplicitSettingLine::from_found` in `registry-cli-report` builds the line
  for a named file.

- `registry-platform-oidc` can refuse task authority that comes from a
  development peer. `TaskGrantStatusClient::new` and
  `TaskGrantStatusRegistry::activate` take a `PeerPolicy`. Under
  `RefuseDevelopmentPeer`, a status answer carrying
  `Registry-Posture: development` is refused as
  `TaskGrantError::DevelopmentPeer` (`platform.task-grant.development-peer`).
  `GrantClaims` reads the optional `registry_posture` claim, whose only valid
  value is `development`; any other value is malformed.
  `GrantClaims::verify_context` takes a `PeerPolicy` and, under
  `RefuseDevelopmentPeer`, refuses a development assertion as
  `GrantContextError::DevelopmentAssertion`
  (`platform.task-grant.development-assertion`).
  `TaskGrantStatusClient::new_without_peer_policy`,
  `TaskGrantStatusRegistry::activate_without_peer_policy` and
  `GrantClaims::verify_context_without_peer_policy` refuse development
  peers for callers without a declared posture. Every runtime declares its
  posture and passes a `PeerPolicy`.

- The shared activation ledger records a posture with every activation.
  `registry-platform-activation` adds `Activation.posture` and
  `NewActivation.posture`, and `check_active_package` takes the declared
  posture and answers `ActivePackageError::PostureMismatch { recorded,
  declared }` when the active row records the other one. A row written
  before the column existed reads as production.
  `NewActivation::without_posture` and `check_active_package_without_posture`
  record and check production for callers without a declared posture. Every
  runtime declares its posture and passes it directly.

- Every runtime reads a secret file under one rule. A relative link that
  stays below `secretProviders.file.root` is followed, at most eight links
  deep. A file owned by root with mode `0440` or `0640` loads when the
  runtime does not run as root. A file the runtime user owns with group
  access, a world-readable file, a file with an execute, setuid, setgid or
  sticky bit, a hard-linked file and a link that leaves the root are refused.
  Each refusal is a `SecretError::UnsafeFile` that names a
  `platform.secret-file.*` check and its fix. A process that declares the
  development posture loads a file whose read or mode bits are too loose and
  warns once per check. `registry-platform-config` exports `SecretFileCheck`
  and `MAX_SECRET_LINKS`, and `SecretResolver` gains `in_development` and
  `inspect_reference`.

- BREAKING: `registry-platform-oidc` no longer has the stage-labelled
  authentication log helpers: `AuthenticationStage`,
  `AuthenticationDiagnostics`, `OidcError::authentication_stage`,
  `TokenVerifier::authentication_diagnostic` and the
  `log_authentication_refusal!` macro. Every runtime logs and counts
  refusals by failed check. Migration: use `OidcError::failed_check`.

- `registry-platform-posture`, a `std`-only crate, holds `Posture`,
  `PostureSource`, `DeclaredPosture`, `PostureError` and
  `declared_from`/`declared`, which read the `--posture` flag and the
  `REGISTRY_STACK_POSTURE` variable. Unset means production. A value that is
  not a posture, or a flag and variable that disagree, is refused before any
  file is read. Every product runtime and CLI reads it.

- `registry-platform-yaml` exports `DEVELOPMENT_ONLY`, `GatedSite` and
  `gated_site()`, which let a development-only value learn its pointer and
  position while the reader decodes it: exact for a node, and the holding
  mapping with `exact: false` under `#[serde(flatten)]`.

- `registry-platform-config` adds the development-only gate. A configuration
  type with values only a development process may use implements
  `DevelopmentClass`, and the member that holds it is a `Gated`, readable only
  with the `DevelopmentWitness` the loader issues to a process that declared
  development. `collect_development_settings` records each such value while it
  decodes, and `PostureReport` is the one decision: production refuses every
  recorded setting under its `<owner>.posture.<setting>` code, and development
  accepts and lists it. `ready_member` gives the `posture` and
  `developmentSettings` members a runtime adds to `/ready`, and `log_startup`
  logs the declared posture, the development settings in use and the explicit
  production settings in use. A check acceptance cannot hide a posture
  diagnostic: one that names a posture code is refused with
  `config.check-acceptance-not-acceptable`. Every runtime uses this gate.

- The shared database block adds `database.transport`: `verified-tls`, the
  default, `loopback-plaintext`, for a Unix socket, a numeric loopback
  address or `localhost` when it resolves only to loopback addresses, and
  `private-network-plaintext`, development only,
  for loopback or private addresses. `DatabaseConfig::permitted_transport`
  checks the hosts against the value, and `DatabaseConfig::check` refuses
  `transport` beside `testOnlyPlaintext`, and `testOnlyPlaintext` outside a
  test build. The shared audit block adds `audit.hashKeyCustody`:
  `operator-provisioned`, the default, or `development-generated`,
  development only. `authentication.oidc.allowInsecureHttp: true` is
  recorded as a development-only setting. The shared and product runtime
  schemas mark these members `x-registry-development-only`, and every
  runtime reads them.

- The shared private listener adds `tlsTermination: loopback-plaintext`:
  plaintext on a loopback bind behind a proxy on the same host, valid in
  every posture. It is placement only. A non-loopback bind is refused as under
  `development-loopback`, and it relaxes nothing a runtime relaxes under
  `development-loopback`. The shared OIDC issuer block adds
  `jwksSource: {type: test-issuer, documentRef: <secret reference>}`, which
  reads the key set from the secret like `static`, for a development run's
  test issuer. Production refuses it with `platform.posture.test-issuer`, and
  development admits and lists it. Evidence, which reads access-token keys
  only from `uri`, refuses it in either posture. The
  shared and product runtime schemas gain both values. Migration: add
  `JwksSource::TestIssuer { document_ref }` beside `Static { document_ref }`
  in an exhaustive match, and a `LoopbackPlaintext` arm where
  `TlsTermination` is matched exhaustively.

- `registry-cli-report` adds `Report::with_posture`, which writes
  `posture.value` and `posture.source` (`flag`, `environment` or `default`)
  into a CLI report body after the command members. A report built without it
  is unchanged.

- `registry-platform-httpsec`: `security_headers(csp, posture)` takes the
  declared posture. In development it sets `Registry-Posture: development` on
  every response, over any value a handler set, and in production it sends no
  mark. `posture_mark(posture)` sets only the mark, for routers that do not use
  `security_headers`. Every runtime passes its declared posture to
  `security_headers(csp, posture)`. `security_headers_without_posture(csp)`
  remains available for callers without a declared posture and behaves as
  production.

- `registry-platform-httpsec` implements authcommon's `RefusalTraceId` for
  `TraceId` behind the opt-in `refusal-trace-id` feature, not `server`. A
  service that only serves HTTP no longer links `registry-platform-authcommon`
  and the crypto stack. A service that passes its trace id to `record_refusal!`
  enables the feature.

- `registry-platform-provision` is the one provisioning plan for every
  database-backed tool, with the `provision` command behind its `cli` feature
  (`cli::run_provision`). From the two product URLs it creates the migration
  and runtime login roles, an isolated database closed to `PUBLIC`, the
  product's schema layout and the optional `btree_gist` and PostGIS
  extensions. It can run as an administrator over verified TLS, converging by
  object, or print a `psql` script that holds no password and stops at the
  first error. It refuses an existing role with other attributes or a
  membership it did not grant, a `role`, `search_path` or
  `session_authorization` default for a product role, in every database or
  the product's (`platform.provision.role-settings-differ`), a template
  database, a PostGIS installed outside its schema or without the bbox
  membership, a role name that is `public`, `none` or starts with `pg_`, a
  name with a control character, a backslash or a bidirectional formatting
  character, a database name that starts with `postgresql://` or
  `postgres://`, and the `postgres`, `template0` and `template1` databases.
  Other role settings, such as `statement_timeout` or `jit`, are accepted on
  a rerun. It grants the runtime role `USAGE` on `public` directly, so
  running `provision` again restores it. A run that stops part-way reports
  the statements that ran, in text output as well, and the report's
  `executed` is true whenever a statement ran. A session that cannot open in
  the new database is `platform.provision.database-connect-failed`, and a
  connection limit reached by a product login is an operational failure
  (exit 3). `registry-platform-activation` exports
  `MINIMUM_SERVER_VERSION_NUM`, the PostgreSQL 17 floor the plan and the
  activation ledger share. `rstack dev` provisions its databases from the
  same plan.

- A `test-support` feature in `registry-platform-provision` gives the product
  provision tests one verified-TLS superuser session, so they run against a
  TLS-only PostgreSQL server. It is enabled only by dev-dependencies.

- One rule for a static key set, in `registry-platform-oidc`
  (`public_jwks_document`, behind `parse_static_jwks`). A key set that holds
  a private or symmetric member (`d`, `k`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth`) is refused whatever the key type, and a repeated member name is
  refused. Members the rule does not name (`ext`, `x5c`, `x5t`, `x5u` and
  others) are ignored. A refusal is `OidcError::StaticKeySet` and names the
  key position and the rule, never a `kid` or a value. The member list is
  `registry_platform_crypto::PRIVATE_JWK_MEMBERS`. The whole document also
  follows the strict JSON rule: an integer that a 64-bit floating-point
  number cannot hold exactly is refused as `StaticJwksError::NotJson`.
  `parse_static_jwks` refuses an OKP key with
  `StaticJwksError::OctetKeyPair`, which names the key position and its
  `kid` and `crv` when it has them, and says to use an RSA or EC key. A key
  with a member of the wrong shape is refused with
  `StaticJwksError::KeyShape`, which names the key position.
  `StaticJwksError` is no longer `Copy`.

- One definition of loopback, the std-only `registry-platform-loopback` crate
  (re-exported as `registry_platform_httpsec::loopback` and
  `registry_platform_httputil::loopback`), for outbound destinations and
  loopback origins. A host is loopback when it is an address literal in
  `127.0.0.0/8`, `::1` or an IPv4-mapped form of `127.0.0.0/8`, or the exact
  name `localhost` with the connection pinned to loopback addresses.
  `*.localhost`, `localhost.` and a bracketed IPv4 literal such as
  `[127.0.0.1]` are never loopback. Sites that use it accept more literal
  spellings than before, for example `127.0.0.2` and `[::ffff:127.0.0.1]`.

- `registry-thunderid-tooling` reads development identity files and task
  connections with the same loopback rule. A development issuer or local app
  origin may be any `127.0.0.0/8` address, `[::1]` or the IPv4-mapped form,
  and never the name `localhost`. An exchange issuer may also use `localhost`
  or `host.docker.internal`, as before, and one that names the development
  issuer's own listener in any of those spellings is refused. The identity
  facts issuer and the local app origin accepted only `127.0.0.1` before.

- Every client built by `OutboundClientBuilder` resolves the name
  `localhost` to `127.0.0.1` and `::1` itself, so no resolver is asked for
  it. A host whose resolver or hosts file maps `localhost` elsewhere is no
  longer followed.

- BREAKING: a `PrivateServiceHttp` fixed destination needs at least one
  private CIDR. In 0.48.0 an empty list admitted any eligible private
  address. It is now refused when the destination is frozen, with
  `DestinationPolicyError::PrivateServiceRequiresPrivateCidr`, so the
  operator learns it at activation instead of at the first send. Migration:
  Name the range that holds the service's addresses. `ProductionHttps` and loopback
  destinations still take an empty list.

- `registry-platform-hooks` gives a receiver that names no window of its own
  a default one: `DEFAULT_DELIVERY_SKEW`, 300 seconds either side of the
  receiver clock, through `DeliveryFreshness::default_at`.

- `registry_platform_authcommon::FailedCheck` is the closed set of checks a
  request can fail, with a stable kebab-case label for each. In production it
  stays operator-side and is never written to a response. Under development,
  `name_failed_check` can add `failedCheck` to JSON refusal bodies. Behind the
  `refusal-recorder` feature, `RefusalRecorder` counts every refusal in
  `<product>_request_refusals_total{check}` and admits at most five log lines
  per check per minute, and `record_refusal!` writes the line with
  `failed_check`, `suppressed`, an optional code-defined `remedy` and an
  optional `trace_id`, which must be a `RefusalTraceId`. The request's
  `registry_platform_httpsec::TraceId` implements it under httpsec's
  `refusal-trace-id` feature, and authcommon does not depend on httpsec. Alert
  on the counter, not on the log line.

- A scope refusal's `request refused` line can name what the operator
  declared: `record_refusal!(.., declared = Some(&scope))` takes a
  `registry_platform_authcommon::DeclaredScope` and writes `scope_claim`, and
  `required_scope` and `access_profile` when they were declared. The values
  come from the runtime configuration or the reviewed package, never from the
  caller's token, and the line carries them only when the failed check is
  `scope`. Each value is cut to 128 bytes. Products attach it to the refusal
  answer's extensions, which are never written to the response.

- The MCP edge's scope refusal line names the configured scope claim and the
  required scopes, never the token's own scopes. No answer changes.

- A token whose header `alg` does not fit the key its `kid` names, or whose
  `kid` names an encryption key such as an RSA-OAEP `use: enc` key, now fails
  as `OidcError::AlgorithmNotAllowed` (`token-algorithm`) instead of
  `OidcError::InvalidJwk` (`key-source-unavailable`). Products that answer a
  key-source failure with 503 answer such a token with their 401 instead.
  `InvalidJwk` stays a key-source failure for a key the source should not
  publish.

- `OidcError` names the claim a token failed: a missing `aud` is
  `AudienceMismatch`, a missing `iss` is `IssuerMismatch`, and a malformed
  `exp`, `nbf` or `iat` is `InvalidTimeClaims`, as a missing `exp` already
  was. A UserInfo response about another subject than the access token is
  the new `OidcError::SubjectMismatch` (`token-claims`). Each of these was
  `InvalidToken` (`credential-malformed`) before.

- The MCP edge counts every refusal by the check that refused it and writes
  one `request refused` line with `failed_check`, at most five lines per check
  per minute. The edge has no metrics listener, so the line is the operator's
  signal there. An unreachable key set is that line with
  `failed_check` `key-source-unavailable`, in place of the earlier unbounded
  warning, and a request the gateway cannot admit because of its own fault
  writes at most one error line a minute. Refusal statuses, headers and bodies
  are unchanged. Gateways
  built on the edge (`registry-mcp`, `registry-breg-mcp`) and the BReg review
  page now also accept the IPv4-mapped loopback form, for example
  `[::ffff:127.0.0.1]`, under `development-loopback`. The rest of
  `127.0.0.0/8`, `[::1]` and `localhost` were already accepted, and
  `localhost.` and `*.localhost` stay refused. A refused static key set
  now says why: `registry-mcp` names the refusal in its startup message, and
  `registry-breg-mcp` logs it, with its startup code unchanged.
- BREAKING: `registry-platform-httpsec` no longer provides `CorsPolicy` or
  `CorsValidationError`. No product answers a cross-origin request except the
  Evidence public check route, which builds its own layer.
  `products/platform/scripts/check-no-cross-origin.sh` enforces this in CI, and
  also refuses any `Access-Control-Allow-Credentials`. The tower-http `cors`
  feature is no longer on the workspace dependency, and Evidence enables it.
  Migration: Provide any application-owned CORS handling in the application or its gateway.

- `registry-platform-httputil`'s `PrivateKeyJwt` now reports an access token
  in the server's answer that it cannot present (empty, or not visible ASCII)
  as `TokenError::Protocol` with the answer's status, where it reported
  `TokenError::Invalid`. The client-secret client already did, so both clients
  now read a token answer the same way.

### Rust crate API changes

- BREAKING: `ObjectStoreError` and `VerifierError` add `DevelopmentPeer` variants. Migration: Update exhaustive matches.

- Each product module of the Rust client facade re-exports `PeerPolicy`.

- BREAKING: `RuntimeConfigLoader::new` takes the
  `DeclaredPosture`. In production it refuses every development-only setting
  the file holds, listed beside any other problem in the file, and in
  development it admits them, and `LoadedRuntimeConfig` carries the
  `PostureReport` and, in development only, the `DevelopmentWitness`.
  `check_offline` reports each such setting as an error in production and a
  warning in development, under the same code, and still decodes the file.
  Migration: pass the resolved `DeclaredPosture` to `RuntimeConfigLoader::new`
  and `OidcIssuerConfig::check`, or use `new_without_posture` and
  `check_without_posture` where no posture is declared. Add `transport: None`
  to a `DatabaseConfig` literal.

- BREAKING: `registry-platform-httputil` can refuse a response
  from a peer that declares the development posture.
  `validate_response_headers` takes a `PeerPolicy`: under
  `RefuseDevelopmentPeer` a response whose `Registry-Posture` field lists
  `development` among its comma-separated values is refused with `ResponseHeaderError::DevelopmentPeer`, and
  `AcceptDevelopmentPeer` checks only the header bounds.
  `ResponseHeaderBoundError` is now `ResponseHeaderError`. `is_loopback_host`
  is the one host rule for plain http: a loopback address literal or the
  exact name `localhost`, valid in every posture.
  `FetchUrlPolicy::dev` is now `FetchUrlPolicy::https_or_loopback`,
  `DestinationProfile::LoopbackDevelopmentHttp` is now
  `DestinationProfile::LoopbackHttp`, and
  `DestinationProfile::LocalPrivateDevelopmentHttp` exists only in test builds
  and under the `test-support` feature. Migration: pass a `PeerPolicy` to
  `validate_response_headers`, or call
  `validate_response_headers_without_peer_policy` when a caller always refuses
  development peers, and update call sites for the two renamed names.

## 0.48.0 - 2026-11-23

- No user-visible product changes in this release.

## 0.47.0 - 2026-11-21

- Accept an optional `project.label` and `project.description` beside
  `project.id` and `project.version`, in the shared `ProjectIdentity` block. They are display text for people. A project that sets neither
  compiles to the same bytes as before. BReg keeps its own `project.display`.
  `ProjectIdentity::new(id, version)` builds an identity without them.

- BREAKING: in the shared `database` runtime block, `trustedRootCertificateRef`
  -> `caBundleRef`, as a pre-1.0 cleanup, to match the `caBundleRef` the other
  TLS blocks use. The old key is refused as an unknown key. The value is
  unchanged: a secret reference to the PEM CA bundle the connection trusts.
  `rstack dev` writes `database.caBundleRef` in the runtime files it generates.

- Update Wasmtime LTS to 48.0.9 for RUSTSEC-2026-0566 to RUSTSEC-2026-0573.
- `rstack dev check|start|status|token|stop` runs a checkout's BReg, Casework,
  Evidence and Messaging projects, one alone or several together, from a
  `rstack/dev` plan in `dev.yaml`. Each run starts its own PostgreSQL in Docker
  unless `RSTACK_DEV_DATABASE_URL` names a server, and defines up to 256 test
  people. A Messaging run gets Mailpit and a mock SMS gateway; the run report
  lists them under `sinks` and each product's runtime configuration under
  `runtimeConfigs`. An Evidence project with its own `local-target.yaml` runs
  on that target, with the development secrets it references generated for the
  run. `rstack` hands the plan to the CLI of the first product it lists, so
  install only the products the plan names. See
  [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/). It is an alpha developer tool and may
  change. The plan and scenario schemas are published under
  [generated/dev](generated/dev/). It replaces `caseworkctl dev` and
  `evidencectl dev`, which are removed (see the Casework and Evidence
  changelogs). `bregctl dev` and `messagingctl dev` remain.
- BREAKING: `api --client` is removed from `bregctl`, `caseworkctl`,
  `discoveryctl`, `coordinatorctl`, `schedulingctl`, `evidencectl` and
  `messagingctl`. It named a caller in a product's local development session.
  Call a `rstack dev` run with `--url URL --header @FILE`, using the header
  file `rstack dev token RUN --as PERSON` writes, or use a saved
  `--connection`.
- `rstack dev stop RUN_ID --recover` releases a run whose supervisor is gone.
  It waits for the process guards to finish, drops the run's databases and roles,
  removes the run's containers, and removes the run directory. You can
  retry after a partial failure. A database drop that PostgreSQL refuses
  because a backend this administrator may not signal still uses the database
  is retried until the cleanup deadline, and a final refusal counts the
  remaining backends by type.
- With `--format json`, refusals and startup failures from `rstack dev` print a
  `registry.rstack.error.v1` object, published as
  `schemas/rstack-dev-error.v1.schema.json`. Its `error.class` is `domain`
  (exit 1), `usage` (exit 2) or `operational` (exit 3). If the run still holds
  resources, the report includes its `run_id` and any known `recovery` details.
  A failed journey exits 1 with the regular run report and leaves the run
  available for inspection.
- A BReg project with encrypted fields runs under `rstack dev` without extra
  setup. Each run draws its own development data key into its run directory,
  readable only by your user, and the key is removed with the run.
- BREAKING: a private_key_jwt client assertion's audience has no default.
  `registry-platform-httputil`'s `PrivateKeyJwt::new` refuses a
  `PrivateKeyJwtConfig` without `with_audience`, and
  `PrivateKeyJwtConfig::check_identity` takes the audience as `&str`. The
  assertion `registry-platform-authcommon` signs carries that audience as its
  only value and has the header `typ: client-authentication+jwt`
  (`CLIENT_ASSERTION_TYP`, RFC 10070 section 4). The MCP gateway runtime configuration
  requires `assertionAudience` on a token exchange, and a saved CLI connection
  using `private-key-jwt` requires `assertionAudience`, so `--private-key-jwt`
  without `--assertion-audience` is refused. Migration: set the audience
  member to the authorization server's issuer identifier, exactly as its
  metadata publishes it.
- `rstack dev` runs an authored scenario pack. Name it with the required
  `scenarioFile` key in `dev.yaml`, for example
  `scenarioFile: tests/scenarios.yaml`; a plan with an inline `journey` key is
  refused with the fix to move its steps into the scenario file. The file is `RStackScenarios` v1alpha1 with 1 to 16 uniquely named scenarios, each
  of 1 to 32 steps and no more than 64 in total; the path must stay inside the
  project. The run report lists each result under `scenarios` with the file's
  hash. See [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/). A tool that generated an inline
  `journey` or read `journey` from the run report must write a scenario file
  and read `scenarios` instead.
- BREAKING: Studio is the only editor with Registry Stack navigation (go to
  definition, references, completion and hover across project documents).
  `evidencectl tooling language-server` and the VS Code and Zed extensions are
  removed, with no replacement desktop-editor integration. Schema validation in
  a desktop editor through a stock YAML language server is unchanged; see
  `evidencectl tooling editor`. To check a project outside Studio, run the
  product's `check` command.
- `registry-language-server` is now a standalone binary and a release asset of
  its own: a plain two-file archive with the release's checksums, first shipped
  with v0.47.0. It runs on stdio by default, with `--workspace-analysis` for
  Studio: `definition` and `references` take a `target` or a cursor `position`
  and return a `range` on every location. See its
  [README](../../crates/registry-language-server/README.md).

## 0.46.0 - 2026-11-08

- `registry-platform-text`: `TextStep::StripNonspacingMarksIn` replaces
  `StripCombiningMarks`. It strips General_Category Mn characters only inside
  caller-named code point ranges (1 to 64, `MAX_MARK_RANGES`; an empty, inverted
  or oversized list is `TextError::InvalidMarkRanges`) and the ranges are part of
  the pipeline fingerprint, so a consumer keeps the marks that are part of a
  spelling in scripts it does not fold.
- BREAKING: `registry-platform-sdjwt` no longer exports `validate_holder_proof`,
  `validate_holder_proof_for_confirmation`, `HolderProofPolicy`,
  `HolderProofBindings` or `HolderProofClaims`. They were Evidence's own
  holder-proof profile and moved to `registry_evidence_verifier::holder_proof`;
  nothing else called them. Their fuzz target moved to the Evidence fuzz crate as
  `verifier_holder_proof`. `SdJwtError::HolderProofInvalid` stays for the
  key-binding and OpenID4VCI proof checks.
- `registry-platform-sdjwt` gains RFC 9901 presentation handling for credentials
  from any issuer (`parse_presentation`, `resolve_disclosures`, `sd_hash`),
  `validate_key_binding_jwt_with_options` with `KeyBindingOptions` (the default
  stays ES256 only; `KeyBindingOptions::third_party()` allows ES256 and EdDSA and
  ignores unknown claims), and `SdJwtIssuer::from_certified_signer` for an `x5c`
  chain in the issuer header. The crate no longer depends on `jsonwebtoken`.
- New crate `registry-platform-text`: deterministic, bounded Unicode text
  normalisation steps (NFC, NFKC, full case folding, mark removal, declared
  transliteration) that a product composes into its own named profile, with a
  `Pipeline::fingerprint` that covers `UNICODE_DATA_VERSION` so a product that
  stores derived values can tell when to recompute them. `registry-platform-yaml`
  now takes `display_text_comparison_key` from it and re-exports it; the function
  and its path are unchanged.
- New crate `registry-platform-metrics`: Prometheus text exposition 0.0.4 with
  name validation and label escaping, plus `CounterVec` and `HistogramVec` over
  closed or bounded label spaces (at most 10,000 series, label values at most
  256 bytes). A refusal never adds a series and is counted. Products keep their
  metric names and the listener that serves `/metrics`.
- New crate `registry-platform-x509`: X.509 `x5c` chain validation against
  operator-configured trust anchors outside TLS (`verify_chain`, returning the
  leaf JWK, SAN DNS names and URIs, and the OpenID4VP `x509_hash`), and
  `CertifiedSigner`, which binds a signing provider to its chain. It does not
  check revocation.
- `registry-platform-crypto` gains compact JWS (`jws`: bounded parse, verify
  against an algorithm allow-list, and `sign_compact_jws`; `crit` and `b64` are
  refused), compact ECDH-ES JWE decryption over P-256 with A128GCM or A256GCM
  (feature `jwe`, with `jwe-test-support` for tests only), `random_base64url`
  (16 to 64 operating-system random bytes), `constant_time_eq` at the crate root,
  and XChaCha20-Poly1305 `seal` and `open` (feature `xchacha-seal`). Client
  assertions in `registry-platform-authcommon` and the fixture JWTs in
  `registry-platform-testing` are now signed through `jws`.
- `registry-platform-httpsec` (feature `server`) gains `shutdown_signal`, which
  installs the SIGTERM (Unix) and Ctrl-C handlers before it returns and fails
  with the operating-system error when one cannot be installed, so a service
  refuses startup instead of waiting on a signal it cannot observe. It also
  gains `normalize_framework_rejection`, which re-answers axum's 400, 413, 415
  and 422 framework bodies in the service's own problem vocabulary.
  `registry-platform-httputil` now exports `normalize_ipv4_mapped`.
- `registry-platform-oidc` gains `AccessTokenAlgorithm`, the one roster of
  asymmetric access-token algorithms (`EdDSA`, `ES256`, `ES384`, `RS256`,
  `RS384`, spelled as the JWA name). A product still chooses which members it
  accepts; the Adapter, Casework, Coordinator, Documents, Messaging and
  Scheduling keep RS256 and ES256 only. The `schema` feature derives its
  configuration schema.
- BREAKING (Rust API, no configuration change): `registry-mcp-edge` no longer
  defines its own `AccessTokenAlgorithm`; it re-exports the `registry-platform-oidc`
  one, and the `jsonwebtoken()` method is now `to_jsonwebtoken()`. The accepted
  `resourceServer.algorithms` values and the published configuration schema are
  unchanged.
- `registry-mcp` and `registry-breg-mcp` (see the BReg changelog) install their
  stop-signal handlers through `registry_platform_httpsec::shutdown_signal`
  before they start serving. A handler that cannot be installed used to be
  logged while the process kept running with that signal unobserved; startup now
  fails with "the stop signals cannot be observed" and the operating-system
  cause. SIGINT is installed at startup alongside SIGTERM.
- `registry-thunderid-tooling` adds the identity generator's two input formats
  and its deployment-mode renderer: `registry.identity-facts/v1`
  (`PlatformIdentityFacts`, written once per product) and
  `registry.identity-deployment/v1` (`PlatformIdentityDeployment`, written by
  the operator). Both ship generated JSON Schemas in `products/platform/schemas`
  and are mapped for editors. `identity_generate` derives `deployment.yaml`,
  `resources/`, `registry-schema/` and `identity-receipt.json` from them for an
  HTTPS issuer. The receipt records each client's and application's `sub` under
  `clients` and each user's under `users`, so an issuer migration can compare
  every principal. Secrets render as `{{.NAME}}` placeholders; no secret file is
  opened, and a JWK with private members is refused. Deployment display text
  calls nothing local. A browser application's tokens carry
  `registry_actor_kind` whenever a product reads it, listed in its
  `tokenAttributes` or not, as a machine client's do; one that already lists
  16 attributes without it is refused. They likewise carry `registry_purpose`
  when the application's product reads it and has an access profile that
  requires a purpose. A user's purpose is derived and checked from its grants
  as a machine client's is; only the purposes of products that read the claim
  count. A user reaches a product only through that product's browser
  applications that sign in the user's type, and a grant no such application
  can present is refused. Claims that select an ungranted access profile are
  refused only when the product and the profile's requester clients admit a
  client the principal signs in through. A deployment description allows 256
  browser applications and 256 users; a development session keeps its limits
  of 8 and 32. An access profile lists under `requiredClaims` the declared
  claims its product refuses a token without; `sub` is never listed. A machine
  client or user granted the profile without a value for each one is refused
  with `identity.deployment.required-claim-missing`, and a browser application
  whose `tokenAttributes` leave one out with
  `identity.deployment.required-claim-not-projected`. A derived
  `registry_actor_kind` or `registry_purpose` counts as carried. The check
  covers presence, not value, and skips a profile reached by token exchange.
  Products that merge may disagree on whether a claim is required, not on its
  type. On a profile reached by token exchange, `actorKind` is the kind the
  product requires of the client's own token: a machine client granted the
  profile that states no kind is given it, and one that states another kind is
  refused with `identity.deployment.profile-requires-actor-kind`. An explicit
  `registry_actor_kind` on a client or user, and a `selectedBy` value for it,
  must be `human`, `agent` or `service` on any profile. An access profile may
  list `admittedActorKinds`, the kinds the product admits for it without
  requiring one, and `refusedClaims`, declared claims that make the product
  refuse the token; a principal of another kind, or one carrying such a claim,
  is refused with `identity.deployment.profile-refuses-actor-kind` or
  `identity.deployment.profile-refuses-claim`. Every list either format states
  as a set refuses a repeated item with `config.duplicate-item` at the repeat,
  and its schema declares `uniqueItems`.
- `rstack identity generate thunderid --deployment FILE --output NEW_DIR` drives
  each selected product's `generate identity-facts` command, merges the facts,
  and writes the hosted ThunderID configuration. A product is selected with
  its own flags (`--breg-project` and `--breg-runtime-config`,
  `--casework-project` and `--casework-runtime-config`, `--evidence-project`
  and `--evidence-target`, `--messaging-runtime-config`). Driven tools must be
  the same release as `rstack`; `RSTACK_<PRODUCT>CTL_BIN` selects a tool
  outside the installation. An existing output directory is refused. No secret
  is read or printed. Each tool runs with a cleared environment plus the
  variables its runtime configuration reads through `${NAME}` expressions in
  the values the loader substitutes; a variable reached only through
  `secret:env/NAME` is not passed. `registry-platform-config` exports
  `substituted_variable_names`, which lists those variables from the parsed
  values, so a name in a comment or in a member the loader refuses to fill is
  not included and a YAML-escaped spelling is.
- `rstack identity check FILE [--facts FILE]...` checks an identity facts
  document or deployment file offline (CFG-CHECK-1) and exits 0, 1 or 3.
- BREAKING: identity generation derives every principal `sub` and the scope
  trees from the issuer, with a separate namespace for machine clients,
  browser apps, users, extension user types, connections, organization units
  and roles, so an identifier of one kind can no longer collide with another.
  Every `sub` changes once: a downstream that rendered its own identifiers
  gets different values when it moves to the generator, and a product keyed on
  `sub` sees new principals. Update every stored `sub`, token mapping and scope
  reference from `identity-receipt.json`. No compatibility shim exists. Every
  `sub` is also derived from the exact issuer string, so changing the issuer
  (even a trailing slash) re-keys every principal.
- BREAKING: `registry-thunderid-tooling` refuses a machine-client JWKS that
  carries private or symmetric key members (`d`, `p`, `q`, `dp`, `dq`, `qi`,
  `k`, `oth`) in development mode too; it previously accepted one. Public key
  files for the identity generator also accept only RSA (`n`, `e`), EC (`crv`,
  `x`, `y`) and OKP (`crv`, `x`) keys, with `kid`, `use`, `alg` and `key_ops`
  as the only other members, and a JWKS whose only member is `keys`. Every key
  needs a non-empty string `kid`, unique within the file, and the lengths
  ThunderID requires: EC `x` and `y` of 32, 48 or 66 bytes by curve, an Ed25519
  `x` of 32 bytes, an RSA `n` of 256 to 1024 bytes, and an RSA `e` of 1 to 4
  bytes, odd and at least 3, each without a leading zero. Whether a point lies
  on its curve is not checked.

- BREAKING: `registry-platform-script` replaces `RhaiBaseEngine::Standard`
  with `RhaiBaseEngine::Deterministic`, so a deadline checked between
  operations holds for every call a script can make. The base carries Rhai's
  standard packages except language core (`sleep`, `exit`, `take`, `tag`,
  `set_tag`, `parse_json`, `get_fn_metadata_list`) and time (`timestamp`,
  `elapsed`, instant arithmetic). Its string `pad` refuses an empty padding
  string instead of never returning, and its string `replace` refuses a
  result over the string bound before building it instead of after. It also
  disables the `curry` keyword: Rhai does not count data curried into a
  function pointer against the size bounds, and every copy of the pointer
  copies that data, so a script that uses `curry` no longer compiles. Change
  `Standard` to `Deterministic`; a script that calls a left-out function
  fails with a function-not-found error. `registry-platform-hooks` Rhai hook
  programs run on the new base.

- `registry-platform-crypto` adds the opt-in `cms-signing` feature and its
  `document_signature` module: the CMS, certificate and RFC 3161 pieces a
  product needs to apply a document seal as a PAdES baseline signature at
  level B-B or B-T. `CertificateChain` reads a seal certificate chain and
  checks it can sign; `sign_detached` signs byte ranges as detached CMS
  `SignedData` through any `SigningProvider` (ES256, ES384, RS256 or RS384)
  and verifies the result; `timestamp_request`, `accept_timestamp_response`
  and `add_signature_timestamp` add an RFC 3161 signature timestamp;
  `generate_seal_key`, `seal_key_from_pkcs8_pem` and `private_seal_key_json`
  make or import a seal key as a private JWK; and `certificate_request`
  writes a PKCS #10 request signed through the key's signing provider. It
  performs no path validation, revocation checking or network access. The
  feature is off by default.
- `registry-platform-crypto` adds `TransitSignerConfig::discover`, which
  binds to the public key Transit holds for a pinned key version after the
  custody and version checks `TransitSigner::initialize` makes, for a caller
  with no public key to pin yet. Nothing outside Transit vouches for that
  key, so the caller anchors it, for example by checking it against the
  certificate that certifies it. A socket path, mount, key name, version or
  timeout that `TransitSignerConfig::new` refuses is refused before any
  request as the new `TransitInitializationError::InvalidConfiguration`.
- `registry-platform-crypto` adds the `test-support` feature, for
  dev-dependencies only, and its `document_signature::test_support` module:
  `TestPki`, an in-memory root CA, timestamp authority and issuing CA that
  issues seal certificates with private JWKs; `respond_to_timestamp_request`;
  and, on Unix, `TestTransit`, a Transit signing proxy on a Unix socket that
  serves one P-256 key version from a private JWK and counts the signatures
  it answers.

## 0.45.0 - 2026-11-03

- Update Wasmtime LTS to 48.0.8 for RUSTSEC-2026-0422, RUSTSEC-2026-0423 and
  RUSTSEC-2026-0424.
- BREAKING: `registry-cli-report` serializes the shared operator report
  envelope: `ok`, `command`, `status`, `apiVersion`, `kind`, flat members,
  `version` and `diagnostics`. `registry-cli-api` exit classes change:
  configuration and credential failures exit 1 (were 3), HTTP 5xx exits 3, HTTP
  4xx exits 1.
- BREAKING: `registry-platform-config` adds `require_trusted_ownership()` and
  `require_trusted_runtime_path()`, which refuse an unsafe file with
  `platform.runtime-config.unsafe-file`.

- `registry-platform-resilience` joins the platform: the retry delay
  computation (first delay, back-off growth, collision-avoidance
  variance, maximum cap) and a process-local circuit breaker state
  machine over `Closed`, `Open`, and `HalfOpen` with a count-based
  window, failure-rate and slow-call-rate thresholds, a lazy open to
  half-open, and bounded half-open trials. Admission hands the caller a
  `BreakerPermit`: the call's outcome is recorded through the permit, a
  permit dropped unrecorded counts its call as failed so an abandoned
  future cannot strand a half-open breaker, and every phase change
  starts a new cycle an outcome from an earlier cycle cannot touch. No
  I/O, no background task, no product vocabulary.
- `registry-platform-ratelimit` adds `RollingWindowLimiter`: one unkeyed
  budget of at most `limit` admissions inside a rolling `window`, the
  limit supplied per acquire, with a refused acquire carrying the rest of
  the oldest admission's window as `retry_after`.

- `registry-platform-httputil` adds
  `CredentialDestinationRequestTemplate::oauth2_client_credentials_form_basic`,
  the client-credentials shape that carries the client credential as one
  Basic authorization value beside the url-encoded grant body. The JSON
  format stays authorization-free and a Bearer value is refused on the slot.

## 0.44.0 - 2026-10-27

- Upgrade the P-256 dependency stack to use `crypto-bigint` 0.7.6, addressing
  RUSTSEC-2026-0387. Key generation retains operating-system randomness and
  existing SEC1 and JWK formats; signing algorithms and providers are unchanged.

- `registry-platform-activation` advises an exact, quoted `ALTER ... OWNER TO`
  statement for each product schema object a runtime role owns or inherits
  ownership of, in place of `REASSIGN OWNED BY`, which also moves the role's
  objects outside the product schema. It inspects the schema that holds the
  activation ledger, and a runtime role that is a member of the schema owner
  is refused with an `ALTER SCHEMA ... OWNER TO` correction rather than
  passed.
- Discovery problems add `code`, fixed `detail` and `traceId` (previously only
  `type`, `title`, `status`), plus a matching `traceparent` header (previously
  absent). Codes are `request.invalid`, `request.not-found`,
  `request.result-bound-exceeded`, `service.unavailable`; existing type URIs stay.
- Casework completion acknowledges any 2xx status (previously only an empty 204).
  No response body is buffered. This changes no Retry-After header; no
  synthetic header is introduced for indeterminate failures.
- Delivery-signature freshness accepts valid trailing-zero RFC 3339 fractions;
  the signature continues to cover exact raw timestamp bytes.

- CFG-SCHEMA-5 clarifies that the shared URL hook block owns fixed-policy
  delivery. BReg's explicit private-network, TLS-identity and classification
  controls remain product-owned while using the shared delivery primitives;
  accepted configuration and binding digests do not change.

- The `registry-platform-dispatch` job table shape and the
  `registry-platform-hooks` `registry_webhook_delivery_state` shape refuse a
  `leased` row without a `lease_expires_at`. The check compared the expiry
  with `attempt_started_at` only, and a comparison with a missing expiry let
  a lease that never lapses through. The dispatch core always writes an
  expiry, so no row it claims changes; tables created by an earlier version
  keep their earlier check until the owning product recreates them.

- BREAKING: `registry-platform-hooks` holds the hook adapter every product
  wrote for itself and the local handler executor. Behind `postgres`: the
  signing URL destination, the audit entry builder parameterised by the
  product's audit schema and `<product>.hook-delivery` event, the retry
  schedule, and the identity preflight that reads the
  `registry-platform-activation` record. The pooled connection is
  `registry_platform_dispatch::postgres::PooledClient`, behind that crate's
  `postgres` feature. Behind the new `rhai` and `wasm`
  features: `LocalHookProgram`, `LocalHookHandlers`, and the Rhai and WASM
  engines, built on the bare `registry-platform-script` engine. A product
  states the declaration parts it executes as a `HookCapabilities` set and
  every refusal outside it is `hook.capability.unsupported`. Migration for a
  crate consumer: enable `rhai` or `wasm` to run local programs, pass a
  capability set where hook declarations are loaded, and implement
  `DeliverySeams::verify_transaction` with `verify_active_package` or an
  equivalent check; the receiving-side names Coordinator uses
  (`eventSources`, `workflow.eventTriggers`) are unchanged.
- `registry-platform-objectstore` is a new crate holding the S3-compatible
  object storage adapter and the HTTP content verifier transport the Base
  Registry Engine used for attachments. A product supplies its own key prefix
  and binding domain; moving the adapter out of BReg changes no object key,
  binding digest, protocol exchange, or request header. BReg's own changelog
  records the timeout, refusal, and database changes made beside it.
- `S3ObjectStore::scoped` derives the store of another scope from an activated
  store without resolving secrets, building a client, or probing the bucket
  again.
- `registry-platform-config` adds the shared blocks `ObjectStorageConfig` and
  `AttachmentVerifierConfig` (CFG-SCHEMA-5).
- `registry-platform-config` adds the shared block `UrlHookDestinationConfig`
  (CFG-SCHEMA-5), Scheduling's `destinations.hooks` entry with its keys,
  bounds, and defaults unchanged. `registry-platform-hooks` activates it with
  `activate_url_hook_destinations` behind `postgres`, recording the same
  binding digest.
- BREAKING: the destination key of both blocks is `url`, not `endpoint`
  (CFG-VAL-7). Rename `endpoint:` to `url:` under `attachmentStorage` and
  `attachmentVerification` in a BReg runtime configuration; the old key is
  refused with a pointer to the new one under `type: s3` and `type: http`,
  and as an unknown key under `type: database` and `type: disabled`. The
  shared URL reader keeps the value exactly as written: it never trims
  whitespace, maps a host through IDNA, or rewrites a backslash, and refuses
  instead a value holding whitespace, a control character, or a backslash, or
  a host the URL parser would rewrite. It also refuses user information and
  any scheme other than `http` or `https` when the file is decoded, with
  `config.invalid-value` at the member and the shared URL sentence.
- A removed-key path segment may name a variant, `name[tag=value]`, so a key
  renamed in one variant of a tagged union is named as renamed only there.
- `registry-platform-dispatch` adds `postgres::cancel_unattempted`, which
  cancels one job inside the caller's transaction only while it is pending
  at attempt 0, so a product withdraws work in the transaction that made it
  obsolete. It returns `false` and leaves the job alone in any other state,
  and fails with `DispatchError::Unavailable` when the update fails or
  changes more than one row.

## 0.43.0 - 2026-10-21

- BREAKING: the shared `DisplayText` reader rejects bidi embedding, override,
  and isolate controls, line and paragraph separators, U+FEFF, and Unicode
  noncharacters while retaining supported multilingual shaping and direction
  marks. Accepted text is preserved exactly. Equivalent peer labels warn without
  disclosing their text; checked definition namespaces reject identifiers
  differing only by `-` versus `_`. See
  [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).
- Update Wasmtime LTS to 48.0.7 for RUSTSEC-2026-0378 and RUSTSEC-2026-0379.

## 0.42.0 - 2026-10-20

- BREAKING: token-verifying runtimes use one issuer network policy. Endpoints the operator
  declares, the issuer and a configured JWKS URI, may resolve to private or loopback
  addresses on any origin. A discovery `jwks_uri` inherits that allowance only on the
  issuer's own origin; a discovered cross-origin key endpoint on a private or loopback
  address is refused. Cloud metadata and link-local addresses are always refused, and a
  policy refusal at startup names its remedy. Plain HTTP beyond IPv4 or IPv6 loopback
  requires `allowInsecureHttp: true` and emits a startup warning; a discovered cross-origin
  endpoint must use HTTPS even with that setting. Casework
  also gains `revokedKeyIds` and `maximumTokenLifetimeSeconds` for immediate signing-key refusal
  and an operator-bounded token lifetime.

- `registry-platform-hooks` gains `receiver::verify_delivery`, behind the
  opt-in `receiver` feature: the one reading of a signed Version 1 delivery's
  headers, counters, body bound and signature, shared by the BReg client and
  Coordinator's event intake. A receiver keeps only its local policy.
- BREAKING: `registry-platform-hooks` bounds an event envelope at 1 MiB
  (`MAX_ENVELOPE_BYTES`), the Version 1 signable bound, instead of 2 MiB, so
  no envelope is admitted that could never be signed and delivered. A larger
  envelope is refused with `HookEnvelopeError::PayloadTooLarge`; publish a
  smaller event.
- BREAKING: `registry-platform-calendar` resolves a working-day deadline
  inside a daylight-saving gap to the first instant after the gap, and one
  inside a fold to the earlier instant, instead of refusing it with
  `NonexistentLocalTime` or `AmbiguousLocalTime`. The rule has no knob.
  Interval conversion (`local_interval` and weekly openings) still refuses an
  endpoint inside a gap or fold.
- BREAKING: `CalendarEvaluationError::InvalidDueTime`,
  `InvalidWorkingDayOffset`, `InvalidWarningOffset` and
  `InvalidReminderOffset` carry the refused value (and the offset limit), and
  their messages name the fix instead of a caller's configuration keys. Match
  them with `{ .. }` and attach your own configuration pointer.

- BREAKING: `registry-platform-config`'s shared task-grant status block
  reads `statusResource` (was `caseworkResource`), and
  `TaskGrantStatusConfig::casework_resource` is renamed `status_resource`,
  the name `registry-platform-oidc`'s `TaskGrantStatusEndpoint` already uses.
  Each product that reads the block refuses the old key naming the new one.

- BREAKING: `registry-platform-audit` bounds a `stdout` audit destination
  that stops taking lines. One thread writes the stream, and an append waits
  at most 5 seconds for its line. A destination that holds one line past that
  deadline is stalled: audited requests are refused with the added
  `AuditUnavailableReason::Stalled` and `ready()` is false until the
  destination takes the line, after which the writer accepts entries again
  with no restart. A failed write still stops the writer until restart. The
  added variant breaks an exhaustive match on `AuditUnavailableReason`, and a
  stream append now waits on the Tokio timer, so the runtime that appends
  needs its time driver. The deadline is fixed and has no configuration key.

## 0.41.0 - 2026-10-13

- `registry-platform-oidc` gains a `task_grant` module holding the exact
  task-grant status transport the Base Registry Engine and Scheduling share:
  `TaskGrantStatusEndpoint`, `TaskGrantStatusRegistry` (with an offline
  `validate_configuration`, `activate`, and `check`),
  `TaskGrantStatusClient`, `TaskGrantStatusBinding`, and `TaskGrantError`.
  A check obtains a private-key JWT credential for one status scope, calls
  the authority's status route, and accepts only a 200 strict JSON answer of
  at most 64 KiB that says the grant is active and repeats its exact
  binding. A 404 refuses the grant; any other status, a wrong content type,
  or an outage is `Unavailable`. The whole attempt is bounded at ten seconds
  (five per request, three to connect) and identifies itself with the user
  agent `registry-task-status`. `registry-platform-config` gains the shared
  `TaskGrantStatusConfig` block, one `taskGrantStatus` entry with the keys
  the Base Registry Engine and Scheduling read, defaulting to Casework's
  status route and scope; it maps onto `TaskGrantStatusEndpoint` with `From`.
- `registry-platform-httputil` exposes `validate_requested_scopes`, the
  scope-list check `PrivateKeyJwt` applies, and
  `PrivateKeyJwtConfig::check_identity`, its client identity, assertion
  audience, and token endpoint check, so a configuration can be validated
  without a key, a certificate, or network access.

## v0.40.0 - 2026-10-11

- BREAKING: `registry-platform-httputil` writes four error words in
  kebab-case (CFG-NAME-2): `TransportKind::kind()` returns
  `response-too-large` (was `response_too_large`), `TokenError::kind()`
  returns `invalid-credential` and `scope-narrowed` (were
  `invalid_credential` and `scope_narrowed`), and `OAuthErrorCode::as_str()`
  returns `unregistered-error-code` for a code outside RFC 6749 section 5.2
  (was `unregistered_error_code`). The six codes that section registers keep
  the specification's spelling. Every client binding carries these words.
  Migration: change what a consumer compares them with. No file an adopter
  writes changes.
- `registry-platform-yaml` names each header a read of several formats
  accepts when a file lacks its envelope (CFG-DIAG-5). The suggested action of
  `config.missing-envelope`, and of a root that is not a mapping, gives every
  accepted `apiVersion` with its `kind`, where it gave the kinds alone. A read
  of one format is unchanged.
- BREAKING: `registry-platform-hooks` tags `HookHandlerSource` by `type`
  (CFG-ID-7), where it was tagged by `kind`: `{type: url, destinationId}`,
  `{type: rhai, script, abi}`, `{type: wasm, module, abi}`. The values and
  members are unchanged, the type serializes with `type`, and there is no
  alias: a handler written with `kind` does not deserialize. A product that
  reads the declaration from an authored file names the old member in its
  removed-key table. `HookHandlerKind` and the stored `handler_kind` column
  are unchanged.
- BREAKING: the shared `OidcClientsConfig` block of `registry-platform-config`
  requires `allowedClients` (CFG-EMPTY-2), which takes `unrestricted` or a
  list of at least one client, none repeated (CFG-ID-6). An omitted member is
  refused as `config.missing-key` at the block, `[]` and any other word as
  `config.invalid-value` at the member, and a repeated client as
  `config.duplicate-item` at the repeated item. The block schema requires the
  member, drops its `[]` default, and states it as `$defs/OidcAllowedClients`.
  `OidcClientsConfig::allowed_clients` is still a `Vec<String>` in which an
  empty list admits every client, and an empty list serializes as
  `unrestricted`. Migration: each runtime file that reads the block lists its
  clients once each, or writes `allowedClients: unrestricted` where its
  runtime accepts that.
- BREAKING: the shared `OidcClientsConfig` block of `registry-platform-config`
  refuses a client that `assertionIssuers` lists with an empty issuer list
  (CFG-EMPTY-2). The reader reports `config.invalid-value` at the client's
  own pointer, and the block schema declares `minItems: 1`. Migration:
  remove the client, or list its issuers; a client that is not listed may
  exchange from no authority.
- `registry-platform-config` `check_offline` without the environment chooses the
  stand-in for a value that holds an expression by its member, and replaces the
  whole value, so `${HOST}:${PORT}` in a listener address and one variable in
  two members of different types no longer stop the check silently. Two
  different expressions in a set take different default stand-ins and are not
  reported as a repeat. When a member refuses its stand-in, the check reports
  the warning `platform.runtime-config.check-incomplete` (`INCOMPLETE_CODE`) at
  that member, where it returned no diagnostic and no configuration.
- BREAKING: `registry-platform-activation` writes `DatabaseIdCheck::NotRecorded`
  as `not-recorded`, the kebab-case spelling the convention gives every
  value a machine matches, where it wrote `notRecorded`. `matches` and
  `differs` are unchanged. The value appears in a consumer's plan report as
  `databaseIdCheck` (the plan reports of Casework and Messaging carry it); it
  is not stored. There is no alias: a reader that matches `notRecorded` must
  match `not-recorded`.
- BREAKING: `registry-platform-dispatch` spells its job words in kebab-case
  (CFG-NAME-2), with no alias and no reader for the old spelling: the stored
  job state and the disposition `dead-lettered` (was `dead_lettered`), the
  dispositions `retry-pending` and `replay-pending` (were `retry_pending` and
  `replay_pending`), and the transition `lease-lapsed` (was `lease_lapsed`).
  The two CHECK constraints `JobTable::create_statements` renders name the new
  state word. The column `dead_lettered_at` is a name, not a word, and is
  unchanged. Migration: the crate creates no table, so a consumer with stored
  rows adds a migration of its own that drops the `<table>_state_values` and
  `<table>_shape` constraints, rewrites `state = 'dead_lettered'` to
  `'dead-lettered'`, and adds the constraints back as `create_statements`
  renders them. Audit records already written keep their spelling.
- BREAKING: `registry-platform-hooks` spells the hook delivery words in
  kebab-case (CFG-NAME-2), with no alias and no reader for the old spelling:
  the delivery state and proposal disposition `dead-lettered`, the
  authentication profile `hmac-sha256-v1` (was `hmac_sha256_v1`), the delivery
  mode `after-commit` (was `after_commit`), and every dead-letter reason
  `DeliveryFailureReason::as_str` returns (for example `http-non-success`,
  `destination-timeout`, `proposal-dead-lettered`), each the old word with its
  underscores written as hyphens. Column, table, and constraint names are
  unchanged. A consumer that supplies `authentication_profile` or
  `delivery_mode` in a `DeliveryCapture` supplies the new word.
  `delivery_schema::install` creates the tables in the new spelling and
  respells no stored row: v0.40.0 does not upgrade v0.39.0 state in place;
  apply to a new database. Installation also omits the older-table
  dead-letter reason upgrade; fresh creation defines its column and check.
- BREAKING: the audit query redactor reports an undecodable query with the code
  `invalid-query-encoding` (was `invalid_query_encoding`) in its `_error` object.
  No product reads the code.
- BREAKING: the CLI reference data (`registry-cli-reference`) spells constraint
  kinds in kebab-case (`required-exactly-one`, `required-one-or-more`,
  `requires-all`, `mutually-exclusive`). Only the docs site generator reads it.
- A file with a kind no format reads and a retired `apiVersion` reports both
  `config.wrong-kind` and `config.retired-api-version`; `config.wrong-kind` still
  decides the refusal.
- `config.unknown-variant` with a single accepted value says "expected `x`" and
  "Write `x`." instead of listing one value.
- `config.invalid-type` for a mapping no longer suggests writing `{}`; the reader
  cannot know whether an empty mapping is valid there.
- `yaml.ambiguous-number` no longer offers quoting everywhere: its `next` says to
  write the number in decimal digits and to quote it only where the key takes text.
- A removed key's `next` sentence now opens with a capital letter, whatever case
  the product wrote its replacement in. Render writes its own with code formatting.
- BREAKING: the shared `JwksSource` block of `registry-platform-config` is
  tagged by `type`, where it was tagged by `kind` (CFG-ID-7). The values
  `discovery`, `uri`, and `static` and their members are unchanged, and
  `JwksSource` serializes with `type`. `REMOVED_OIDC_JWKS_SOURCE_KIND` is the
  removed-key entry a runtime whose issuer block sits at
  `authentication.oidc` adds to its table, so the old tag is refused as
  `config.removed-key` with its replacement; `REMOVED_OIDC_JWKS_URI` names
  `type: uri`. Migration: rename `kind` to `type` under every `jwksSource`,
  keeping the value. Details are in
  [`release/notes/config-conventions/platform.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/platform.md).
- `registry-platform-yaml` is the shared configuration reader: one YAML
  subset (no anchors, aliases, merge keys, tags, or several documents), one
  scalar table, the `apiVersion` and `kind` envelope check, and a serde
  decoder that refuses unknown keys and null and reports every problem with
  a two-segment code, a JSON pointer, a line and column, and the fix, never
  a value from the file. Input is bounded at 1 MiB and 128 levels. It parses
  with `saphyr-parser` 0.1.0, which has no unsafe code.
- BREAKING: `registry-platform-config` `RuntimeConfigLoader` reads
  `runtime.yaml` through `registry-platform-yaml`. It now refuses anchors,
  aliases, null members, and keys the product's type does not declare, and
  it checks the envelope before removed keys. Substitution runs on string
  scalars while the document is read, so a diagnostic about a substituted
  value points at the expression; a substituted value never fills a number or
  boolean, and an expression in a key, `apiVersion`, or `kind` is refused.
  `RuntimeConfigError` carries `file()` and `diagnostics()`, and its `Display`
  renders every diagnostic as `error[code] file:line:col /pointer`, then the
  message and `next:` with the fix. The text of a diagnostic is no longer the
  `serde` decoder's. `reject_environment_expressions_in_authored_yaml`
  reads authored files with the same reader, so it also refuses YAML outside
  the shared subset.
- BREAKING: `registry-platform-config` removes the second, legacy code system
  from `RuntimeConfigError`. `RuntimeConfigErrorKind`, `kind()`, `code()`,
  `field()`, and `message()` are gone, with the `runtime_config.*` and
  `authored_config.*` codes they reported. Match on a diagnostic's `code`
  instead: `deciding_diagnostic()` is the error a consumer words the refusal
  from, `diagnostics()` lists them all, and `Display` renders them. The code
  of a refusal for a file that cannot be read is `UNAVAILABLE_CODE`
  (`platform.runtime-config.unavailable`). The dotted field becomes the
  diagnostic's JSON pointer `path`; a missing `apiVersion` or `kind` is
  reported at the root, where the reader reports it.
- BREAKING: `registry-platform-config` `RuntimeConfigLoader` refuses a
  `${VAR}` value that holds a control character other than tab, line feed, or
  carriage return, with `config.substitution` naming only the variable, as the
  reader refuses the same character written in the file. Migration: remove
  the control character from the variable.
- BREAKING: `registry-platform-yaml` refuses a mapping key that holds a control
  character other than tab, line feed, or carriage return with
  `yaml.control-character`, at the key's position and at the enclosing mapping's
  pointer, so the diagnostic never repeats the key. Migration: remove the
  control character from the key.
- BREAKING: `registry-platform-yaml` `Url` refuses a backslash, whitespace,
  or control character anywhere with `config.invalid-value`. The schema
  pattern now excludes raw backslashes as well as whitespace and control
  characters. The Evidence bundle receives the same narrow URL pattern and
  description correction before v0.40.0, without changing other frozen
  schema members. The reader also refuses a host the URL parser rewrites, including Unicode and
  percent-encoded host text. ASCII DNS case
  differences, punycode, and IPv6 spellings remain allowed. Issuers are still
  compared as written. Shared `OidcIssuerConfig.issuer` and `JwksSource::Uri.uri`
  now use `Url`, matching their schemas; Rust struct-literal callers construct
  them with `registry_platform_yaml::Url::new`. Existing HTTPS and loopback
  policy checks still apply. Migration: remove forbidden characters, use
  punycode for an internationalized host and a canonical IPv4 address, and
  write a space or backslash inside a path or query as `%20` or `%5C`.
- `registry-platform-yaml` `Debug` output for a node shows its kind and
  position and no scalar value, and an entry's key is redacted, where integers,
  floats, booleans, and keys printed.
- `registry-platform-config` decides a refusal by `config.unknown-key` ahead
  of any other value problem, so a typo of a required key names the typo, not
  the missing member.
- `registry-platform-httputil` adds the bounded same-key resend the BReg,
  Casework, Messaging, and Scheduling clients share:
  `client::retry_keyed_mutation`,
  `DEFAULT_MUTATION_RETRIES` and `MAXIMUM_MUTATION_RETRIES` (both 2),
  `MAXIMUM_MUTATION_RETRY_AFTER_SECONDS` (5), the `KeyedMutationAttempt`
  outcome, `RetryAfter`, which reads one delta-seconds `Retry-After` field,
  and `classify_keyed_attempt`, the one rule that resends an unknown outcome
  on a 5xx answer and never after a 4xx status line. Waits are 250 ms, then
  500 ms, or a longer `Retry-After` of at most 5 seconds; a longer or unusable
  `Retry-After` ends the retries, and a count above the maximum is clamped.
- `registry-platform-httputil` `client::send_failure_kind` reports a connect
  timeout as `TransportKind::Connect`, where it reported `Timeout`, because no
  request was sent on a connection that was never established. The BReg,
  Casework, Messaging, and Scheduling clients therefore treat a connect
  timeout as a known failure and never resend it; Casework's
  `mutation_class` reports it as `Deterministic`. The review, Discovery, and
  Evidence clients and the token exchanges change only the reported kind,
  from `timeout` to `connect`; the review client still classifies the
  failure as ambiguous.
- BREAKING: `registry-thunderid-tooling` reads the task connection file that
  `evidencectl dev grant`, `bregctl dev grant`, and `caseworkctl dev grant`
  share through `registry-platform-yaml`. The file opens with
  `apiVersion: id.registrystack.org/formats/platform/task-connection/v1alpha1`
  and `kind: PlatformTaskConnection` in place of `version: 1`; each client
  names its key as `assertionKeyRef: secret:file/<name>` or
  `secret:env/NAME`, resolved through a top-level `secretProviders` block,
  in place of `assertionKeyFile`. The file may be readable by others but not
  writable by group or others. A refusal reports every finding with a
  `platform.task-connection.*` or reader code and repeats no value; an
  unopenable file makes `evidencectl dev grant` exit 3. Migration: replace
  `version: 1` with the envelope, and move each `assertionKeyFile` to
  `secretProviders.file.root` plus `assertionKeyRef: secret:file/<name>`.
  Its JSON Schema is `products/platform/schemas/task-connection.schema.json`.
- BREAKING: the ThunderID development session state file, `session.json`,
  opens with `apiVersion` and `kind: PlatformThunderidSession` and uses
  camelCase members; the unused `schema_applied` member is gone. A file
  written by an earlier release is refused. Migration: stop the development
  session, delete the directory that holds `session.json`, and start it
  again.
  Migration steps and the diagnostic code table for both files:
  [`release/notes/config-conventions/platform.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/platform.md).
- `evidencectl dev check <file>` checks a task connection file or a session
  state file offline, without resolving a secret reference, and exits 0, 1,
  or 3 under the shared check contract; `--format json` reports the
  diagnostics.
- BREAKING: remove shared primitives whose only consumer was Registry Relay,
  retired in v0.39.0. Removed from `registry-platform-sqlite`:
  `execute_before`. Removed from `registry-platform-httpsec`:
  `ProblemDefinition`, `ProblemDocument::matches`, and
  `ProblemDocument::definition_index`. Removed from `registry-platform-oidc`:
  `registry_relay_access_profile` and `with_related_token_typ`. Removed from
  `registry-platform-audit`: `AUDIT_PATH_SEGMENT_PATTERN`.
- BREAKING: `registry-platform-httputil` drops the destination helpers and
  decoders only Relay used. Removed: the closed JSON decoder
  (`ClosedJsonDecoder`, `ClosedJsonSchema`, `ClosedJsonField`,
  `ClosedJsonRecordRoot`, `ClosedJsonScalarProjection`,
  `ClosedJsonPresenceProjection`, `ClosedJsonOutcome`, their errors, the
  `MAX_CLOSED_JSON_*` bounds other than `MAX_CLOSED_JSON_ENCODED_BODY_BYTES`,
  and the `ProjectedJsonRecord`, `ProjectedJsonField`, and
  `ProjectedJsonScalar` results); the script text and fixture decoders
  (`ScriptTextResponse`, `decode_script_text`, `decode_script_fixture_text`,
  `decode_script_fixture_json`, and `ScriptResponseDecodeError::InvalidText`);
  the no-expiry OAuth token decoder (`NoExpiryOAuthTokenDecoder`,
  `FreshBearerToken`, and their errors); the read-only script destination
  (`DataDestinationRequestTemplate::new_script` and
  `validate_script_destination_path_rule`); the single path segment
  templates (`new_with_path_segment`, `render_with_path_segment`,
  `render_zeroizing_with_path_segment`, `MAX_DESTINATION_PATH_SEGMENT_BYTES`,
  and `DestinationRequestError::InvalidPathSegment`); the request effect
  values (`noncredential_effect_value`, `effect_value_without_api_key_header`,
  `effect_value_without_api_key_query`, and
  `credential_exchange_effect_value`); `canonicalize_same_origin_target` and
  `DestinationTargetCanonicalizationError`; `require_json_content_type`; and
  the `validate_for_immediate_fetch` alias, replaced by
  `validate_dns_pinned_for_immediate_fetch`. The crate no longer depends on
  `time`.
- BREAKING: remove public items no Registry Stack crate uses. Removed from
  `registry-platform-activation`: `Layout::migrations_relation` and
  `SchemaState::unknown_version`.
- BREAKING: `registry-platform-audit` drops its environment-variable key
  loaders and unused helpers. Removed: `AuditProfile::production_from_env`,
  `AuditKeyHasher::from_env_derived`, `QueryRedactor::with_hasher`,
  `AuditSegments::sealed_path`, and `AuditSegments::sequence_of`. Load the
  master secret through `AuditProfile::production_from_secret_bytes` instead.
- BREAKING: `registry-platform-crypto` drops unused helpers. Removed:
  `validate_did_web_https_issuer_binding` with the
  `DidError::InvalidIssuerUrl`, `DidError::IssuerMustUseHttps`, and
  `DidError::IssuerHostMismatch` variants, `pairwise_subject_ref_hash`,
  `hmac_sha1`, and `HMAC_SHA1_TAG_BYTES`. `verify_hmac_sha1` stays. The crate
  no longer depends on `subtle`.
- BREAKING: remove `CapturedSnapshot::verify_unchanged` from
  `registry-platform-sqlite`; `verify_unchanged_before` is the one snapshot
  verification and always takes a deadline.
- BREAKING: `registry-platform-hooks` drops the unused whole-document parser.
  Removed: `HooksDocument` (with `from_strict_json` and `validate`),
  `HookDeclarationError`, and `EnvelopeLimits::max_envelope_bytes`. Products
  parse `HookDeclaration` values within their own configuration and check them
  with `validate_hooks`. The crate no longer depends on `serde_path_to_error`.
- BREAKING: remove the standalone header helpers from
  `registry-platform-httpsec`: `hsts_header`, `apply_hsts`,
  `CrossOriginIsolation`, and `apply_cross_origin_isolation`.
  `SecurityHeadersLayer` still sets HSTS.
- BREAKING: `registry-platform-httputil` drops unused public items. Removed:
  the proxy header filters (`ProxyHeaderPolicy`,
  `filter_proxy_request_headers`, and `filter_proxy_response_headers`);
  `ValidatedFetchUrl::resolved_ips`, `resolved_addrs`, `validated_at`,
  `immediate_post`, `immediate_post_with_timeout`, and `immediate_request`;
  `ServiceBaseUrl::into_url`; the service-hop data destination
  (`ServiceHopDataDestinationPolicy` and `MAX_SERVICE_HOP_OPERATION_TIMEOUT`);
  `DESTINATION_IANA_REGISTRY_SNAPSHOT`; `DestinationMethod::is_side_effecting`;
  `MAX_DESTINATION_RESPONSE_HEADERS` and
  `MAX_DESTINATION_RESPONSE_HEADER_BYTES`, which duplicated
  `MAXIMUM_RESPONSE_HEADER_FIELDS` and `MAXIMUM_RESPONSE_HEADER_BYTES`;
  `BoundedDestinationResponse::require_exact_json_content_type` and
  `DestinationResponseMediaTypeError`; the test-support
  `BoundedDestinationBody::from_test_bytes`; and the type aliases
  `CredentialDestinationRequest`, `DataDestinationResponse`,
  `CredentialDestinationResponse`, `EventDestinationResponse`, and
  `EventDestinationBody`.
- BREAKING: remove `TokenVerifierConfig::with_scope_map`,
  `TokenVerifierConfig::with_userinfo_requires_exp`, and
  `fetch_userinfo_jwt_with_policy` from `registry-platform-oidc`; the
  `scope_map` and `userinfo_requires_exp` fields stay public. The crate no
  longer depends on `registry-platform-crypto`.
- BREAKING: `registry-platform-testing` drops unused fixtures. Removed:
  `MockIdp::mint_token_without_typ`, `sign_ed25519_compact_jwt_with_provider`,
  `jwks_from_signing_provider`, `fixtures::ed25519_signer`,
  `MockHttpUpstream::assert_max_request_bytes` with its request-size tracking,
  `MockExpectation::respond_body`, and `TestClient::service_subject`.

## v0.39.0 - 2026-10-06

- `registry-platform-hooks` lets a product's `DeliverySeams` note each worker
  iteration that completed without failure, idle or not, through the defaulted
  `iteration_succeeded` method, so the product can report how recently its
  delivery worker made progress. The default notes nothing.
- BREAKING: `registry-platform-hooks` `delivery_schema::install` no longer
  upgrades delivery tables created by builds older than v0.38.0. It no longer
  backfills `payload_expires_at`, `handler_kind`, `data_schema`, or the
  proposal columns, no longer replaces the legacy answer constraint, and no
  longer refuses pre-Version 1 webhook history. It still adds the dead-letter
  reason column and its constraint to a delivery-state table created without
  them. A product that installs once on an empty schema, as Registry
  Scheduling does, is not affected.

## v0.38.0 - 2026-10-01

- Add `registry-platform-activation`, the shared PostgreSQL activation ledger,
  database identity, and runtime privilege checks used by Casework, Scheduling,
  and Messaging. Products keep ownership of transactions, migrations, audit,
  and package-specific activation hooks (#1731).
- `registry-platform-httputil` refuses `localhost` and every `*.localhost`
  name for a `productionHttps` or `privateServiceHttp` data destination when
  the binding is constructed, whatever private ranges are allowed. Local
  receivers require `loopbackDevelopmentHttp`.
- `registry-platform-hooks` records a closed, value-free dead-letter reason
  when the installed schema has the column, lists work captured under a
  superseded binding, and can discard pending work, a dead letter, or an
  expired lease under its exact generation without rebinding or sending it.
- `registry-platform-sdjwt` closes the inline proof key member set to `kty`,
  `crv`, `x`, `y`, `alg`, `kid`, and `use`, with `use` only as `sig`.

## v0.37.0 - 2026-09-29

- Add `registry-platform-ratelimit`, a shared crate with two in-memory
  keyed limiters, `TokenBucketLimiter` and `FixedWindowCounter`, each capped
  at a fixed number of tracked keys. Evidence uses it for its request budget
  and failed-selector counter with no change in behavior: the same refill,
  key cap, pruning, and refusals. A cost above the burst is refused as
  `CostExceedsBurst` before any bucket is touched.
- Add `registry-platform-dispatch`, the shared at-least-once dispatch core:
  the idempotency-key recipe, the policy frozen with each job, and, behind
  the `postgres` feature, a fenced PostgreSQL lease machine with claim,
  lease-expiry recovery, retry, dead letter, expiry, replay, cancellation,
  and an opt-in quarantine. The product owns the job table, the audit around
  every transition, and the send. The `registry-platform-hooks` notification
  delivery worker runs its lease state machine on it.
- `registry-platform-crypto` gains a `mac` module with HMAC-SHA256 and, for
  verifying schemes a provider already signs that way, HMAC-SHA1 tags, each
  verified in constant time, and `constant_time_eq` for shared secrets such
  as URL tokens. A `MacMismatch` refusal carries no tag, key, or message.
- `registry-platform-httputil` gains a side-effecting send class for data
  destinations, compiled only by
  `DataDestinationRequestTemplate::new_script_send`: a POST with a JSON or
  form body, or a GET whose content travels in the query string only behind
  a `QueryStringContentAcknowledgement`. It also gains a typed AWS SigV4
  path for bounded JSON 1.0 sends, `ProductionAddressPolicy` for a product
  that opens its own non-HTTP connection, and
  `DestinationSendError::delivery_certainty`, which reports a failed send as
  `NotSent` before the connection is established and `MaybeSent` after.
- `ExchangeAuthorization::upstream` sends an optional actor token with an
  RFC 8693 exchange.
- `PrivateKeyJwt::redeem_authorization_code` redeems an authorization code
  with PKCE and the configured resource, and returns any ID token
  unverified.
- `CspBuilder::deny_by_default` starts a policy from `default-src 'none'`,
  and `with_form_action` and `with_style_src` add directives to it.
- `AuthorizationAuditEvent::without_purpose` builds an allowed or denied
  event for a product that records no purpose.
- The `test-authorization-server` feature of `registry-platform-testing`
  adds a local authorization server for authorization code, client
  credentials, and token exchange tests.

## v0.36.0 - 2026-09-29

- Recover a torn final line at open instead of refusing to start: the file
  writer copies the bytes after the last complete line to the owner-only side
  file `<path>.torn`, syncs it, truncates the active file to its last complete
  line, and logs the side file's path and byte count, never the bytes. An
  existing side file holding other bytes is never overwritten and refuses open.
  `check_writable` accepts what open would recover.
- Refuse a `FileDestination` whose file name ends in a companion suffix
  another stream at the shorter name owns (`.lock`, `.seq`, `.seq.tmp`,
  `.torn`, or a sealed-segment `.<8 digits>`), with
  `AuditDestinationError::PathNamesReservedCompanion` naming the collision.
- Add `AuditSegments` and `SealedSegment`, a read-only view of a stream's
  companion names, sealed segments oldest first, and next sequence, for
  inspection tooling.

## v0.35.0 - 2026-09-28

- Add `AuditWriter::begin`, which appends a `request` entry and returns an
  `AuditRequest` that owes its `response`. A response the handle writes, or
  one appended under the same schema and correlation, answers it; a handle
  dropped unanswered, by an early return, a panic, or a canceled future,
  writes the product's `unfinished` record as the response, so a request
  entry stays unpaired only when the process stops while a write is in
  flight, or when the writer has already stopped after a failed write: the
  response a dropped handle owes is then logged and discarded while the
  process keeps running, as is a response the stopped writer refuses. A file
  destination flushes that line on the runtime, or when the last reference
  to the writer is dropped at shutdown.

- Refuse an audit file name longer than 246 bytes, including a process
  role's sibling name, so the writer's rotated and lock files fit a 255-byte
  file-name limit instead of stopping the writer at its first rotation.
- Refuse to reopen an audit file ending in an incomplete JSONL entry, preserving
  its bytes for operator archival before starting a fresh stream.
- Keep queued stream appends stopped after an earlier write fails, and finish
  accepted file writes when their request task is canceled. Group commits retain
  every waiting entry and update the pinned file state before accepting later
  writes.

- Add `AuditWriter`, the one audit writer every product uses. It appends a
  plain JSON envelope (`schema`, `eventId`, `time`, `phase`, `correlation`,
  `record`) to an owner-only file with fsync and group commit, size rotation,
  and age-based retention, or writes one flushed line to stdout. A failed write
  stops the writer until restart so the caller fails closed. The file
  destination refuses a second writer on the same path and a directory that is
  group- or world-writable.
- BREAKING: remove the audit hash chain. Tamper evidence is now a deployment
  concern: ship the audit stream to append-only storage. Removed from
  `registry-platform-audit`: `ChainState`, `AuditChainHasher`,
  `AuditChainProfile`, `AuditProfile::chain_hasher`,
  `AuditProfile::bootstrap_or_start_empty`, `AuditEnvelope`, `AuditSink`,
  `JsonlFileSink`, `JsonlStdoutSink`, `SyslogSink`, `DurableSegmentedJsonlSink`,
  `DurableSegmentedAuditLog`, `SegmentedAuditSummary`,
  `verify_segmented_audit_chain`, `visit_stopped_segmented_audit_chain`,
  `segmented_audit_paths`, `verify_chain`, `verify_jsonl_lines`,
  `verify_jsonl_lines_with_hasher`, `quarantine_and_recover_chain`,
  `ChainRecoveryOutcome`, `CHAIN_BREAK_EVENT`, `ChainBreakRecord`,
  `OptionalHashHex`, `ChainVerification`, `ChainVerificationError`, and the
  `AuditError` variants `InvalidHashHex`, `NonTailableSink`, `HashMismatch`,
  `ChainVerification`, `ChainForkDetected`, and `SegmentMissing`. Removed from
  `registry-platform-testing`: `assert_chain_integrity` and
  `ChainAssertionError`. Keyed audit references from `AuditProfile` and
  `AuditKeyHasher` are unchanged byte for byte.

- BREAKING: `OidcIssuerConfig::check` refuses an issuer carrying a query
  component, as it already refused credentials and a fragment. The refusal
  names the field and does not repeat the configured value.
- BREAKING: `TransitSigner::initialize` returns `TransitInitializationError`,
  which names the fault it met: an unreachable socket, a refused metadata read,
  a provider server error on that read, a malformed response, unsafe custody,
  a key version above `latest_version`, a key version below
  `min_encryption_version`, a public key mismatch, or a failed self-test. The
  causes carry no path, provider response, or key material.
- Add `ValidatedFetchUrl::immediate_get_with_additional_roots` and
  `JwksFetcher::new_trusting_additional_roots`, so a key set served under a
  private certificate authority is fetched with that authority trusted beside
  the system roots for that connection alone, without a process-wide trust
  store change.

- Add the shared runtime configuration loader: a bounded, strict YAML reader
  for `runtime.yaml` that refuses symbolic links, removed keys, and a wrong
  envelope, then substitutes `${VAR}`, `${VAR:-default}`, and
  `${VAR:?message}` inside string values after parsing. Substitution is
  refused inside `*Ref` fields, under `secretProviders`, and in authored
  package files; the authored-file check refuses text it cannot read. No
  refusal repeats a configured value: a `:?` message, an invalid variable
  name, and a refused enum variant are all withheld.
- Add the shared configuration blocks (`secretProviders`, `database`,
  `jwksSource`, `package`, `listener`) and their canonical JSON Schema under
  `products/platform/generated/`. The blocks also serialize back to the form
  they were read from, so a runtime that renders its configuration keeps the
  same key names.
- Add `registry_platform_config::package`, the one package format every
  runtime serves. A package directory holds `SHA256SUMS`, one `sha256sum`
  line per file sorted by path, and an optional one-line `REVISION` that is
  listed and hashed like any other file. The package digest is the `sha256:`
  label of the `SHA256SUMS` bytes. `write_package` and `write_sum_file` write
  a package, `plan_package` reports its digest without writing, and
  `verify_package` recomputes every digest and refuses a changed, missing, or
  extra file by name, a symbolic link, a special file, or a package over its
  `PackageLimits`. `PackageConfig::verify_package` also compares the digest
  with `package.expectedDigest` when it is set, with the same expected and
  found message in every runtime.
- Add the runtime configuration conformance gate,
  `products/platform/scripts/check-config-conformance.py`, run in root CI. It
  fails when a runtime's generated schema re-declares a shared block, when a
  runtime without a generated schema stops holding a shared block type in its
  runtime struct, when a hand-written schema copy of a shared block widens it,
  when no non-test code reads `runtime.yaml` through the shared loader, when a
  runtime still expands its configuration outside the shared loader, when the
  tests proving `*Ref` fields and authored files refuse `${VAR}` go missing, or
  when the committed canonical schema differs from its generator.
- Add the shared `audit.hashKeyRef` and `authentication.oidc` blocks
  (`AuditKeyConfig` and `OidcIssuerConfig`). The OIDC block holds the exact
  issuer URL, one bounded audience, and the `jwksSource`; a product embeds it
  beside its own token rules. `SecretReference` now reads and writes as its
  reference text, so a configuration struct can hold one directly.
- Add the shared `authentication.oidc` client block (`OidcClientsConfig`):
  `allowedClients` and the bounded `assertionIssuers` map, at most 64 clients
  of at most 128 bytes, each with at most 16 distinct issuers of at most 512
  bytes. Add `registry_platform_oidc::parse_static_jwks`, which refuses a
  static key set that is empty, holds a symmetric key, or leaves a key without
  a unique `kid`.
- Add `REMOVED_OIDC_JWKS_URI`, the removed `authentication.oidc.jwksUri` key
  with its `jwksSource` replacement, and, behind the `schema` feature,
  `schema::jwks_document_provider_requirements`, the root `allOf` rule that a
  static `jwksSource.documentRef` enables the secret provider it names.
- Add Ed25519 and ES256 private key generation beside ES384, with RFC 7638
  thumbprint tests for RSA, EC, and OKP keys.
- BREAKING: remove `reject_deprecated_config_fields`; runtimes declare removed
  keys on the loader instead.
- BREAKING: `JwksSource::Discovery` is an empty struct variant, so a `uri` or
  a `documentRef` written beside `kind: discovery` is refused.
- BREAKING: `expand_config_env_vars` no longer repeats a `${VAR:?message}`
  message or an invalid variable name in its refusal.
- BREAKING: remove `expand_config_env_vars`, `expand_config_env_vars_with`, and
  `ConfigEnvExpansionError`. Every runtime reads `runtime.yaml` through
  `RuntimeConfigLoader`, which substitutes `${VAR}` inside parsed string values.

## v0.34.0 - 2026-09-25

- The shared platform crates have no user-visible changes in this release.

## v0.33.0 - 2026-09-22

- Read a token response that states an empty `scope` as granting no scope
  instead of refusing it as malformed. Keycloak states `"scope": ""` for a
  grant whose client scopes are all kept out of the token scope; a
  private-key-JWT provider that requested no scope now uses that credential,
  and one that requested scopes refuses it as narrowed.
- Add the shared hook declaration, signed delivery envelope, retained delivery
  worker, and product apply seam used by BReg and Casework.
- Add the feature-gated Rhai and WebAssembly execution adapters used by BReg
  action handlers. The WebAssembly feature remains non-default in the shared
  platform crate and is enabled by BReg's default feature set.

## v0.32.0 - 2026-09-15

- Add `registry_assertion_issuer`, derived by the exchange issuer from the
  verified subject-token issuer and reserved against configurable claim names
  and signer-declared attributes alike. A resource server may declare the
  assertion authorities each client is allowed to present, and refuses a token
  naming any other. An unconfigured server applies no rule, and a token that
  was not obtained by token exchange carries no such claim and is unaffected.
- Add the shared RFC 8693 exchange authorization used by the service clients to
  obtain tokens bound to one verified person or one approved task grant.
- Update `rustls` to 0.23.45 for RUSTSEC-2026-0285.

## v0.31.0 - 2026-09-13

- Add the closed contextual task-grant claim contract used by Casework,
  ThunderID, Evidence, and Base Registry Engine, including bounded clients,
  resources, purposes, subjects, permissions, approval, and expiry.
- BREAKING: remove `registry_grant_authority`. The exchange issuer derives
  `registry_grant_source_issuer` from the verified subject-token issuer instead
  of trusting a signer-chosen authority label or assertion-supplied source.

## v0.30.0 - 2026-09-12

- OIDC access-token type matching treats `at+jwt` and
  `application/at+jwt` as equivalent RFC 9068 spellings when either is the
  configured type. Other token types remain refused.

## v0.29.0 - 2026-09-10

- The shared platform crates have no user-visible changes in this release.

## v0.28.0 - 2026-09-09

- The shared platform crates have no user-visible changes in this release.

## v0.27.0 - 2026-09-07

- Runtime dependency checks can require an explicitly configured audit root.
- OIDC permission parsing rejects malformed present scope claims instead of
  ignoring malformed values. A present claim must be a string or an array of
  strings; a missing claim remains allowed and supplies no permissions.

## v0.26.1 - 2026-09-04

- The shared platform crates have no user-visible changes in this release.

## v0.26.0 - 2026-09-03

- `registry-platform-config` exposes a parsed `SecretReference` for the exact
  `secret:env/NAME` and `secret:file/name` grammars. Its debug form redacts the
  reference name, and callers may resolve an already parsed reference without
  interpreting it again.
- `registry-platform-httputil` adds a closed event-delivery destination and
  request shape for bounded canonical-JSON CloudEvents HTTP posts. The shared
  boundary fixes the path, header names, body and request limits, forbids an
  authorization slot, and keeps redirects disabled for Base Registry Engine
  webhook delivery.

## v0.25.0 - 2026-08-22

- No separately versioned Registry Platform API changes.

## v0.24.0 - 2026-08-21

- No separately versioned Registry Platform API changes.

## v0.23.0 - 2026-08-20

- No separately versioned Registry Platform API changes. The shared
  outbound HTTP utilities gained crate-private DNS-pinned credential
  clients used by the platform's own OAuth client authentication.

## v0.22.0 - 2026-08-14

- Shared file-secret validation accepts owner-only mode `0400` for read-only
  mounts and mode `0600` for read-write files. It continues to reject linked,
  non-regular, executable, group-readable, and world-readable secret files.
- No separately versioned Registry Platform API changes.

## v0.21.0 - 2026-08-13

- No separately versioned Registry Platform API changes. This release adds
  official Evidence Gateway and Registry Mint runtime image distribution.

## v0.20.1 - 2026-08-12

- No separately versioned Registry Platform API changes. This patch release
  carries the Evidence source-outcome contract needed for governed Relay V2
  unresolved consultations.

## v0.20.0 - 2026-08-12

- Shared HTTP utilities now separate client and server boundaries. Evidence,
  Relay, and Registry Mint reuse the bounded outbound HTTP, private-key-JWT,
  token, destination, and transport checks without importing a retired product
  configuration model.
- Removed unused Relay V1 configuration, audit, operations, and policy
  primitives from the current workspace. Current products keep the smaller
  shared authentication, cryptography, HTTP, SD-JWT, SQLite, and testing
  foundations they exercise.

## v0.19.0 - 2026-08-11

- The shared SQLite boundary now applies one end-to-end deadline to admission,
  statement execution, and snapshot verification. Readiness checks coalesce
  concurrent probes and keep schema and digest work within the same bound.
- Exact-tag builds add the `relay` and `relayctl` release identities. Source
  and development builds continue to report the `-dev` suffix.

## v0.18.0 - 2026-08-09

- Executables report a development version, such as `0.18.0-dev`, unless they
  were produced by the release build. `registry-relay`, `registryctl`,
  `evidence`, `evidencectl`, `mint`, and `evidence-oid4vci` all take their
  `--version` text from the new `registry-platform-buildinfo` primitive.
  Released binaries and the published Relay image still report the bare
  released version.
- The shared SD-JWT verifier validates RFC 9901 key-binding JWTs and the closed
  OID4VCI proof-JWT profile used by the Evidence wallet-delivery adapter.

## v0.17.0 - 2026-08-07

- Registry Platform carries the shared audit, HTTP security, OpenID Connect,
  cryptographic, and operations primitives used by Registry Relay and
  Evidence. There is no separately versioned Registry Platform API release.

## v0.16.3 - 2026-08-01

- No user-visible Registry Platform changes. The v0.16.2 workflow stopped at
  an unpublished draft before public image promotion. Install v0.16.3.

## v0.16.2 - 2026-08-01

- No user-visible Registry Platform changes. This release fixes forward from
  the v0.16.1 tag workflow, which stopped after creating an unpublished empty
  draft. Install v0.16.2; no final v0.16.1 images, assets, or documentation
  were published.

## v0.16.1 - 2026-08-01

- No user-visible Registry Platform changes. This release fixes forward from
  the v0.16.0 tag workflow, which failed before any job or public write.
  Install v0.16.1; no final v0.16.0 images, assets, or documentation were
  published.

## v0.16.0 - 2026-08-01

- No separately versioned Registry Platform API changes. This release carries
  the shared security, configuration, audit, and issuance primitives used by
  Registryctl, Relay, and Notary v0.16.0.

## v0.15.2 - 2026-07-28

- No user-visible Registry Platform changes. This release fixes forward from
  the incomplete v0.15.1 publication.

## v0.15.1 - 2026-07-28

- No user-visible Registry Platform changes. This release fixes forward from
  the failed v0.15.0 publication workflow.

## v0.15.0 - 2026-07-28

- No separately versioned Registry Platform API changes. This release carries
  the shared configuration, diagnostic, and operations primitives exercised by
  the Registryctl, Relay, and Notary onboarding and release gates.

## v0.13.0 - 2026-07-25

- BREAKING: `registry-platform-ops` replaces deployment-waiver `reason` with
  required `reference` plus optional omitted `summary` in the shared posture
  contract. It now owns the common 128-byte reference and 256-character summary
  validation authority used by Relay and Notary. The default posture allowlist
  continues to exclude all waiver metadata. Relay, Notary, and posture schemas
  now share the portable structural reference and summary constraints;
  contextual credential and private-key marker checks remain in the shared
  semantic validator.

## v0.12.2 - 2026-07-20

- No user-visible Registry Platform changes. This release fixes forward from
  the incomplete v0.12.1 publication.

## v0.12.1 - 2026-07-20

- No user-visible Registry Platform changes. This release fixes forward from
  the incomplete v0.12.0 publication.

## v0.12.0 - 2026-07-19

### Added

- `registry-platform-ops` now carries the restricted per-resource Relay
  refresh-health posture contract and a matching reference fixture.
- `CredentialFingerprintProvider`, `KeyProviderKind`, and `KeyStatus` expose
  declaration-ordered `ALL` rosters so config-schema generation consumes the
  same closed labels as runtime parsing and diagnostics.

## v0.11.0 - 2026-07-18

- BREAKING: shared configuration `${VAR}` expansion now rejects environment
  variables that are unset or empty. `${VAR:-fallback}` uses its fallback for
  either state, `${VAR:-}` explicitly expands to empty, and `${VAR:?message}`
  reports its message for either state. Whitespace-only values remain non-empty.

## v0.10.0 - 2026-07-17

### Added

- `registry-platform-canonical-json` is the single shared RFC 8785 JSON
  Canonicalization Scheme implementation for Registry Stack hashes,
  signatures, JWK thumbprints, manifests, policies, and generated artifacts.
- `registry-platform-httputil` now provides the fixed-destination transport,
  closed JSON response decoding, signed DCI verification, bounded OAuth
  client-credentials flow, and typed Relay client primitives used by governed
  consultations.
- `registry-platform-audit` now provides typed durable-operation and governed
  pseudonym-keyring contracts for product-owned PostgreSQL state planes.

### Changed

- BREAKING: `registry-platform-ops` Notary posture now reports the global
  `notary.state` backend and uses `postgresql`, `in_memory`, and `state`
  vocabulary. The retired per-domain Redis replay and credential-status
  values are removed from the schema, examples, redaction fixtures, and
  allowlist.
- `registry-platform-cache` and `registry-platform-replay` retain only bounded
  in-memory implementations for focused tests and explicit single-process
  local development. Product runtimes own typed durable correctness state.

### Security

- Raw signed, hashed, or structurally interpreted JSON now uses the shared
  strict parser. Duplicate object members and integer tokens that are not
  exactly representable as IEEE 754 binary64 are rejected before
  interpretation instead of being silently overwritten or rounded.
- Public JWK and `did:jwk` parsing is bounded to 64 KiB, rejects duplicate
  members, and rejects symmetric or asymmetric private members. Non-secret
  extension metadata remains accepted, so implementers do not need to strip
  ordinary provider metadata from public keys.

## v0.9.0 - 2026-07-10

### Added

- Registry Config Bundle v1 is the shared offline configuration contract for
  Relay and Notary. The CLI `config apply-bundle` command and live HTTP apply
  surfaces are removed. First use `registryctl bundle verify` for stateless
  signature and binding verification, then place the signed bundle on the
  node. For a genuinely absent, version-specific antirollback state path,
  start the product server with `--initialize-state`; that boot verifies the
  bundle and initializes state. The product's read-only
  `config verify-bundle` command remains, but it requires accepted state to
  exist, so use it only for later candidate validation and restarts. Replace
  retired TUF-era fields inside `config_trust` with the
  current Config Bundle v1 trust fields because strict parsing rejects the old
  schema. Acceptance uses the durable
  `config_trust.antirollback_state_path`. Missing state fails closed except
  during that intentional first boot; a lower sequence or a different bundle
  at the accepted sequence is rejected as non-monotonic.
- `registry-platform-audit`: `JsonlFileSink::with_rotation_single_writer`, a
  constructor that takes a process-lifetime advisory lock on `<path>.lock`
  (refusing to start if another process holds it) and verifies the on-disk
  tail before each append, failing with `ChainForkDetected` instead of
  extending a diverged chain. Registry Relay and Registry Notary file sinks
  use it; `new` and `with_rotation` are unchanged.
- `registry-platform-audit`: `quarantine_and_recover_chain`, the offline
  recovery primitive behind `registry-relay audit quarantine` (#196). It
  archives the corrupt file set to `<name>.corrupt-<ts>`, starts a fresh
  chain whose first record is a hash-linked `audit.chain.break` event chained
  onto the last verifiable tail (torn trailing lines from an unclean stop are
  treated as a break, not an abort), and leaves off-host shipping as the
  completeness guarantee. Recovery also quarantines a legacy
  `<active-path>.anchor.json` sidecar left behind by pre-removal releases,
  renaming it with the same `.corrupt-<timestamp>` suffix as the quarantined
  data files.
- `registry-platform-ops`: `AuditSinkKind` and `audit_shipping_target(sink,
  offhost_shipping_declared)`, a shared classifier that maps a sink kind and
  the `deployment.evidence.audit_offhost_shipping` attestation onto the
  posture/doctor shipping-state fields (`shipping_target_configured`,
  `shipping_target`), so Registry Relay and Registry Notary cannot drift on
  the classification.
- `registry-platform-ops`: `registry.audit.ack_cursor.v1`, the JSON Schema
  contract for the local state file written by whatever ships audit events
  off-host (`acked_at`, `last_acked_hash`, optional `writer`), plus
  `evaluate_ack_health(cursor_path, now, max_age)`, a shared helper that reads
  the cursor and classifies it as `stale`, `missing`, `invalid`, or
  `unverified`; a fresh cursor becomes `ok` only after
  `AckObservation::bind_to_audit_tail` confirms that `last_acked_hash` equals
  the runtime's current keyed audit-chain tail. The default freshness window is
  `DEFAULT_AUDIT_ACK_MAX_AGE` (900s); a cursor whose `acked_at` is more than
  300s ahead of `now` is treated as `invalid` rather than perpetually fresh.
  An unreadable file, malformed JSON, a contract violation, or a
  non-RFC 3339 `acked_at` all fail closed to `invalid` with a `detail` message,
  never silently to `ok`. Reads are capped at 16 KiB and reject non-regular
  files and symlinks, which prevents FIFO reads and allocation from an unbounded
  file. Relay and Notary add a 500 ms bounded worker around this synchronous
  helper in public runtime handlers. Tail equality proves the trusted shipper's
  claimed watermark belongs to the live chain and that the local backlog is
  zero. Because the cursor is unsigned local state, it is still not
  cryptographic proof of remote receipt.

### Changed

- Operators must back up antirollback state before an upgrade and keep
  release-specific bundle and state restore sets. A rollback restores the
  antirollback state belonging to that release. Deleting or reinitializing
  state to force an older bundle to load breaks the antirollback guarantee and
  is not a supported recovery procedure.
- Parked `registry-platform-sts` outside the active workspace until Assisted
  Access or delegation-profile work promotes a release-surface consumer (#298).
  The source remains in git, but the crate is no longer built as part of
  workspace CI or listed as a load-bearing platform crate. Its standalone fuzz
  target and Lab commons-check caller are parked with it, and NP-23 denial-audit
  parity is deferred until a named consumer reactivates the crate (#246; revisit
  tracked by #298).
- `registry-platform-audit`'s `JsonlFileSink::new` default rotation retention
  is raised from 5 files to 50 files (~500 MiB at the 10 MiB default file
  size), so the crate default no longer silently discards audit history after
  ~50 MiB. Consumers that pass explicit rotation settings via
  `JsonlFileSink::with_rotation` (Registry Relay and Registry Notary both
  configure 100 MB x 14 files) are unaffected. The safer default remains for
  future standalone consumers when a release-surface consumer is promoted.
- `registry-platform-audit` chain verification now treats the first retained
  record's `prev_hash` as the retained-set boundary. **Removed the local
  trusted-anchor verification API**: `ChainVerificationAnchors`,
  `verify_chain_with_anchors`, `verify_jsonl_lines_with_anchors`, and the
  `LastHashMismatch` error variant are gone, and the `.anchor.json`
  completeness-anchor sidecar is no longer written or read. Consumers verify
  retained-set internal consistency with `verify_chain`; completeness comes
  from off-host shipping evidence
  (`deployment.evidence.audit_offhost_shipping`), not a local anchor. Local
  verification detects edits, insertions, reordering, and interior deletions
  within the retained set only; leading or trailing truncation and a
  self-consistent full rewrite of the retained set are not locally
  detectable.
- `registry-platform-ops`'s `registry.ops.posture.v1` schema:
  `posture.audit` gains two required fields, `shipping_target_configured`
  (bool) and `shipping_target` (one of `stdout`, `syslog`,
  `declared_external`, `none`, `unknown`), reporting the sink type and the
  off-host shipping attestation. These are declared, config-derived state;
  the separate fields described next report observed delivery health. The schema is
  `additionalProperties: false` and keeps the `v1` identifier, so posture
  documents produced before this release fail against the new schema and
  vice versa: producers and strict validators pinned to
  `registry.ops.posture.v1` must upgrade together.
- BREAKING: `registry-platform-ops`'s `registry.ops.posture.v1` schema:
  `posture.audit` gains two more required, nullable fields, `shipping_health`
  (one of `ok`, `stale`, `missing`, `invalid`, `unverified`, or `null`) and
  `shipping_observed_at` (an RFC 3339 timestamp, or `null`), reporting the
  observed freshness of off-host audit shipping from the ack cursor described
  above under Added. `shipping_health` is `null` iff
  `shipping_target_configured` is `false`; `shipping_observed_at` is `null`
  when no contract-valid cursor timestamp was read. `shipping_health` is
  `"unverified"` when a shipping target is
  declared but no cursor is configured or an offline caller cannot bind it to a
  live chain. `ok` requires a fresh cursor whose watermark equals the live
  keyed chain tail. This fills the delivery-health gap without claiming the
  unsigned local cursor cryptographically proves remote receipt. The schema keeps the `v1`
  identifier and `additionalProperties: false`, so this is the second breaking
  change to `posture.audit` under the `v1` identifier in this release:
  producers and strict validators pinned to `registry.ops.posture.v1` must
  upgrade together, and a validator built against the previous field set
  rejects documents carrying the new fields.
- BREAKING: `AckObservation` gains the public `last_acked_hash` field and the
  `unverified` and `invalid` constructors. Rebinding an `ok` observation now
  rechecks the supplied live tail and fails closed if the tail changed.
  Product gate inputs rename `audit_shipping_declared_external` to
  `audit_shipping_target_configured` in Notary `GateInput` and Relay
  `DeploymentFacts`, because stdout and syslog now require observed shipping
  health under `evidence_grade` too.
- `registry-config-report`'s `registry.config.diagnostic_report.v1` schema:
  the `audit_shipping` block gains optional `shipping_health` and
  `shipping_observed_at` fields with the same semantics as the posture fields
  above. Optional, so existing diagnostic report consumers are unaffected.
- `registry-config-report`'s `registryctl.validation.report.v1` schema now
  preserves the optional product `audit_shipping` block in aggregated doctor
  output, so valid Relay and Notary reports continue to validate after
  registryctl combines them.

### Fixed

- The named Relay and Notary `registry.ops.posture.v1` examples now match the
  live product projections and no longer claim checkpoint hashes or successful
  verification that those endpoints do not emit.

## v0.3.1 - 2026-06-21

### Security

- (AUDIT-03) `registry-platform-audit` now derives independent, domain-separated
  sub-keys for the audit chain HMAC and the identifier HMAC from the master
  environment secret using an internal HKDF-Expand (RFC 5869) over SHA-256, with
  distinct per-purpose `info` labels (`registry-platform-audit/chain-key/v1` and
  `registry-platform-audit/identifier-key/v1`). Previously both HMACs used the
  identical raw env material, so a leak of one key exposed the other. **This
  changes persisted chain and identifier hash values**; acceptable pre-beta
  (crate is `version 0.3.1`, `publish = false`) and only affects legacy
  pre-beta logs, which were already unkeyed/dev-only. Explicit `keyed(secret)`
  construction is unchanged (caller-owned key material).
- (AUDIT-02) `AuditHashSecret` now holds its HMAC key behind a
  `Zeroize`/`ZeroizeOnDrop` newtype so the raw key bytes are scrubbed when the
  last shared reference is dropped.
- (AUDIT-05) The query-redaction secret-parameter denylist now covers OAuth /
  OIDC and generic credential parameter names (`access_token`, `refresh_token`,
  `id_token`, `client_secret`, `client_assertion`, `assertion`, `bearer`,
  `code`, `private_key`, `credential`, `credentials`, `passwd`, `pwd`,
  `session_token`).
- (AUDIT-01 / AUDIT-06) The unkeyed verification and tail-hash convenience paths
  (`verify_jsonl_lines`, `AuditSink::tail_hash`) are now `#[deprecated]` and
  carry prominent warnings; production callers must use the keyed
  `*_with_hasher` variants with an explicit `AuditChainHasher`.
  `AuditSink::tail_hash_with_hasher` now fails closed by default so legacy custom
  tailable sinks cannot silently ignore the supplied keyed hasher through an
  unkeyed trait fallback.
- (REPORT-01) `registry-config-report` now exposes `ConfigExplanation::resolved_config`
  as a `RedactedConfig` newtype that can only be constructed via
  `RedactedConfig::redacted(..)` (which runs redaction internally), making
  redaction unbypassable at the type level for producers. Deserializing
  `RedactedConfig` now treats the input as untrusted and collapses it to
  `REDACTED_VALUE`; consumers that need to inspect rendered report JSON can use
  the wire-only `ConfigExplanationDocument` type. The wire format is unchanged
  (`#[serde(transparent)]`).
- (REPORT-03) `RequiredEnvVar` is documented as operator-sensitive (it enumerates
  secret env-var names and presence) and now offers `RequiredEnvVar::public_safe()`,
  a compatibility projection that collapses non-public entries to a generic
  not-checked placeholder. `RequiredEnvVar::public_safe_entries(..)` omits
  non-public entries entirely for public-facing lists so names, presence, and
  sensitive-entry counts are not disclosed.
- (OIDC-01) `registry-platform-oidc` `fetch_discovery_with_policy` now fails closed
  with `OidcError::MissingIssuer` when `jwks_uri_override` is set but `issuer` is
  empty, preserving an issuer binding when discovery is skipped.
- (HTTPSEC-01) `registry-platform-httpsec` `security_headers` now emits
  `Strict-Transport-Security` (`max-age=63072000; includeSubDomains`) by default,
  with `SecurityHeadersLayer::without_hsts()` / `with_hsts(..)` opt-outs.
- (HTTPSEC-02) `CorsPolicy::layer()` (which panics on an invalid policy) is now
  `#[deprecated]` in favor of the fallible `CorsPolicy::try_layer()`.

## v0.3.0 — 2026-06-13

### Added

- Posture profile gate vocabulary in `registry-platform-ops` (#55, PR #58): shared
  `DeploymentProfile`, `GateSeverity`, `DeploymentFinding`, `DeploymentWaiver`,
  `DeploymentFindingWaiver`, and `AuditAssurance` types plus the
  `registry.ops.posture.v1` finding and waiver shapes consumed by the Notary and
  Relay deployment-profile gates.
- Parser fuzz regression jobs (#51, PR #57): CI fuzz coverage for platform parsers.
- Emergency posture schema (#61, PR #62): adds the six `configuration.emergency`
  posture leaves to the default-tier allowlist and break-glass approval metadata
  shapes; contract tests pin schema validation, default-tier filtering, the
  change-class grammar, and the no-reason / no-approver-identity rule.
- STS bridge in `registry-platform` (PR #64): security-token-service bridge that
  backs Assisted Access token exchange.

## v0.2.1 — 2026-06-12

### Fixed

- (Issue #50) `authcommon::parse_bearer_token` now byte-compares the `Bearer `
  scheme prefix before calling `split_at(6)`, preventing a panic when a
  multibyte UTF-8 character straddles the scheme boundary.

## v0.2.0

### Security

- (F-P3-1) `crypto::sign` now wraps the decoded Ed25519 seed in
  `Zeroizing<[u8; 32]>` so key material is zeroed on drop.
- (F-P2-1) `AuditHashSecret` `Debug` impl confirmed to emit `<redacted>`,
  never the raw bytes; regression test added.
- (F-P2-2) `SdJwtIssuer` `Debug` impl confirmed to redact the private
  scalar; regression test added.
- (F-P6-1) `OidcDiscoveryConfig::jwks_uri_override` now carries a doc
  comment warning that setting it bypasses issuer-to-key-endpoint binding.

### Changed

- (Issue #10) Added provider-backed EdDSA signing via
  `SigningProvider`/`LocalJwkSigner`; SD-JWT issuance is now async and uses the
  provider `kid` as the JWT header source of truth.
- Added `registry-platform-ops` with the public
  `registry.ops.posture.v1` JSON Schema, Relay and Notary examples, shared
  finding/artifact/audit summary shapes, and sensitivity-tier redaction
  fixtures. Runtime services currently emit default posture; restricted posture
  is a contract tier for future/admin-gated surfaces, not runtime-emitted yet.
- (F-oid4vci-1) Remove `pub const PKCE_METHOD_S256`. Callers use the
  literal `"S256"`; the constant added no value and implied ownership of
  the PKCE method name.

### Fixed

- (F-P10-1) `getrandom = "0.4"` hoisted from `sdjwt/Cargo.toml` into
  `[workspace.dependencies]`; all consumers now share one pin.
- (F-testing-1) Sibling path-dep versions aligned to `"0.1.2"` across
  `testing`, `sdjwt`, `oid4vci`, and `oidc` `Cargo.toml` files
  (previously pinned at stale `"0.1.0"`).
- (F-crypto-2) `jsonwebtoken` removed from `crypto/Cargo.toml`; it was
  never referenced in source.

### Tests

- (F-P4-1) Integration test proves `RequestBodyLimitLayer` rejects a
  body 1 byte over 1 MiB with 413, and `body_limit_problem_response`
  returns the full RFC 7807 shape.
- (F-httpsec-2) Integration test asserts non-allowlisted Origin does not
  receive `Access-Control-Allow-Origin`.
- (F-httpsec-3) Unit test for `Problem` JSON serialisation shape
  (`type`/`title`/`status`/`detail`); cross-crate integration test
  extended with same assertions.
- (F-crypto-3) Unit tests for all three `DidError` variants: missing
  prefix, method not allowed, unsupported method.
- (F-sdjwt-2) `validate_holder_proof` rejects structurally malformed
  compact JWTs (no dots, two segments, four segments, invalid
  base64url characters).
- (F-oid4vci-2) Test confirms `validate_proof_jwt` does not track nonce
  reuse across calls (caller responsibility documented).
- (F-oid4vci-3) Serialisation round-trip tests for
  `CredentialConfigurationMetadata` (SD-JWT VC) and `CredentialOffer`
  (authorization_code flow).
- (F-P8-1) `#[ignore]` micro-benchmarks added for EdDSA sign and verify;
  doc comments cite measured µs/op on M5 Max (release mode).
- Focused posture contract tests validate the Relay and Notary examples, reject
  malformed posture documents including missing `posture.audit` and invalid
  artifact SHA-256 references, and prove the default redaction fixture omits
  secrets, subject ids, raw rows, claim values, SD-JWT disclosures, token hashes,
  private key material, private source URLs, and restricted topology while the
  restricted fixture may include restricted-only contract fields.

### Docs

- (F-oid4vci-4) `crates/registry-platform-oid4vci/README.md` created.
- (F-testing-2) `crates/registry-platform-testing/README.md` rewritten
  to document all public items.
- Added pre-release review report at `docs/release-review-0.1.2.md`.
- `docs/SECURITY_PRINCIPLES.md` §9 clarified: platform crates surface
  outcomes as `Result` types; consumer applications own audit wiring.
- `README.md`: toolchain pins and `cargo-deny` install hint added.

## v0.1.2

- Hardened OIDC verifier policy against mixed symmetric/asymmetric algorithm
  allowlists, JWK/header algorithm mismatches, and multi-audience ID-token
  `azp` gaps.
- Tightened OID4VCI proof validation, SD-JWT holder-proof headers, and JWK
  thumbprint construction.
- Added OpenID4VCI metadata primitives consumed by Registry Notary.

## v0.1.1

- Hardened shared security primitives for registry consumers, including
  outbound fetch validation, auth helpers, audit handling, and credential key
  utilities.

## v0.1.0

- Initial registry-platform workspace with eight crates: audit, authcommon,
  crypto, httpsec, httputil, oidc, sdjwt, and testing.
- Adds fail-closed Bearer/API-key parsing, outbound SSRF policy, bounded body
  reads, OIDC discovery/JWKS/token verification, tamper-evident audit chaining,
  RFC 7807 Problem Details, HTTP security middleware, Ed25519 JWK helpers,
  SD-JWT issuance/holder-proof validation, and shared test fixtures.
- Supports EdDSA/Ed25519 for platform-owned signing and verification in
  v0.1.0. Other JWK algorithms are rejected as unsupported until a consumer
  requires them.
- Ships canonical `clippy.toml`, `rustfmt.toml`, `deny.toml`, hygiene checks,
  versioning docs, and security principles for consumer alignment.
