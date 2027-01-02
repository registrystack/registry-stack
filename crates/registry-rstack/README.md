# Registry Stack command and local installer

`rstack` is the public command for a managed local Registry Stack installation.
It selects one release generation and dispatches product commands from that
generation. The managed installation adds only `rstack` to the public executable
directory; service binaries and their images remain independently runnable for
deployment.

The release-pinned installer is published as `rstack-vX.Y.Z-install.sh`. Download
it and the release verification material from the same release, then follow
[`release/VERIFY.md`](../../release/VERIFY.md) to authenticate the checksum
bundle. For an exact release, run:

```sh
bash rstack-vX.Y.Z-install.sh
rstack components list
rstack install breg evidence
rstack breg --help
rstack evidence check --help
```

The first command installs the launcher alone. Pass component names to the
installer, or use `--all`, to install them during bootstrap. Check the
[component list](../../docs/site/src/content/docs/operate/advanced/check-a-release.mdx#2-download-the-files)
and confirm availability for your release and platform with
`rstack components list`. A selection that mixes available and
unavailable products fails as a whole. A component's release payload includes
its required runtime and companion files, with a capability inventory in the
release manifest.

Coordinator is retired. Keep existing cases on the original installation.
Registry Flow cannot resume Coordinator cases. There is no supported migration.
From v0.63.0, `rstack install flow` installs the preview checker `flow`, `flow-host` and `flow-runtime` on Linux amd64, Linux arm64 and macOS arm64.
Start with a fresh installation. There is no supported upgrade from v0.62 to v0.63.
Use `rstack flow` for offline checks, `rstack flow host` for connected
procedures and `rstack flow runtime` for standalone procedures.

The defaults are `~/.local/bin` for the public `rstack` link and
`~/.local/lib/registrystack` for generations. Use `--bin-dir` and
`--install-root` on the installer and on later `rstack` calls if you override
them. To use assets already obtained and verified, pass `--asset-dir DIR` to the
installer or component manager. The installer checks every staged asset against
the release manifest and `SHA256SUMS`; that checksum comparison alone does not
authenticate the publisher.

Downloads trust the public certificate authorities and those of the system trust
store. If a proxy signs the traffic of your network again, add its certificate
authority to that store, or name its PEM file in `SSL_CERT_FILE`.

Before it adds or updates a component, `rstack` checks offline that the release
workflow of this repository signed `SHA256SUMS`. The signature is the file
`registry-stack-vX.Y.Z-SHA256SUMS.sigstore.json` of the release. Put it into the
directory you pass to `--asset-dir`. `rstack` stops without any change if the
file is missing or does not fit. No option turns the check off. The first
installation from `--asset-dir` goes on without the file and prints
`Publisher: NOT CHECKED`. JSON reports state `publisher` (`checked` or
`not-checked`), `signed_at` and `warnings`. `rstack doctor` checks the saved
signature again. When it is absent or does not fit, doctor names the command
that saves the published one: `rstack install` of an installed component, or
`rstack update` to the same release. Both check it first.

The check cannot protect an `rstack` that the installer downloads, also when you
run the installer again. Use `rstack update`. Before the first installation, do
the steps in [Check a release](../../docs/site/src/content/docs/operate/advanced/check-a-release.mdx)
once.

```sh
rstack --format json components list
rstack --format json doctor
rstack install casework
rstack update --release vX.Y.Z --dry-run
rstack update --release vX.Y.Z
rstack uninstall casework
rstack cleanup
rstack uninstall --all
```

`--format` is `human` or `json`, and defaults to `human` even when output is
piped. An explicit report format reaches finite product report actions.
Artifact and foreground-service commands reject an inapplicable report format
and keep their output streams unchanged. `--dry-run`
checks an exact update and reports its component and download changes without
activation, reporting `dryRun: true` in JSON output (`dryRun: false` on a
default update). An exact downgrade is refused. Updating or changing components
activates a complete new generation; an invocation already using the previous
one holds a lease until it exits. `cleanup` removes only inactive owned
generations whose leases have ended. `uninstall --all` removes the managed
installation and refuses changed or unrelated paths rather than deleting
them. These operations do not roll back a database or service deployment.

For scripts, use `--format json` and the report's `schema_version`, `status`
where present, and process exit status. A refusal has one JSON object on stdout
and exits `1` for a domain refusal, `2` for invalid usage, or `3` for an
operational failure. Help is available without an installation:
`rstack help breg`, `rstack breg --help`, and their `--format json` forms use
the offline command catalogue. `rstack doctor` checks the selected generation
and executable path, including whether a different `rstack` shadows it on
`PATH`.

## Call a running service

Product API commands use the same connection and HTTP conventions:

```sh
rstack breg api /v1/records/contacts --url "$BREG_URL" --header @"$EDITOR_HEADERS"
rstack breg connection add pilot
rstack breg api /v1/records/contacts --connection pilot
```

A one-off request names the service with `--url` and a header file such as the
one `rstack dev token RUN --as PERSON` writes. The guided connection setup saves
a remote endpoint and credential references once. In the six product CLIs that
expose these commands (`breg`, `casework`, `discovery`,
`evidence`, `notifications`, and `booking`), `connection use NAME [PROJECT]`
binds a project's saved default connection and `api PATH [PROJECT]` uses it.
Omitting `PROJECT` starts the product-marker search in the current directory and
walks ancestor directories. On `api`, explicit `--url` or `--connection` skips
project lookup and works outside a project.

`api` defaults to GET, or POST with `--input FILE` (`-` reads stdin). It
writes the HTTP response bytes directly; `--output`, `--include`, `--accept`,
and repeated `--header` options handle files and content negotiation. A
refused HTTP response retains its body and exits 1. Usage exits 2 and
operational failures exit 3. Requests are sent once. Product authorization,
mutation revisions, idempotency keys, and Evidence verification retain their
own API meanings. See [API connections](../../docs/site/src/content/docs/configure/api-connections.mdx)
for one-off and saved-connection setup.

## Identity configuration

`rstack identity generate thunderid` combines one deployment file with each
product instance's identity facts. Repeat `--facts FILE` for each saved facts
file. You can combine saved files with each product's configuration flags,
which generate facts for at most one instance per product.
If you include several instances of one product, name each
audience under `audiences` in the deployment file and use those names in roles,
applications and exchange clients. A function's `asService` role can reach a
product only when exactly one facts file states that product.

`rstack identity check FILE` checks a deployment or a product's identity facts
offline. To check Session exchange clients, pass the deployment file with
`--session-runtime-config FILE` and one `--facts FILE` per instance.
See [Generate ThunderID configuration](../../docs/site/src/content/docs/operate/advanced/generate-identity-configuration.mdx).

Identity generation checks the product grants of public function roles before
writing the bundle. For BReg, point `--breg-project` at the project named for
the function in `service.yaml`. The matching `bregctl` checks Record list,
get and lookup access at the revision that produced the identity facts. For
Booking, the configured runtime must provide the `availability` profile
with one distinct scope.

For services with functions, `rstack service session-functions` generates the
Session functions block from the service declaration, the Session modules, and
the identity receipt. For each `asService` role and product, it checks that the
receipt binds the generated machine client to the declared access profiles and
the module's effective audience. The generator copies the receipt's product
scopes into that role's `requiredScopes` and omits the product when the receipt
affirms an empty scope set. Regenerate the identity receipt when it lacks
service-role bindings or the deployment changes.

`rstack service check` and `rstack service plan` run the offline check of each
project the service names, with the tool that owns it. They refuse a service
with a refused project and name the command that shows the owner's findings.
They also compare the access profiles of the roles with the BReg, Casework and
Notifications projects, and the provider contracts of Flow projects with the
register and policy versions they were made for. The values that a Flow step
sends to a document or message must fit the template of the service's own
project. The template exports for that comparison go to a private temporary
directory, never into a project. A tool that is not installed is a warning.
Pass `--deny-warnings` to refuse it.

`rstack service plan --declaration-only` reads `service.yaml` alone and starts
no product tool. It gives the plan of a service while one of its projects has a
fault. The JSON report then has `"projectsChecked": false` and no
`reviewWiring`. Such a plan does not say that the service is valid. It cannot
prepare `--dev-config`, which needs the review connections.

`rstack service check` lists each public function with its service role,
products and checked access profiles. When `service.yaml` names a `session`
file, it also validates that Session file's `PlatformSessionRuntimeConfig`
envelope, page modes and route prefixes, and lists each public page with its
longest-prefix reachability without sign-in (`publicPages` in JSON output,
emitted as `[]` when no page is public and omitted when `service.yaml` names no
`session` file, with `shadowedBy` when a longer module or signed page takes
part of a public prefix). Use a matching `bregctl` for public
Record functions. For public Booking availability, pass `--facts FILE` with
the Booking identity facts generated from the deployed runtime. Pass the
same facts to `rstack service session-functions` and its `--check` form. They
verify the receipt's input digest, audience and scopes against those facts.
The public service client must use a distinct audience for each product it
reaches.

## Develop a composed project

Run a project's services with `rstack dev start PROJECT`. Declare the product directories and
roles in `service.yaml`. Put local settings, including audiences, test people
and the path to the journeys file, in `dev.yaml`. Existing projects can keep
`products` in `dev.yaml` as long as only one file declares it.

`rstack service plan service.yaml` can inspect an already paired Casework
provider that declares `task-grant-context`. The BReg Action needs distinct
service profiles for `get-review-status` on its review authority and
`get-task-grant-context`. The planner checks the retained export and the
Casework production package inputs, then omits `reviewWiring`. Configure
the task reader and task authority in Casework's runtime. Automatic
development wiring supplies only the status reader and refuses this provider.

Check the selected directory with `rstack --format json dev check PROJECT`.
It inspects the owners' development identity facts, including the profiles
that an offline `service check` may list under `profilesNotCompared`. Flow
checks service callers against the service roles. A project declared only in
development settings has no service roles to compare. A full check includes
`developmentProducts` (project key and kind), `signInPeople` and `previewMode`.
A hosted runner may supply `--public-origin` for `browser` or run `none` in
the background. An authored Session (`local`) and a prebuilt `application`
need their own setup.

When starting a run from a program, save `run_id` before checking the exit
code. A failed journey can leave the supervisor running for diagnosis.
Require a successful start and `serviceReady: true` in both the start and
status reports. A supervisor with `status: ready` can still have a failed or
untested journey, a pending or failed Evidence request, or an entry in
`unstartedFlows`. Report these to the developer. Use `signInAs` to select
the interactive identities and keep the full reports private.

For a prebuilt Linux bundle, read `development.executables` from
`rstack --format json components list` using a verified launcher. Each entry
names the component, binary and absolute-path override. This describes the
launcher build. Check each file against the authenticated release checksums
before delivering it. The normal managed installation checks its selected
generation separately.

The Evidence-only starter needs neither PostgreSQL nor Docker.
If the project needs PostgreSQL, `rstack` requires Docker to run its own server
unless you supply an administrator URL with `--database-url` or `RSTACK_DEV_DATABASE_URL`.

In the project directory, `rstack dev stop` followed by `rstack dev start` keeps
managed PostgreSQL data. To permanently delete the managed volume and state
before restarting, name the project explicitly with `rstack dev start . --clean`.
See [Run a project for development](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).

### Recover a disposable PostgreSQL attachment after runner loss

A controller that can lose its working volume may set
`RSTACK_DEV_RECOVERY_SLOT` to a fresh random identifier of 32 lowercase
hexadecimal characters before starting an isolated run. This requires the
original administrator connection over verified TLS, a dedicated synthetic
PostgreSQL instance and permission to create a private table in the maintenance
database. Keep the slot with the controller's generation fence. Stack still
chooses the run ID. When provisioning starts, Stack records the run ID,
cluster identity and database plan in `public.rstack_dev_recovery_v1`.
It refuses existing object names or a table accessible to other roles.
The table holds no passwords, bearer tokens, service records or signing keys.

Use `rstack dev stop RUN_ID` for a live supervisor. After the previous runner
and its workloads have exited, a replacement with fresh local state may
look up the run ID by the exact recorded slot. Supply that slot and the
original TLS administrator settings to `rstack dev stop RUN_ID --recover`.
The replacement can release only the matching PostgreSQL inventory. It
cannot stop processes in the lost runner. Never use the existence of a
name prefix as evidence of ownership. Keep the generation fenced if cleanup
fails and retry with the same settings. Stack clears the row after cleanup.
Keep administrator access restricted to the isolated development environment.
A party with those credentials can change the journal and the fence.

## Command migration

| Previous local command | Managed command |
| --- | --- |
| `bregctl` | `rstack breg` |
| `caseworkctl` | `rstack casework` |
| `discoveryctl` | `rstack discovery` |
| `evidencectl` | `rstack evidence` |
| `registry-manifest` | `rstack manifest` |
| `notificationsctl` | `rstack notifications` |
| `registry-document-generation` | `rstack document-generation` |
| `bookingctl` | `rstack booking` |
| `adapterctl` | `rstack adapter` |
| `documentsctl` | `rstack documents` |
| `registry-mcp` | `rstack breg mcp` |
| `confirmation` | `rstack breg confirmation` |
| `evidence-oid4vci` | `rstack evidence oid4vci` |

Scripts that invoke the old executable names must update their commands or
continue using a separately managed binary installation. Product artifact
format and destination flags retain their own meanings; in particular,
Manifest's `--format human|json` selects report encoding on report actions;
`render` uses `--artifact-format` for artifact bytes, and `--output` names
the artifact destination where applicable. The local manager does not rewrite
deployment configuration or install shell completion files. `rstack completions zsh`
prints completion source for an operator to install explicitly.
