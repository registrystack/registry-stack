# Standalone Evidence example

This project issues fixed assertions from a synthetic HTTP source. It runs with
Evidence alone under `rstack dev`, which is its own token issuer. Each definition
has an explicit grant ceiling, a pinned Adapter pack route, a derivation Function,
and an output allowlist. The pack owns provider requests and native fact extraction. The person Source
selects the project-owned `projections/person-facts.rhai` and versioned
`schemas/person-facts.json` to retain birth date and region while removing
the source address canary, without changing the pack. Evidence owns grants,
subject binding, derivation, signing and release audit.
Private source facts stay inside Evidence.

| Definition | Purpose | Output |
| --- | --- | --- |
| `adult-status` | `age-check` | Boolean, calculated at the governed observation time in `Asia/Bangkok` |
| `residence-region` | `residence-check` | `north` or `south` |
| `professional-licence-status` | `licence-check` | `active`, `suspended`, or `expired` |
| `legal-parent-relationship` | `relationship-check` | Boolean for the child and candidate-parent roles |

## Ask for proof of age

Use one terminal and `rstack` 0.60 or later with the Evidence component.
You need no Docker or database. Start in an empty directory outside any
existing project. If you're already in the fresh `age-check` directory
created by the first command, skip to `rstack dev start`.

```sh
rstack evidence init age-check
cd age-check
rstack dev start
```

The run packages a private copy of the project and starts Evidence and the
test register on free local ports. The `synthetic-register` entry under
`sourceMocks` in `dev.yaml` selects `mocks/source.yaml`. The test records are
in `mocks/cases/`. The run supplies the register's token.

The journey in `dev-journeys.yaml` checks for HTTP 200. Then `askOnStart`
asks the question again and verifies the signed answer. Look for this line.

```text
Asked adult-status about adult as caller: yes (purpose age-check, signature and request binding verified)
```

Change the applicant to get a verified **no** without disclosing the birth date.
Then stop both services.

```sh
rstack evidence ask adult-status --subject minor --as caller
rstack dev stop
```

If the automatic question fails after a second start, both runs can still be ready.
Run `rstack dev status .` in `age-check` to list them. Keep the run you want.
Use `rstack dev stop RUN_ID` for each unwanted run. When one remains,
repeat the `rstack evidence ask` command printed by `start`.

A failed journey skips `askOnStart`. For a failed journey or a failed question
with only one run, use the ID from `start` to inspect the run with
`rstack dev status RUN_ID`. Stop it with `rstack dev stop RUN_ID`, fix the
problem and start again.

## Use your own register

If your project already uses its own register, keep running it separately.
Updating the tools does not add the test register (`sourceMocks`) or the
automatic question (`askOnStart`) to an existing `dev.yaml`.
When copying an older standalone example, `init --template-dir` leaves out `serve-source.py`
even if the copied README refers to it.

Before switching to your own register, review `askOnStart` and every journey
in the file named by `journeyFile`. They would send the sample requests to
that register automatically. Adjust or remove those requests first, then
remove `synthetic-register` under `sourceMocks` and set the connection's
origin in `local-target.yaml`.

## Check the project offline

Work in the project directory and keep generated credentials and responses private.
Skip this block if you used `init`, which already created these keys.
Run it only for a fresh copy from the repository.

```sh
umask 077
rstack evidence keygen signing --output-dir .generated/secrets
rstack evidence keygen secret --output .generated/secrets/audit-hmac-key
rstack evidence keygen secret --output .generated/secrets/subject-binding-hmac-key
```

Check the target, run the synthetic fixtures and inspect the definitions.

```sh
rstack evidence check . --target local-target.yaml --posture development
rstack evidence test . --target local-target.yaml --posture development
rstack evidence explain . --target local-target.yaml
rstack evidence types . --language typescript --output .generated/evidence.ts
```

## Discover definitions without a register

In a separate copy of the starter, set `journeyFile: dev-discovery-journeys.yaml`
in `dev.yaml` and remove both `askOnStart` and `sourceMocks` from that copy.
The default `init` includes the discovery file. If you used `init --template-dir`,
copy it from the standalone example. Run `rstack dev start` in the copy.
`Journey discover-definitions passed` means the authorized caller received its
available Evidence request definitions from `GET /v1/evidence-definitions`.
The journey checks the audience and the adult-status requirement. Stop the
run with `rstack dev stop` and return to the original project.

## Prepare a request and verify the response offline

To keep the request and its verification context, start a fresh run with
the original `dev.yaml`. Use `jq` to read the run report and fetch a
short-lived token header file for each call.

```sh
umask 077
rstack dev check .
rstack --format json dev start . --ttl 2h > run.json
run_id="$(jq -r .run_id run.json)"
evidence_url="$(jq -r .products.evidence run.json)"
runtime_config="$(jq -r .runtimeConfigs.evidence run.json)"
headers_for() {
  rstack dev token "$run_id" --as "$1" | awk '$1 == "evidence" && $2 == "headers" {sub(/^[[:blank:]]*[^[:blank:]]+ headers /, ""); print}'
}
rstack evidence request prepare --definition adult-status --posture development \
  --evidence-url "$evidence_url" \
  --header @"$(headers_for caller)" \
  --runtime-config "$runtime_config" \
  --purpose age-check --subject subject:record-id=adult --name adult
rstack evidence api /v1/evidence \
  --url "$evidence_url" \
  --header @"$(headers_for caller)" \
  --input .evidence/requests/adult/request.json \
  --accept application/jose+json \
  --output .evidence/requests/adult/response.json
rstack evidence verify .evidence/requests/adult/response.json \
  --context .evidence/requests/adult/verification.json \
  --output .evidence/requests/adult/verified.json
rstack dev stop "$run_id"
```

`request prepare` selects the public Requirement URI and closes verifier pins
before a response exists. `verify` uses that retained context offline and prints
`VERIFIED`. The verified assertion carries the Boolean output, actual definition
revision, subject binding, purpose, issuer, provider and validity. It confers no
review approval or downstream write authority.

Use a new request name for each call. Other synthetic selectors are `minor`,
licence `active`, `suspended`, or `expired`, and child `child` with candidate-parent
`parent` or `unlisted`. A parent request supplies both `--subject
child:record-id=child` and `--subject candidate-parent:record-id=parent`.
For people, `missing` and `ambiguous` return a refusal. The authored fixtures
also cover the Bangkok date boundary, invalid outputs, unavailable sources
and private canaries.

## Package the project and run the register separately

Package the local example to a new directory outside this project.
`local-target.yaml` declares the installed package path. For a deployment
handoff, review the target bindings and `dev-authority.yaml` for the intended
environment before packaging. Production requires production transport and
signing as well as complete grants.

```sh
rstack evidence package . --target local-target.yaml --posture development --output ../evidence-candidate
```

The candidate contains `bundle/`, `runtime.yaml`, and `compiled-authority.yaml`.
For the example's unchanged local target, generate the source token once and
install the bundle at the path declared in the emitted runtime. Activate the
complete target authority. Preflight fetches the token issuer's keys, so
run `doctor` only with a separate test issuer available at the address in
`local-target.yaml`. The development issuer stopped with the run.

```sh
rstack evidence keygen token --output .generated/secrets/synthetic-source-token
candidate=$(cd ../evidence-candidate && pwd)
cp -R "$candidate/bundle" .generated/package
rstack evidence runtime authority activate --posture development --runtime-config "$candidate/runtime.yaml" \
  --document "$candidate/compiled-authority.yaml"
rstack evidence doctor --posture development --runtime-config "$candidate/runtime.yaml"
```

The immutable bundle digest covers its packaged artifacts. Target authority has
a separately derived revision and durable activation history. Authority changes
require a process restart to adopt the new snapshot; ongoing requests keep their
original snapshot and live task-grant release checks.

For live requests to this package outside `rstack dev`, serve the same test
records with the target's source token. Set `REGISTER_ADDR` to the numeric
loopback address and port from the `register` endpoint's `origin` in
`local-target.yaml`, without `http://`. Run this in the project directory
and stop it with Ctrl+C when finished.

```sh
rstack evidence source mock serve --config mocks/source.yaml \
  --http-addr "$REGISTER_ADDR" \
  --bearer-token-file .generated/secrets/synthetic-source-token
```
