# Verify a published release with the reviewed notice workflow

Use this check for a Registry Stack release that ships Coordinator. Run it once on
Linux amd64 and once on macOS arm64 with the source archive and packaged tools
from that release. Record both results in the publication record pull request.

Approve a synthetic application in Casework across a Coordinator restart. The
`reviewed-notice` workflow reads the application in Base Registry Engine (BReg)
and asks Messaging to send a notice. Check that the run finishes and exactly
one approval email arrives in local Mailpit.

Allow about 20 minutes for this local evaluation. You need Docker 24 or later
with host networking, OpenSSL, Python 3.11 or later, uv, curl, jq and PostgreSQL
`psql` on your `PATH`.

## Prepare verified release assets

This check requires Registry Stack 0.53 or later for `rstack dev issuer`.

Select the version under test from the [release list](https://github.com/registrystack/registry-stack/releases).
The script checks every file against `SHA256SUMS`.
To verify the publisher signature first, open the guide of your release at `https://github.com/registrystack/registry-stack/blob/<tag>/release/VERIFY.md`.
Replace `<tag>` with the release tag, including the leading `v`.
That guide needs more tools, including `cosign` and `crane`.

Place the release manifest, `SHA256SUMS`, the unified Python wheel for your platform, and the native `rstack`, `breg`, `bregctl`, `casework`, `caseworkctl`, `coordinator` and `coordinatorctl` assets in one directory.
Extract the matching source archive into a fresh directory and work from its root.
`SHA256SUMS` does not list the source archive, because GitHub makes it from the release tag.

<!-- Evidence: products/coordinator/scripts/test-real-services.py, start_dev_issuer, coordinator_service, messaging_service;
    products/coordinator/examples/reviewed-notice/session.py, serve. -->

Set `REGISTRY_STACK_VERSION` (without the leading `v`) and `REGISTRY_STACK_ASSETS` (absolute path to your asset directory), then run the preparation block in Bash.
It verifies checksums against `SHA256SUMS`, unpacks macOS FIPS bundles beside their executables and writes tools into a private directory under `tutorial-work`:

```sh test-skip="published archive preparation uses downloaded release assets"
prepare_reviewed_notice() {
  unset -v COORDINATOR_TUTORIAL_BIN_DIR REGISTRY_STACK_CLIENT MESSAGING_IMAGE || return
  local prepared_tools bin_dir client_wheel messaging_image
  prepared_tools="$(
    : "${REGISTRY_STACK_VERSION:?set the verified release version without the leading v}"
    : "${REGISTRY_STACK_ASSETS:?set the absolute verified artifact directory}"
    mkdir -p tutorial-work &&
      python3 - "$REGISTRY_STACK_VERSION" "$REGISTRY_STACK_ASSETS" <<'PY'
import hashlib, json, platform, re, shlex, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, "release/scripts")
from macos_fips_packaging import extract_macos_binary_archive, extract_plain_macos_binary_archive

version, assets = sys.argv[1], Path(sys.argv[2])
if not assets.is_absolute():
    raise SystemExit("Use an absolute artifact directory.")
host = (platform.system(), platform.machine())
if host == ("Darwin", "arm64"):
    target, suffix = "macos-arm64", "_arm64.whl"
elif host in (("Linux", "x86_64"), ("Linux", "amd64")):
    target, suffix = "linux-amd64", "_x86_64.manylinux2014_x86_64.whl"
else:
    raise SystemExit("This tutorial supports macOS arm64 and Linux amd64.")
tools = ("rstack", "breg", "bregctl", "casework", "caseworkctl", "coordinator", "coordinatorctl")
checksums = {}
for line in (assets / "SHA256SUMS").read_text().splitlines():
    if not line.strip():
        continue
    digest, name = line.split(maxsplit=1)
    checksums[name.removeprefix("*")] = digest
manifest_path = assets / f"registry-stack-v{version}-release-manifest.json"
try:
    manifest_bytes = manifest_path.read_bytes()
    if checksums.get(manifest_path.name) != hashlib.sha256(manifest_bytes).hexdigest():
        raise SystemExit("Release manifest checksum is missing or does not match SHA256SUMS.")
    manifest = json.loads(manifest_bytes)
    [messaging] = [image for image in manifest["images"] if image["name"] == "messaging"]
    digest = messaging["digest"]
    if manifest["release"]["version"] != version or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError
except (OSError, KeyError, TypeError, ValueError):
    raise SystemExit("Use the verified release manifest with one Messaging image digest for this version.") from None
wheels = [path for path in assets.glob(f"registry_stack_client-{version}-*.whl") if path.name.endswith(suffix)]
if len(wheels) != 1:
    raise SystemExit("Supply exactly one verified host wheel.")
files = [assets / (f"{tool}-v{version}-{target}" + (".tar.gz" if target == "macos-arm64" else "")) for tool in tools]
for path in [*files, wheels[0]]:
    if checksums.get(path.name) != hashlib.sha256(path.read_bytes()).hexdigest():
        raise SystemExit(f"Checksum mismatch: {path.name}")
attempt = Path(tempfile.mkdtemp(prefix="prepare-", dir=Path("tutorial-work").resolve()))
output = attempt / "native-tools"
output.mkdir(mode=0o700)
bundles = output / ".bundles"
if target == "macos-arm64":
    bundles.mkdir(mode=0o700)
for tool, path in zip(tools, files):
    command = output / tool
    if target == "macos-arm64":
        stem = path.name.removesuffix(".tar.gz")
        if tool != "rstack":
            bundle = bundles / tool
            executable = extract_macos_binary_archive(path, bundle, stem).rename(bundle / tool)
            command.write_text(f'#!/bin/sh\nexec {shlex.quote(str(executable))} "$@"\n', encoding="utf-8")
            command.chmod(0o700)
            continue
        path = extract_plain_macos_binary_archive(path, attempt / tool, stem)
    shutil.copy2(path, command)
    command.chmod(0o755)
print(json.dumps({
    "tools": str(output),
    "clientWheel": str(wheels[0]),
    "messagingImage": f"ghcr.io/registrystack/messaging@{digest}",
}))
PY
  )" || return
  bin_dir="$(jq -er .tools <<<"$prepared_tools")" || return
  client_wheel="$(jq -er .clientWheel <<<"$prepared_tools")" || return
  messaging_image="$(jq -er .messagingImage <<<"$prepared_tools")" || return

  COORDINATOR_TUTORIAL_BIN_DIR="$bin_dir"
  REGISTRY_STACK_CLIENT="$client_wheel"
  MESSAGING_IMAGE="$messaging_image"
}
prepare_reviewed_notice
```

If preparation fails, correct the paths or replace the mismatched release assets and rerun the block.
Preparation checks the release manifest against `SHA256SUMS` before reading the Messaging image digest.
The start step below downloads the Linux amd64 image, together with the PostgreSQL and Mailpit images.
It uses the same local Unix socket and Docker engine for the downloads and the rest of the session.

<!-- Evidence: release/VERIFY.md, Verify release identity and image bindings;
    products/coordinator/examples/reviewed-notice/session.py, pull_images, messaging_image_tools. -->

Export the prepared directory onto your `PATH` and verify every binary is executable:

```sh
: "${REGISTRY_STACK_VERSION:?set the verified release version without the leading v}"
: "${COORDINATOR_TUTORIAL_BIN_DIR:?prepare the verified native tools}"
: "${REGISTRY_STACK_CLIENT:?prepare the verified Python wheel}"
: "${MESSAGING_IMAGE:?set the published Messaging image digest}"
export COORDINATOR_TUTORIAL_BIN_DIR REGISTRY_STACK_CLIENT
for tool in rstack breg bregctl casework caseworkctl coordinator coordinatorctl; do
  test -x "$COORDINATOR_TUTORIAL_BIN_DIR/$tool"
done
export PATH="$COORDINATOR_TUTORIAL_BIN_DIR:$PATH"
```

Keep this terminal open.
The session starts `rstack dev issuer` for local development tokens (`registry_posture: development`) and uses the unified Python client (`--released-clients`) to admit the run and confirm idempotent start-key retry.

## Read the workflow

Use `coordinatorctl explain` to follow the routes in `procedure.bpmn` and see which operations `workflow.yaml` assigns to them.

```sh
coordinatorctl explain products/coordinator/examples/reviewed-notice
```

The command warns with `coordinator.project.unread-directory` about the `tests` folder of the example.
The folder holds Python tests that Coordinator does not read, so you can ignore the warning here.

Look for the steps that check the application revision and request a review.

```text test-excerpt
  Same revision?
  verify-review-subject: choose by review-subject-route(input: input, record: step read-for-review): changed -> changed-before-review, current -> submit-review
  Application changed before review
  changed-before-review: finish application-changed
  Request a review
  submit-review: call review review-submit-review-request (casework mutation, recovery same-command) with review-request(input: input, record: step read-for-review), then await-review
  Wait for the review result
  await-review: wait for the result of submit-review, at most 1209600 seconds, then decide; on timeout withdraw-timeout; on cancel withdraw-operator
```

A `call` invokes a product over a named connection (`review` for Casework), `choose` branches to the next step and `finish` ends with an outcome.
The **wait** in `await-review` gives the office 14 days to decide.
An approval counts if Casework recorded it by the limit and Coordinator reads it before taking the timeout route.
Coordinator checks the application revision and permission to send a notice again before calling Messaging.
A late approval triggers no notice.

## Start the products and the run

`session.py` starts BReg, Casework and Coordinator natively alongside Messaging, PostgreSQL and Mailpit in Docker (loopback HTTP only, for local evaluation).
It seeds one application for Amina Example and starts one **run** (`POST /v1/runs`).
Before it starts anything, it downloads each container image that Docker does not have yet and shows the progress.
On a slow connection this can take long. You can stop it with Ctrl-C and run the block again later.

Declare development so the client tools accept the local services:

```sh
export REGISTRY_STACK_POSTURE=development
mkdir -p tutorial-work
reviewed_notice_session="${REVIEWED_NOTICE_SESSION_DIR:-tutorial-work/reviewed-notice}"
uv run --quiet --project products/coordinator/examples/reviewed-notice --locked \
  --with "${REGISTRY_STACK_CLIENT:-registry-stack-client==$REGISTRY_STACK_VERSION}" \
  products/coordinator/examples/reviewed-notice/session.py start \
  --released-clients --messaging-image "$MESSAGING_IMAGE" \
  --bin-dir "$COORDINATOR_TUTORIAL_BIN_DIR" \
  --session-dir "$reviewed_notice_session" > tutorial-work/session.json
jq '{status, workflow}' tutorial-work/session.json
```

```json test-expect
{
  "status": "ready",
  "workflow": "reviewed-notice"
}
```

If the error says `Nothing was started`, correct the problem and repeat the start block.
After any other startup failure, check `"$reviewed_notice_session/session.json"` for `cleanupStatus`:

- `complete`: correct the reported problem, set `REVIEWED_NOTICE_SESSION_DIR` to a fresh path under `tutorial-work`, and repeat the start block.
- `failed` or any other value: [stop the session](#stop-the-session) first. When it has stopped, continue as for `complete`.

`tutorial-work/session.json` holds service URLs and owner-only token file paths for the local test identities (`staff` and the Coordinator operator).
Read the addresses and extract the operator bearer into an owner-only file for `coordinatorctl`:

```sh
session=tutorial-work/session.json
run_id="$(jq -r .runId "$session")"
coordinator_url="$(jq -r .coordinatorApi "$session")"
casework_url="$(jq -r .caseworkApi "$session")"
mailpit_url="$(jq -r .mailpit "$session")"
staff_headers="$(jq -r .staffHeaderFile "$session")"
(umask 077 && sed -n 's/^Authorization: Bearer //p' \
  "$(jq -r .coordinatorHeaderFile "$session")" > tutorial-work/coordinator.token)
```

<!-- Evidence: products/coordinator/examples/reviewed-notice/session.py, start, serve;
    products/coordinator/scripts/test-real-services.py, Journey.start, coordinator_service,
    tls_database, mailpit; products/coordinator/scripts/real_service_fixtures.py, write_breg,
    write_review_casework. -->

## Inspect the waiting run

```sh
coordinatorctl inspect --run "$run_id" \
  --url "$coordinator_url" --token-file tutorial-work/coordinator.token
```

The run is at `await-review`, after Casework accepted the review request:

```yaml test-excerpt
  state: running
  step: await-review
```

```yaml test-excerpt
waits:
- acceptedStep: submit-review
  completion: result
```

Nothing has gone to Messaging. Inspection never shows the application data or the commands sent.

## Claim and approve the review task

As staff, find the open task in the `applications` queue and read the facts you decide on. The
applicant's email address stays in BReg.

```sh
caseworkctl api '/v1/review-tasks?queue=applications&accessProfile=staff' \
  --url "$casework_url" \
  --header @"$staff_headers" \
  --output tutorial-work/tasks.json
task_id="$(jq -r '.items[] | select(.state == "open") | .taskId' tutorial-work/tasks.json)"
caseworkctl api "/v1/review-tasks/$task_id/context?accessProfile=staff" \
  --url "$casework_url" \
  --header @"$staff_headers" | jq .context.snapshot
```

```json test-excerpt
{
  "applicantName": "Amina Example",
  "benefitProgram": "housing-support",
  "requestedAmount": 1200
}
```

Save the revision you read and generate the claim key once. Keep this terminal open for both operations.

```sh
claim_revision="$(jq -r '.items[] | select(.state == "open") | .revision' tutorial-work/tasks.json)"
claim_key="$(openssl rand -hex 16)"
```

Send the claim. If the reply is lost, repeat only this command so the key and revision stay the same.

```sh
caseworkctl api "/v1/review-tasks/$task_id/claim?accessProfile=staff" \
  --url "$casework_url" \
  --header @"$staff_headers" \
  --method POST \
  --if-match "\"$claim_revision\"" \
  --idempotency-key "$claim_key" \
  --output /dev/null
```

The command exits successfully when Casework returns the claimed task.

Before you decide, restart Coordinator to check that the pending run survives a restart.

```sh
python3 products/coordinator/examples/reviewed-notice/session.py restart-coordinator \
  --session-dir "$reviewed_notice_session" > "$session"
coordinator_url="$(jq -r .coordinatorApi "$session")"
jq .coordinatorRestarts "$session"
```

```text test-expect
1
```

Read the claimed task's new revision. Prepare an approval with a separate key and the policy's `approved` outcome.

```sh
caseworkctl api "/v1/review-tasks/$task_id?accessProfile=staff" \
  --url "$casework_url" \
  --header @"$staff_headers" \
  --output tutorial-work/task.json
decision_revision="$(jq -r .revision tutorial-work/task.json)"
decision_key="$(openssl rand -hex 16)"
cat > tutorial-work/decision.json <<'JSON'
{"decision":{"type":"approve","outcome":"approved"}}
JSON
```

Submit the decision. If the reply is lost, repeat only this command with the original key, revision and unchanged `decision.json`.

```sh
caseworkctl api "/v1/review-tasks/$task_id/decisions?accessProfile=staff" \
  --url "$casework_url" \
  --header @"$staff_headers" \
  --if-match "\"$decision_revision\"" \
  --idempotency-key "$decision_key" \
  --input tutorial-work/decision.json \
  --output /dev/null
```

The command exits successfully when Casework records the decision and answers `204`.
If either operation returns `412`, read the task again and check its current state before deciding whether to act.

<!-- Evidence: crates/registry-casework/src/review.rs, claim_review_task, decide_review_task, review_idempotent_response;
    crates/registry-casework/src/http.rs, if_match_with_minimum. -->

Refresh the staff and Coordinator tokens before inspecting the finished run.
Use the same commands if an expired token causes a `401` response.

```sh
python3 products/coordinator/examples/reviewed-notice/session.py refresh-tokens \
  --session-dir "$reviewed_notice_session"
python3 products/coordinator/examples/reviewed-notice/session.py status \
  --session-dir "$reviewed_notice_session" > "$session"
staff_headers="$(jq -r .staffHeaderFile "$session")"
(umask 077 && sed -n 's/^Authorization: Bearer //p' \
  "$(jq -r .coordinatorHeaderFile "$session")" > tutorial-work/coordinator.token)
```

## See the run finish

Casework tells the restarted Coordinator a result is ready.
The workflow reads the application again, confirms it is unchanged and still allows a notice, and calls Messaging.
Check the run:

```sh test-retry="120"
coordinatorctl status --run "$run_id" \
  --url "$coordinator_url" --token-file tutorial-work/coordinator.token
```

```yaml test-excerpt
outcome: notice-accepted
output:
  messageId: <message-id>
  resultId: <result-id>
```

```yaml test-excerpt
state: finished
```

If it is still `running`, repeat it after a few seconds. Then look at the local mail server.
The email can arrive shortly after the run finishes. If `count` is `0`, repeat this command after a few seconds:

```sh test-retry="30"
curl -fsS "$mailpit_url/api/v1/messages" \
  | jq '{count: (.messages | length), to: .messages[0].To[0].Address, subject: .messages[0].Subject}'
```

```json test-expect
{
  "count": 1,
  "to": "amina@example.invalid",
  "subject": "Application approved"
}
```

One email reached Amina's address on record. A changed application, a withdrawn `noticeAllowed`,
or a rejection would each have finished without calling Messaging.

<!-- Evidence: products/coordinator/examples/reviewed-notice/workflow.yaml, notice-accepted. -->

## Stop the session

Stop the session to remove its owned containers and stop its local services.

```sh
python3 products/coordinator/examples/reviewed-notice/session.py stop \
  --session-dir "$reviewed_notice_session"
```

### If cleanup stays incomplete

If `stop` reports incomplete cleanup, run it once more.
If the answer stays the same, the session cannot confirm that everything it started has ended.
It keeps its directory, and you remove the rest yourself.
List the processes and containers of this session:

```sh test-skip="manual recovery after an incomplete cleanup"
session_path="$(cd "${reviewed_notice_session:?}" && pwd -P)"
pgrep -fl "${session_path:?}[ /]"
docker ps --all --filter \
  "label=org.registrystack.invocation=$(jq -er .invocationId "$session_path/session.json")"
```

Stop each listed process by its number, then remove each listed container by its ID:

```sh test-skip="manual recovery after an incomplete cleanup"
kill <process-id>
docker rm --force --volumes <container-id>
```

Docker can still finish an interrupted command, so repeat the first block until it lists nothing.
Then use a fresh `REVIEWED_NOTICE_SESSION_DIR` for the next start.

<!-- Evidence: products/coordinator/examples/reviewed-notice/session.py, signal_supervisor, serve;
    products/coordinator/scripts/test-real-services.py, cleanup, cleanup_containers. -->

## Review the workflow

See the [reviewed notice project](README.md#workflow-decisions) for the routes
and checks that determine whether the application can produce a notice.
