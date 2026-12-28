# Operate a Registry Stack reference Helm installation

Use the installation's named Kubernetes context, Helm release and approved values for every operation. Keep a copy of the exact chart, image digests, artifact receipts, package, runtime inputs and binding names beside the backup. Keep credentials and private key material in your institution's controlled storage.

The commands below show the Base Registry Engine (BReg) procedure on the
reference K3s host. The BReg operator checks its ledger with `status`,
verifies its activation on `install` and `upgrade`, and adopts its database
claim on `adopt-restored`. Changes to serving state apply the full Helm release.
Check Coordinator, Messaging, the Document Store and Session with their own
procedures before enabling their serving values. Use the chart revision and images verified
for your installation. [Chart release target](helm/registry-stack/README.md#which-release-the-chart-targets) · [Tested scope](helm/registry-stack/README.md#tested-scope)

## Check health and diagnose failures

- Monitor the external HTTPS `/ready` of each BReg and Evidence instance and the App Kit `/health`. Check Casework's `/ready` endpoint. Alert on a TLS error, a non-200 response or approaching certificate expiry. Monitor from outside the node so ingress and DNS failures are visible.
- Run the operator's `status` command with the same arguments as `install` to check the ready database, active package and split-role activation ledger. Check Pod readiness, recent events and failed operation Job logs with `kubectl -n <namespace> get pods,jobs`, `kubectl -n <namespace> events` and `kubectl -n <namespace> logs job/<name> -c bregctl`. Keep diagnostics that name infrastructure or users within the operator environment.
- Monitor disk space and persistent-volume capacity, PostgreSQL replication and archive status if used, and app audit freshness. Use the installation's existing alerting channel and nominate a responder. The checks below can be called by the same scheduler.
- Probe Coordinator and Messaging on their private service listeners
  (default ports 8108 and 8107). The chart probes `/health` and `/ready`.
  Use the authenticated Coordinator `doctor` to inspect held runs, uncertain
  steps and admission or recovery holds. For Messaging, use
  `messagingctl status` to check the active package and inspect the journal
  for dispatch failures. If you configure a private metrics listener, watch
  Coordinator's oldest due work and holds, and Messaging's unknown dispatches. The chart's
  Services expose the application listeners only. [Coordinator health and doctor](../docs/site/src/content/docs/operate/coordinator.mdx#apply-and-start) · [Coordinator metrics](../docs/site/src/content/docs/operate/coordinator.mdx#watch-metrics) · [Messaging journal and metrics](../docs/site/src/content/docs/operate/messaging.mdx#watch-the-journal-and-metrics)
- Probe the Document Store on its private service listener (default port
  8116). The chart probes `/health` and `/ready`. Use the chart's `status`
  operation Job to check the active package. Its dead-letter commands are not
  chart operations, and the chart publishes no metrics port. [Document Store chart inputs](helm/registry-stack/README.md#document-store-input-contract) · [Deploy and operate the Document Store](../docs/site/src/content/docs/operate/documents.mdx#check-apply-and-start)
- Check the Session Pod's `/readyz` probe. The relay makes `/readyz` and
  `/healthz` available to the kubelet on Pod port 8081. Check the public HTTPS
  gateway separately with a browser sign-in, an allowed request and a denied
  request. The Pod probe checks the local listener, while the browser check
  exercises the issuer, gateway and routed application. [Session chart inputs and probes](helm/registry-stack/README.md#session-gateway-and-application-input-contract) · [Check a running Session service](../docs/site/src/content/docs/configure/session.mdx#4-runtime-calls-errors-and-sign-out)

## Recover an interrupted BReg create

If a serving process stops during a create, keep traffic closed. Prevent
the previous process from reconnecting and confirm its database sessions
have ended. A replacement Pod alone cannot establish this.

Match audit requests and responses by `correlation`. Preserve an unmatched
request and record the investigation separately. A missing response leaves
the commit uncertain. Check the register and the caller's records.

If the write is still intended and the replacement uses the same current
database, have the original caller repeat the exact request with the same
identity, body and `Idempotency-Key` within the
[receipt window](../docs/site/src/content/docs/operate/breg-retention.mdx#drop-expired-idempotency-responses).
This can create the record if the first transaction rolled back. Confirm
the record ID and revision and reconcile the new audit entries before
reopening traffic. Stop on `409` or `410`, a missing key or an uncertain
restore point. Reconcile against the authoritative records before deciding
whether another write is needed. A backup may predate both the write and
its receipt.

## Review function egress on Compose

The Compose function host uses an isolated bridge with a forward proxy
for HTTP and HTTPS. A compromised function can send out what it reads
through the proxy. Review the product data each function can read and any
private destination the deployment names. Keep those choices with the
installation inputs. The proxy's access log records decisions and HTTP
methods. [Compose egress policy](examples/business-registration/README.md#http-and-https-egress)

For an approved PostgreSQL or other TCP destination, record its certificate
DNS name, pinned IP address and port. The named relay carries traffic to
that destination. The client still verifies the certificate and authenticates
to the upstream service. A compromised function can send what it reads over
any relay it can use. [Compose named TCP destinations](examples/business-registration/README.md#connection-relays-and-tls)

## Check an unknown function outcome

A function can time out after a provider accepts a write.
Treat a lost or incomplete reply, `outcomeUnknown: true` or
`Registry-Function-Outcome: unknown` as unresolved.
Restarting the host cannot tell you what the provider did.

1. Pause calls to the affected function, including scheduled jobs, webhook
   deliveries and Coordinator dispatch. Allow in-flight calls to finish.
   After a restore, include every attempt between the recovery point and
   the time the original writers stopped.
2. Match the original request and any idempotency key to the handler's
   receipts or the provider's operation reference. Check each write with
   the receiving provider. A missing local receipt or an ordinary record
   search cannot prove that a write never happened.
3. If the provider accepted the write, use the handler's recovery procedure
   to record the result. For example, the [DHIS2 publisher](../products/platform/examples/service-previews/dhis2-publisher/README.md#recovery-rules)
   can report `confirmed` on its next scan when the stored values and writer
   match a pending receipt. If it reports `ownership-uncertain`, have the
   owner resolve the discrepancy before continuing.
4. Before retrying, check every write. The provider must have ruled out the
   original write or still deduplicate it under the same account and key.
   Keep the original caller, request and key. Check which key the handler
   actually sends downstream.
   For [Coordinator calls](../docs/site/src/content/docs/operate/coordinator.mdx#external-reads-and-commands),
   `service.invoke-function/v1` has no receipt lookup through `reconcile`.
   Check for automatic retries after HTTP 503. Use `retry-same` only if
   the run permits it before its deadline and the handler still deduplicates
   the original command. During a [Coordinator restore](../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore),
   keep dispatch off while the execution hold applies.
5. Record the decision and provider reference. Resume callers only when
   you can account for every affected write and queued retry. If evidence
   is missing or conflicts, keep the affected work paused and involve the
   service owner.

## Back up a consistent installation

Choose a recovery point and backup cadence with the service owner. The reference uses a brief maintenance window and encrypted Restic storage on a separate host or account. Restic runs on the server that holds the bundle, not on the backup host. Install it on the server and initialise the repository once with `restic init`. Set `RESTIC_REPOSITORY` to the repository location and `RESTIC_PASSWORD_FILE` to an owner-only file holding the repository password. Export both in the environment of every `snapshot`, `check-snapshot` and `restic restore` command. For a larger or continuously written database, use an institution-operated PostgreSQL point-in-time recovery service and [restore it as a physical copy](#restore-a-physical-copy). Rehearse a consistent restore of all participating state.

For a release with Coordinator, Messaging, the Document Store or Session,
close caller traffic and pause event producers and provider callbacks as
applicable. Stop Coordinator before the products it calls and allow
in-flight attempts to finish. Let Messaging finish in-flight sends and retain
evidence of any uncertain provider outcomes. Set `coordinator.serve`,
`messaging.serve` and `documents.serve` to `false` in the applied Helm values
for the maintenance window. The
operator's `stop` stops Session and the page and function host itself.
Confirm those Pods and any other release workloads outside the BReg stop
procedure are stopped before capture. Keep the approved serving values
with the recovery set. [Coordinator shutdown](../docs/site/src/content/docs/operate/coordinator.mdx#apply-and-start) · [Messaging shutdown](../docs/site/src/content/docs/operate/messaging.mdx#record-and-serve-the-package) · [Document Store backup](../docs/site/src/content/docs/operate/documents.mdx#back-up-the-document-store)

Include these inputs for every enabled component. Copy the retained audit
claims and keep the shipped audit archives with the recovery set. Record
the Coordinator, Messaging and Document Store runtime ConfigMap names and
keys, runtime and migration Secret names, package claims and digests, and
audit claims. Keep the migration Secrets for the apply Jobs. Coordinator serves only
the connections that were last applied. Another address in its runtime file needs its
`apply` Job, which refuses while open cases use the old one. [Coordinator and Messaging chart inputs](helm/registry-stack/README.md#coordinator-and-messaging-input-contract) · [Document Store chart inputs](helm/registry-stack/README.md#document-store-input-contract)

| Component | State and inputs to retain |
| --- | --- |
| Coordinator | Its PostgreSQL database and roles, all needed state-key versions, the stable admission key, audit key and stream, the exact immutable package and digest for every workflow, and the runtime and connection bindings those runs depend on. [Coordinator backup and restore](../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore) |
| Messaging | Its PostgreSQL database and roles, which preserve the queue, idempotency records, attempts and receipts, and its exact sealed package and digest. Keep the runtime and operator audit streams, their audit key, and the provider account, callback and caller bindings. Retain the provider evidence needed to investigate uncertain sends. [Messaging journal and metrics](../docs/site/src/content/docs/operate/messaging.mdx#watch-the-journal-and-metrics) · [Settle an unknown send](../docs/site/src/content/docs/operate/messaging.mdx#settle-an-unknown-outcome) |
| Document Store | Its PostgreSQL database and roles, which preserve custody records, grants, verification state, undelivered events and, with database storage, the document bytes. Copy its S3 bucket after the dump when the runtime file uses one. Keep its exact sealed package and digest, the runtime and operator audit streams, their audit hash key, and the verifier, hook and storage credentials. [Back up the Document Store](../docs/site/src/content/docs/operate/documents.mdx#back-up-the-document-store) |
| Session | The runtime file and its exact generated `envoy.json` as a pair, their ConfigMap names and keys, the pinned Session and Envoy images, upstream mappings, TLS and trust inputs, OIDC client registrations, and recovery material for the runtime Secrets. Keep the retained audit claim and audit hash key. If you serve the page and function host, keep its image and the exact frozen application bundle and digest. Back up Session's PostgreSQL database and retain its roles and matching sealing keys. Keep key material separately protected. [Session, gateway and application inputs](helm/registry-stack/README.md#session-gateway-and-application-input-contract) · [Stored sign-ins and sessions](../docs/site/src/content/docs/security/session.mdx#stored-sign-ins-and-sessions) |
| Functions | Back up any [service store and connection databases](helm/registry-stack/README.md#configure-function-connections) and their roles at the same recovery point. Keep the handler's receipts, caller and provider bindings, mapping revision and provider references to [check an unknown function outcome](#check-an-unknown-function-outcome). |

1. Drain callers, scheduled jobs, imports, outstanding notifications and partner endpoints that can write. Pause Casework, Evidence and other participants whose state you capture. Freeze identity administration if taking an identity backup. Write the BReg `status` JSON to a file while the release is ready, then run the operator's `stop`. Confirm serving Pods have terminated.

   `stop` turns off serving for BReg, App Kit, Casework and Evidence in the
   recorded Helm release, and for Session and the page and function host when
   the release enables them. It stops Session and the host first, so nothing
   serves in front of a stopped BReg. It waits for the release's Pods, so
   leave the other workloads stopped as described above. A retry preserves the recorded
   stopped values. `capture` refuses if any release Pod is still running at
   its checks before and after the dump.

   The subshell stops at the first failure. If `status` fails, `stop` does not run, and only the `.tmp` file is left, which the later steps do not read. The status file appears under its final name only after `status` succeeds.

   ```bash
   (
     set -euo pipefail
     sudo rm -f /srv/registry-directory/backup-status.json /srv/registry-directory/backup-status.json.tmp
     sudo install -m 600 /dev/null /srv/registry-directory/backup-status.json.tmp
     sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
       --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
       --release directory --database-id directory-db \
       --values /srv/registry-directory/inputs/values.json status \
       | sudo tee /srv/registry-directory/backup-status.json.tmp >/dev/null
     sudo mv /srv/registry-directory/backup-status.json.tmp /srv/registry-directory/backup-status.json
     sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
       --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
       --release directory --database-id directory-db \
       --values /srv/registry-directory/inputs/values.json stop
   )
   ```

2. Assemble a private directory. It holds the exact chart bindings, packaged code, runtime files, credential recovery material, and audit and authority stores. Copy the files from their owning storage, using its consistent snapshot or copy procedure. Keep TLS material, the App Kit PostgreSQL state and encryption key, and the issuer's signing keys and database in the recovery set. This applies to each one you operate. For an external issuer, record who owns its recovery. Verify that it preserves the issuer URL and subject mapping. Preserve the signer key versions through the signer's backup procedure. Back up the attachment bucket if used. BReg refuses a versioned bucket.

   On the reference single server, make a root-only directory for this backup, named like its bundle, and copy in the input directory and the BReg audit claim. `mkdir` refuses a name that already exists, so each backup starts from an empty directory. Copy the audit claim while serving is stopped.

   ```bash
   sudo mkdir -m 0700 /srv/registry-directory/backup-01-files
   sudo cp -a /srv/registry-directory/inputs /srv/registry-directory/backup-01-files/inputs
   sudo cp -a /var/lib/registry-stack/storage/directory/directory-audit /srv/registry-directory/backup-01-files/audit
   ```

   This copies the BReg inputs, including their TLS material, and the audit store. Add the other items above that you operate. The PostgreSQL CA key stays off the server with your other CA keys, and step 4 keeps the receipt off-host.
3. Dump each application database into the bundle. Include one `--database` per database on the reference PostgreSQL instance, including Coordinator, Messaging and the Document Store when present. Capture databases on other instances with their own backup procedures at the coordinated recovery point. Record the role names and permissions to recreate before restore. The bundle manifest states what it leaves out: the persistent volumes behind the BReg audit and package claims, and any attachment or object storage. Copy their files into the `--files` directory to keep them with the bundle. In this example, run with a Kubeconfig that can administer the reference PostgreSQL Pod. The bundle is readable only by root, so run `snapshot` with the same privilege.

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/state_bundle.py \
     capture --kube-context default --namespace directory \
     --release directory --database registry_breg \
     --status-file /srv/registry-directory/backup-status.json \
     --files /srv/registry-directory/backup-01-files \
     --output /srv/registry-directory/backup-01
   ```

   `capture` checks the status file against the BReg state in the database it dumps. It refuses a report from another activation or installation. If the BReg database is not `registry_breg`, name it with `--breg-database`. `capture` reads each dump back in full and refuses one it cannot read.

4. Archive the verified bundle to the Restic repository you initialised. Supply its credentials through protected files or the institution's secret manager. Keep the receipt off-host with the installation record. `snapshot` refuses an existing receipt path before it writes to the repository.

   ```bash
   sudo env RESTIC_REPOSITORY=sftp:backup@backup.example.org:/srv/restic \
     RESTIC_PASSWORD_FILE=/root/restic-password \
     python3 deploy/state_bundle.py snapshot --bundle /srv/registry-directory/backup-01 \
     --receipt /srv/registry-directory/backup-01-receipt.json
   sudo env RESTIC_REPOSITORY=sftp:backup@backup.example.org:/srv/restic \
     RESTIC_PASSWORD_FILE=/root/restic-password \
     python3 deploy/state_bundle.py check-snapshot \
     --receipt /srv/registry-directory/backup-01-receipt.json --max-age-hours 26
   ```

5. When the backup is for routine operations, reopen the deployment by running `install` again with the same chart and values. `stop` does not undo itself, and `install` refuses values that differ from the installed ones. Reopening activates no package, so it needs no `--operator-reference`.

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
     --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
     --release directory --database-id directory-db \
     --values /srv/registry-directory/inputs/values.json install
   ```

   Configure the freshness check with your backup window. It reads the archived manifest, checks its digest and verifies when the database was captured. Re-archiving a bundle keeps its original capture time. A restore drill also reads and verifies the archived data.

   Use values matching the maintenance release for this BReg reopen, with
   the other workloads you stopped still off. Then reapply their serving
   values and verify the receiving products before resuming Coordinator and
   reopening callers. `install` starts Session and the page and function host
   last, after the products it starts are ready. Confirm all participating audits and
   external backup references separately. The BReg receipt identifies the
   BReg activation and the bundle manifest. Rehearse restoring the complete
   recovery set, including anything kept outside the bundle.

For K3s control-plane recovery, take and export an embedded-etcd snapshot and protect the matching K3s server token. The application bundle separately protects the PostgreSQL data and mounted volumes. [K3s backup and restore](https://docs.k3s.io/datastore/backup-restore)

## Upgrade a release

Read the target [Registry Stack release notes](https://github.com/registrystack/registry-stack/releases) and rehearse on an isolated restored copy before the maintenance window. Rebuild the other product packages against the exact active baseline and rebuild App Kit with the matching client. Rebuild the BReg package against the exact active baseline only when the target release's `bregctl plan` with the active package does not report `pending: false` with `appliesUnattended: true`, which happens when the release changes the tables BReg's engine owns, computes other row policies, or no longer rebuilds the active package to the same bytes; otherwise the new image is the whole BReg step. Build the BReg successor with `bregctl test --baseline-package <active package>` and `bregctl package --baseline-package <active package>`. Keep `project.version`, because BReg refuses a changed version for the life of the database. A change other than a compatible addition needs a reviewed migration. Follow the [BReg reviewed migration procedure](https://docs.registrystack.org/operate/breg-changes/). For Casework or Scheduling versions that require a fresh database, follow the product's cutover procedure and preserve the source database for reconciliation.

For a composed release, stage the other products as described under
[Upgrade participating products](#upgrade-participating-products). Keep
Coordinator, Messaging and the Document Store off in both the current Helm
release and the BReg target values. Complete the product activation checks before enabling their
workloads and verify their readiness before reopening callers. `upgrade`
stops Session and the page and function host before BReg and starts them
after the products are ready, so they can stay on in the target values.

A successor package's plan and apply Jobs run the target BReg image with the
active release's runtime file. Crossing the move to stable format
identifiers, the target BReg refuses the active `v1alpha1` runtime, so upgrade
in two passes. First run `upgrade` with the target image and a `v1` runtime
that keeps the active package and its digest, after the checks in
[Move to stable format identifiers](../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-to-stable-format-identifiers).
That pass activates nothing. Then upgrade to the successor package with the
steps below.

An upgrade from v0.62.0 or earlier to v0.63.0 or later needs one more input.
The target BReg requires `listener.tlsTermination`, and the active runtime file
lacks it. The v0.62.0 Pods refuse that member, so do not change their ConfigMap.
Run the commands of step 1 up to the last `mv`. Before `prepare_local.py`, run
this block in the same shell. It adds the members to the successor's runtime
file, writes the active runtime file with the same members to a ConfigMap of its
own, and names that ConfigMap for the plan and apply Jobs:

```bash
sed -i '/^listener:$/a\  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private' "$NEW/runtime.yaml"
sed "s/$NEW_DIGEST/$OLD_DIGEST/" "$NEW/runtime.yaml" > "$NEW/active-runtime.yaml"
kubectl create configmap directory-runtime-v1-target --from-file=runtime.yaml="$NEW/active-runtime.yaml" \
  --dry-run=client -o json | jq '.immutable = true' |
  KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl --context default --namespace directory create -f -
jq '.breg.operation.activeRuntimeConfig = {configMapName: "directory-runtime-v1-target"}' \
  "$NEW/values.json" > "$NEW/values.json.new"
mv "$NEW/values.json.new" "$NEW/values.json"
```

Keep `breg.operation.activeRuntimeConfig` in the values after the upgrade. `install`,
which starts the registry again after a backup, refuses values that differ from
the recorded ones. In step 1 of the next upgrade, remove it from the
successor's `values.json` with `jq 'del(.breg.operation.activeRuntimeConfig)'`.
After that upgrade, delete the ConfigMap.

1. Retain the previous chart, exact image digests, package claim, config and Secrets. Stage the successor package in a new read-only claim, with versioned runtime inputs that name the successor digest. On the reference single server, copy the private input directory to `/srv/registry-directory/successor` and replace its package. Set the successor digest in `runtime.yaml` and `values.json`, and the target release's BReg image digest in `values.json`. Give the runtime ConfigMap and package claim new versioned names. Then run `prepare_local.py` with the copy. Run the block as root. `NEW_BUILD` holds the successor package, with its `package-digest` and [`policy-roles.json`](README.md#prepare-and-start-breg) files, after you check it with `sha256sum -c`. `TARGET_MANIFEST` is the target release's `registry-stack-<tag>-release-manifest.json` release asset, verified as [`release/VERIFY.md`](../release/VERIFY.md) describes. Its `breg` image entry gives the digest.

   ```bash
   IN=/srv/registry-directory/inputs
   NEW=/srv/registry-directory/successor
   NEW_BUILD=/srv/registry-directory/build-2
   TARGET_MANIFEST=/srv/registry-directory/registry-stack-v0.53.0-release-manifest.json
   umask 077
   install -d -m 0700 "$NEW"
   cp -a "$IN/." "$NEW/"
   OLD_DIGEST=$(cat "$IN/package-digest")
   NEW_DIGEST=$(cat "$NEW_BUILD/package-digest")
   NEW_BREG_IMAGE=$(jq -er '[.images[], .distribution_components[]?.images[]]
     | map(select(.name == "breg"))[0].digest | select(test("^sha256:[0-9a-f]{64}$"))' "$TARGET_MANIFEST")
   rm -r "$NEW/package" "$NEW/package-digest"
   cp -a "$NEW_BUILD/package" "$NEW_BUILD/package-digest" "$NEW_BUILD/policy-roles.json" "$NEW/"
   sed -i "s/$OLD_DIGEST/$NEW_DIGEST/" "$NEW/runtime.yaml" "$NEW/values.json"
   jq --arg image "$NEW_BREG_IMAGE" '.breg.image.digest = $image
     | .breg.runtimeConfig.configMapName = "directory-runtime-v2" | .breg.package.existingClaim = "directory-package-v2"' \
     "$NEW/values.json" > "$NEW/values.json.new"
   mv "$NEW/values.json.new" "$NEW/values.json"
   env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/prepare_local.py \
     --kube-context default --namespace directory --release directory \
     --inputs "$NEW"
   ```

   Preparation leaves existing objects whose inputs are unchanged and refuses a changed object under an existing name. PostgreSQL keeps its previous `pg_hba.conf` rules until it restarts or reloads. Check whether the target release changes `deploy/postgres/postgres.yaml` with `git diff <active tag> <target tag> -- deploy/postgres/postgres.yaml`. If it prints a change, restart PostgreSQL after preparation with `kubectl --namespace directory rollout restart statefulset/registry-postgres`. Wait for `kubectl --namespace directory rollout status statefulset/registry-postgres`. Allow for a short database interruption.
2. Pause callers and take a new backup. Check its receipt against the encrypted repository. The operator checks that it identifies the active installation and activation and that its capture is inside the backup window. If the operator refuses with a backup-age message, take a newer backup. If your recovery policy allows an older one, pass `--max-backup-age-hours` with that limit to `upgrade`. The default is 26 hours. Pass `--operator-reference` with the change or ticket reference for the upgrade. BReg records a keyed hash of it with the activation, so its runtime audit profile must be keyed. BReg refuses the activation otherwise, after the operator has stopped serving, so check the profile before the window. The reference also appears in the operation Job's arguments until the Job expires, so use a ticket ID, not personal data. An upgrade that keeps the active package, such as a configuration or image change, activates nothing and needs no reference. Supply the target chart values to the operator.

   ```bash
   sudo env RESTIC_REPOSITORY=sftp:backup@backup.example.org:/srv/restic \
     RESTIC_PASSWORD_FILE=/root/restic-password \
     python3 deploy/state_bundle.py check-snapshot \
     --receipt /srv/registry-directory/backup-01-receipt.json --max-age-hours 26
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
     --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
     --release directory --database-id directory-db \
     --values /srv/registry-directory/successor/values.json \
     upgrade --backup-receipt /srv/registry-directory/backup-01-receipt.json \
     --operator-reference CHANGE-1235
   ```

3. Verify the intended ledger transition, HTTPS readiness, and a previously known authorised record or transaction. Exercise an allowed and a denied request. Resume callers when each participating component is ready.
4. Once you accept the upgrade, make the successor the input directory, so later backup, stop, install and upgrade commands read the active package and values. Keep the previous inputs under a versioned name with the other items step 1 retains. `mv -T` refuses to move a directory into an existing one.

   ```bash
   sudo mv -T /srv/registry-directory/inputs /srv/registry-directory/inputs-v1
   sudo mv -T /srv/registry-directory/successor /srv/registry-directory/inputs
   ```

The operator supplies the active runtime config, or the one that `breg.operation.activeRuntimeConfig` names, and the active package to BReg, mounts the candidate separately, and checks the exact successor plan before stopping old Pods. It runs apply with the candidate digest, then starts the target workloads after the ledger and doctor checks pass. It refuses migrations that require product-specific backup bindings. Use the [BReg reviewed migration procedure](https://docs.registrystack.org/operate/breg-changes/) for those changes.

### Resolve an interrupted upgrade

Before a BReg successor can change the database, the operator saves an immutable ConfigMap named `<release>-operator-upgrade` in the release namespace. It records the database, predecessor activation, candidate package and digests of the local chart with effective values and the backup receipt. Grant the operator ConfigMap get, create and delete permissions in the release namespace, in addition to the permissions listed under [Isolate customers](#isolate-customers). Helm readiness completes the operation and clears the record.

If the upgrade stops with a record still present, inspect the Job, the BReg ledger and Helm's status. If an earlier Helm command stopped before it finished, every operator command refuses to run and names the last deployed revision. Once no Helm command or operator is running, roll Helm back to that revision with traffic closed, then run the same `upgrade` again. Run `upgrade` again with the original chart, values, predecessor backup receipt and `--operator-reference`, even if Helm already recorded the successor. The operator checks the recorded inputs. It does not recheck the receipt's age, because the record binds the retry to that receipt.

The operator holds a Lease, `<release>-operator-lock`, while it runs and renews it every 20 seconds. It renews the Lease once as soon as it holds it and again before each change, and stops if either of those renewals fails, so a Role that cannot update Leases is refused before any change. A background renewal that finds the Lease gone or held by another operation also stops the run before its next change. A renewal failure that begins during a long step is not caught until that step ends: another operation can take the Lease over after its duration while that step's Helm apply still runs. Treat the stopped run as an interrupted upgrade and resolve it as this section describes. When the API server refuses a Lease request as Forbidden, the `Cannot acquire Lease` refusal names the Lease verbs the Role needs and quotes the kubectl error. It deletes the Lease when it finishes, so the Role also needs `delete` on Leases. The operator does not check `delete` before the first change. Without it the command runs to the end, then reports that the Lease was not released, and the next command waits about a minute for it to expire. When another command holds the Lease and still renews it, or takes it first, the command stops with `Cannot acquire Lease <release>-operator-lock` before any change. Let the other command finish, check that none of the release's operation Jobs is still running, and run the command again. If the operator process is killed or loses the API server, the Lease expires about a minute after its last renewal. The next command waits that minute, takes the Lease over, waits for any `breg-operation` or `coordinator-operation` Job of the release that is still running, and continues, so run `upgrade` again. When a Job's outcome is uncertain, for example a failed Job whose report cannot be read, the operator keeps the Lease without an expiry and names the Job in it. It does the same when a Job left by an earlier command is still running at the end of the `--timeout`. The Lease then stays held after that Job completes, so a person must release it as described next. The retry then reports that the Lease is held for that Job. The read-only `status` command takes the same Lease (and releases it on exit), so read the Job's report with `kubectl logs job/<name> --container bregctl` instead. Confirm that no operator process or operation Job is running, delete only that Lease with `kubectl delete lease <release>-operator-lock`, and run `upgrade` again. If the upgrade had already finished, the operator says so without changing deployment or database state (it still runs its read-only verification Jobs). After a completed BReg activation, it verifies the direct successor in the ledger and resumes Helm without repeating the migration. If the record is already gone and Helm reports the successor deployed, verify the completed release and ledger. Use a backup of the current activation for a separate configuration or image upgrade.

After a restore, use this section only to settle the activation. Then run `adopt-restored`, not `upgrade`: [Restore to a clean target](#restore-to-a-clean-target) · [Restore a physical copy](#restore-a-physical-copy).

If BReg already committed before this operator recorded its inputs, keep traffic closed. Use your reviewed recovery procedure with the original verified chart and values, or the paired backup. Finish any interrupted upgrades before switching to this operator.

If BReg still holds a maintenance target, keep traffic closed. Run the product's read-only `bregctl migration reconcile` for the exact pinned target and inspect the result before taking the product's prescribed transition. A manual Job render uses `breg.operation.kind=reconcile` and the same `breg.operation.candidate` claim and digest as the failed apply. Render it from the deployed values with the target image. If the target values name `breg.operation.activeRuntimeConfig`, set `breg.runtimeConfig` to that value, because the chart does not read it for a manual render. Verify that the Job finished and the activation ledger is ready before removing an abandoned operator Lease. Inspect its exact identity and Jobs before deleting it.

To abandon an upgrade before any database change, match the ready ledger activation to the predecessor in the upgrade record. Verify that Helm is still on the predecessor and no Job or Helm operation is running or uncertain. With other operator activity stopped, remove only that release's upgrade ConfigMap and use the previous verified package and values. A Helm revision only restores Kubernetes objects. For an incompatible committed database change, recover the paired application, database, authority and audit state from the chosen snapshot. Account for writes made after that point.

### Include Coordinator in a reviewed service bundle

Declare Coordinator in the service project and provide its reviewed
`runtime.yaml` to `deploy/helm_service_bundle.py --coordinator-runtime`.
Stage the exact pinned workflow packages on the read-only Coordinator claim
and provision its separate database roles before install. The generator
records the workflow set digest from the runtime's package pins. Set
`coordinator.runtimeConfig.configMapName` to a new name for the immutable
runtime ConfigMap. Keep credentials in the existing runtime and migration
Secrets. If the browser needs the workflow API, declare the Session module
with a dedicated Coordinator audience and include its loopback relay target.

Use the Coordinator image from the same release as the chart. The reviewed
initial Job runs `coordinatorctl apply --initial-only --operator-reference`,
which earlier images refuse.
The operator checks the reviewed database and workflow set before it
activates a fresh deployment. An immutable activation receipt binds the
reviewed bundle to the precise activation ID. If initial apply committed
but the receipt is missing, the operator can recover it from the matching
retained Job's successful apply report. Keep that Job and its Pod logs until
the receipt exists. If the evidence is unavailable or the active ID differs,
leave the front closed and use the Coordinator recovery procedure.
A bundle reopens only the connections that were last applied. If the Coordinator
runtime file has others, `install` refuses at the plan, before it stops a service.

The initial apply Job has a fixed name and does not expire, so a failed one
blocks the next `install`. Inspect its outcome. Confirm that
`deployment-status` shows no activation, then delete only that Job with
`kubectl delete job <name>` and run `install` again with the same bundle.
If `deployment-status` shows an activation, do not delete the Job: it is
the recovery evidence described above.

The Coordinator activation records the operator reference as a keyed hash,
as a BReg activation does, so an `install` that activates Coordinator needs
`--operator-reference`, even when BReg only reopens its active package.

The operator checks
`deployment-status`, then waits for Coordinator readiness before it opens
the public front. Use authenticated `coordinatorctl doctor` for diagnostics.

`stop` closes the front first and waits for Coordinator Pods and
ReplicaSets to go away before removing the products Coordinator calls.
If that wait fails, the dependencies stay up. Diagnose the terminating
workload and retry with the same bundle. Keep the durable state and package
inputs when reopening. Use the ordinary product procedure for workflow
replacements and database restores.

### Upgrade participating products

Use the target release's verified image digests and matching tools and
clients. Check the product's compatibility notes for the versions you are
crossing, then stage versioned configuration, Secrets and new read-only
package claims as needed. Keep the previous exact inputs and a backup of
each affected product. The Helm chart is a reference deployment. Rehearse
the composed cutover and recovery on isolated infrastructure before relying
on them. [Verify a release](../release/VERIFY.md) · [Chart release target](helm/registry-stack/README.md#which-release-the-chart-targets) · [Tested scope](helm/registry-stack/README.md#tested-scope)

Render the Coordinator, Messaging and Document Store operations as separate
named Jobs. Keep
their operation flags off in the serving values, and retain the operation
reports before the Jobs expire. [Coordinator and Messaging chart Jobs](helm/registry-stack/README.md#coordinator-and-messaging-input-contract)

- **Coordinator.** Keep the original bindings for live runs. If the target
  changes a retained binding, such as the Casework review request binding,
  follow its compatibility instruction for finishing or cancelling the
  affected runs on the previous release before applying the new packages.
  With serving off, use the Coordinator chart Jobs for `plan`, `apply` and
  `deployment-status`. Run the authenticated `doctor` after starting the
  service, and check its holds before reopening admissions. [Coordinator changelog](../products/coordinator/CHANGELOG.md) · [Change workflows](../docs/site/src/content/docs/operate/coordinator.mdx#change-the-workflows)
- **Messaging.** Pause senders and let their outstanding retries settle.
  Preserve provider bindings for queued messages and review any provider
  changes before activation. With serving off, use the Messaging chart Jobs
  for `plan`, `apply` and `status`, then start with the package the ledger
  names active. Verify readiness and the dispatch journal before resuming
  senders. [Messaging changelog](../products/messaging/CHANGELOG.md) · [Change the active Messaging package](../docs/site/src/content/docs/operate/messaging.mdx#record-and-serve-the-package)
- **Document Store.** Let owning systems finish their uploads, then set
  `documents.serve: false` and wait until the Pod has gone: `apply` fails
  without activating while an old Pod holds a verification, erasure or
  object-storage lock. Use the Document Store chart Jobs for `plan`, `apply`
  and `status`, then start with the package the ledger names active. Verify
  readiness before reopening callers. [Document Store changelog](../products/documents/CHANGELOG.md) · [Change the project](../docs/site/src/content/docs/operate/documents.mdx#change-the-project)
- **Session.** With the executable matching the target Session image,
  generate and verify the gateway from the target runtime file. Stage both
  together with the pinned Envoy image and the matching upstream and TLS
  values. Run one replica. Before the first v0.60.0 deployment,
  [configure the Session database](../docs/site/src/content/docs/configure/session.mdx#set-up-the-session-database).
  Tell users they must sign in again once. Later restarts preserve sessions
  and pending sign-ins with the same database and sealing keys. A stop can
  lose queued revocations, so the issuer's token lifetime still applies. For deliberate
  browser sign-out while Session is running, use a top-level form POST to
  `/session/sign-out`. The issuer ends its own browser session if it honours
  the end-session request. Verify a fresh sign-in and protected requests
  through the new gateway once its upstreams are ready.
  [Generate the chart's Session inputs](helm/registry-stack/README.md#generate-the-runtime-file-and-gateway-from-the-compose-source) · [Session browser sign-out](../docs/site/src/content/docs/configure/session.mdx#4-runtime-calls-errors-and-sign-out) · [Session revocation after restart](../docs/site/src/content/docs/security/session.mdx#accepted-residuals)

## Restore to a clean target

These steps restore a bundle that `state_bundle.py` captured. For a base
backup, a point-in-time recovery, a storage snapshot or a promoted standby,
follow [Restore a physical copy](#restore-a-physical-copy).

After any restore, the first start is always `adopt-restored`, never
`install` or `upgrade`. Only `adopt-restored` claims the restored database
before BReg serves it.

For a composed release, follow [Restore participating products](#restore-participating-products)
alongside the BReg steps. Keep Coordinator, Messaging, the Document Store
and Session off in the values used for BReg adoption. Adoption applies the supplied serving
values when its BReg checks pass. It refuses values that serve Messaging unless
`--confirm-messages-settled` states that the messages that waited in the backup
are settled.

1. Fence the original installation and all writers. Keep its data available for reconciliation and remove its ability to serve or reconnect to the protected database. Record who confirmed fencing and how.
2. Restore the chosen snapshot into a private directory with `restic restore <snapshot-id> --target /srv/registry-directory/restored`, with `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` set. Restic keeps the bundle's original absolute path under the target. A bundle captured at `/srv/registry-directory/backup-01` therefore restores to `/srv/registry-directory/restored/srv/registry-directory/backup-01`. Verify it against the receipt you kept off-host. The bundle and receipt are readable only by root, so run `verify` with `sudo`. The check refuses a bundle whose manifest differs from the receipt.

   ```bash
   sudo python3 deploy/state_bundle.py verify \
     --bundle /srv/registry-directory/restored/srv/registry-directory/backup-01 \
     --receipt /srv/registry-directory/backup-01-receipt.json
   ```

   Prepare storage and the same versioned chart inputs on the target, in the original namespace. The database URLs, the PostgreSQL server certificate's DNS names and the namespace selectors contain it. On the reference single server, copy the recovered inputs into `/srv/registry-directory/restored`, next to the Restic tree. Step 5 reads `values.json` from there.

   ```bash
   sudo cp -a /srv/registry-directory/restored/srv/registry-directory/backup-01/payload/installation/inputs/. /srv/registry-directory/restored/
   ```

   In another namespace, make these edits in the copy. Reissue the PostgreSQL server certificate with the certificate commands in the [deployment guide](README.md#prepare-and-start-breg), the new namespace in its DNS name. Bring the PostgreSQL CA key from where you keep it, set `CA_KEY` to its path, and move it off the server again afterwards. Change the host in both database URLs. Change the `dependencyEgress` `namespaceSelector` in `values.json`. Run the block as root, with `NS` set to the new namespace, and use that namespace in every later command.

   ```bash
   IN=/srv/registry-directory/restored
   NS=directory-restore
   CA_KEY=/root/ca/pg-ca.key
   umask 077
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$IN/pg-server.key"
   openssl req -new -key "$IN/pg-server.key" -subj "/CN=registry-postgres" -out "$IN/pg-server.csr"
   printf 'subjectAltName=DNS:registry-postgres.%s.svc.cluster.local\n' "$NS" > "$IN/pg-server.ext"
   openssl x509 -req -in "$IN/pg-server.csr" -CA "$IN/breg-runtime/database-ca" -CAkey "$CA_KEY" \
     -CAserial "$IN/pg-ca.srl" -CAcreateserial -days 365 -sha256 -extfile "$IN/pg-server.ext" -out "$IN/pg-server.crt"
   sed -i "s/\.directory\.svc\./.$NS.svc./" "$IN/breg-runtime/runtime-database-url" "$IN/breg-migration/migration-database-url"
   jq --arg ns "$NS" \
     '.breg.networkPolicy.dependencyEgress[0].to.namespaceSelector.matchLabels["kubernetes.io/metadata.name"] = $ns' \
     "$IN/values.json" > "$IN/values.json.new"
   mv "$IN/values.json.new" "$IN/values.json"
   ```

   On the reference single server use `prepare_local.py --for-restore` to prepare an empty database and the roles. For an existing cluster, prepare a new empty database and recreate the exact roles there, including the policy roles `bregctl provision --package` creates for the active package. Keep ingress traffic closed.
3. Restore each dump into its empty target. The tool refuses a database with existing application objects and restores each dump in one transaction.

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/state_bundle.py \
     restore-database --kube-context default --namespace directory \
     --bundle /srv/registry-directory/restored/srv/registry-directory/backup-01 \
     --receipt /srv/registry-directory/backup-01-receipt.json \
     --database registry_breg --target registry_breg
   ```

4. Restore authority, TLS, identity and application state from the recovery set. Preserve the full surviving audit stream and shipped archive, including entries newer than the database backup. Continue the audit from that history and append the adoption and recovery entries. If the original host and unexported audit tail are lost, retain the available checkpoint audit and document the missing interval. Verify the issuer origin, signing-key continuity and OIDC client registration. Keep App Kit's state encryption key with its database. Use the same package digest and logical database and instance IDs. Restore filesystem ownership before starting a workload.
5. Run the operator's `claim-status` command with the restored values. A logical restore shows the prior claim. Adopt the copy after the original is permanently fenced. Adoption starts serving with the restored values' Ingress, so keep traffic closed at DNS or the firewall until acceptance. Record the change or ticket reference for the recovery in your own change log, because adoption takes none. On the isolated target, point DNS or a staging resolver at the new ingress for validation.

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
     --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
     --release directory --database-id directory-db \
     --values /srv/registry-directory/restored/values.json \
     adopt-restored --confirm-original-fenced \
     --backup-receipt /srv/registry-directory/backup-01-receipt.json
   ```

   Before it adopts anything, the operator reads the restored database's status. It refuses unless the status is ready and the database ID matches `--database-id` and the receipt. The activation must match the receipt. The package must match the receipt and the package in `values.json`. Two backups of the same activation look the same to this check, so pass the receipt you used in step 3.

   If adoption stops, run the same command again. If Helm had already started BReg, the command refuses. Run `stop`, then the same command. The operator claims the copy again before BReg serves it. If the claim already names the database and is not newer than the backup, the operator refuses: the database is a physical copy, the database URLs still name the original, or the clock of the database server is behind the backup host.

6. Verify HTTPS, an authorised record and a denied request, previous audit entries, and one post-restore write and readback. Verify sign-in before reopening ingress and callers. If Session provides sign-in, verify it during the gateway recovery below. Open traffic after the applicable checks pass. Record measured recovery time and the recovered point in time.

### Restore a physical copy

**Not run on a cluster yet.** The project has tested these steps and the
one-time Job in them with stand-ins for Kubernetes and the database, and with
the rendered chart. It has not run them on a Kubernetes cluster or with a real
physical restore. Rehearse them on a spare cluster with your own backup before
you depend on them.

A physical copy is a base backup, a point-in-time recovery, a storage snapshot
or a promoted standby. It brings back the whole PostgreSQL server, so every
product database on it returns to the same moment. PostgreSQL describes the
restore itself: [base backup](https://www.postgresql.org/docs/17/app-pgbasebackup.html) ·
[point-in-time recovery](https://www.postgresql.org/docs/17/continuous-archiving.html) ·
[standby servers](https://www.postgresql.org/docs/17/warm-standby.html).
`state_bundle.py` takes no part in it, so there is no backup receipt.

A physical copy keeps the identity of its original, and BReg cannot tell them
apart. Import authorities that you closed after the recovery point are open
again in the copy. `adopt-restored --physical-copy` ends them before BReg
serves. The first start is always this command, never `install` or `upgrade`.

#### Run a one-time Job

The chart has no operation Job for some commands in these steps, for example
`bregctl history erase` and `messagingctl messages park-restored`. Run each one
as a one-time Job. The function below renders the chart's `status` Job from your
values and replaces its command. The Job therefore has the product's image,
runtime file, Secrets, audit volume and network policy, and the label that
[PostgreSQL admits](README.md#enable-other-components). For BReg it also mounts
the Secret `directory-one-time`, if you created it, for a file that a command
reads.

Use a root shell in the directory where you run the operator, and set `VALUES`
to the values file from step 3:

```bash
NS=directory
VALUES=/srv/registry-directory/inputs/values.json

# one_time_job breg|messaging NAME COMMAND [OPTION...]
one_time_job() {
  local product=$1 name=$2 job="directory-registry-stack-$1-$2" state
  shift 2
  /usr/local/lib/registry-stack/helm template directory deploy/helm/registry-stack \
    --namespace "$NS" --values "$VALUES" \
    --set breg.serve=false,appKit.serve=false,casework.serve=false \
    --set session.serve=false,application.serve=false \
    --set "$product.operation.enabled=true,$product.operation.kind=status" \
    --set-string "$product.operation.name=$name" \
    --show-only "templates/$product-operation-job.yaml" |
    k3s kubectl create --dry-run=client -f - -o json |
    jq 'if .kind == "List" then .items[] else . end
      | if .kind != "Job" then . else .spec.template.spec |= (
          (.containers[0].args |= map(if . == "status" then $ARGS.positional[] else . end))
          | (.volumes[] | select(.name == "migration-secret-source")) |= {
              name, projected: {defaultMode: .secret.defaultMode, sources: [
                {secret: {name: .secret.secretName}},
                {secret: {name: "directory-one-time", optional: true}}]}}
        ) end' --args -- "$@" |
    k3s kubectl create -f - || return
  until state=$(k3s kubectl -n "$NS" get job "$job" -o jsonpath='{.status.conditions[*].type}') &&
    [[ "$state" == *Complete* || "$state" == *Failed* ]]; do
    sleep 2
  done
  k3s kubectl -n "$NS" logs "job/$job" --all-containers
  k3s kubectl -n "$NS" delete networkpolicy "$job" --ignore-not-found
  [[ "$state" == *Complete* ]]
}
```

The function prints the command's JSON report and returns an error when the Job
fails. Give each Job a new name of at most 30 lowercase letters, digits and
hyphens. Leave out `--runtime-config` and `--format`, because the Job already
has them.

#### Restore and adopt the copy

1. Fence the original first. Stop it and all writers, and make sure that none
   of them can reach the copy. Record who confirmed this and how.

   If you restore the database under the existing release, first set
   `coordinator.serve`, `messaging.serve` and `documents.serve` to `false` in
   the applied Helm values. `stop` does not stop these products, and fails
   while one of their Pods runs. Then run the operator's `stop`, and replace
   the database only after it succeeds. From then on, keep `breg.serve: false`
   in every Helm apply that you run by hand.

   A Pod on a lost server never ends. Confirm that the server is off, then
   remove the node or the Pod from Kubernetes.
2. Restore the server on the same PostgreSQL major version. `pg_upgrade` gives
   it another system identifier, and `--physical-copy` then refuses the copy.
   Finish the recovery or promote the standby, so that the copy accepts writes.
   The copy holds no files outside PostgreSQL: restore authority, TLS, identity
   and application state, and keep the surviving audit stream, as step 4 of
   [Restore to a clean target](#restore-to-a-clean-target) describes.
3. Prepare the values and check the copy. Use the values file that stages the
   package active at the recovery point. This can be an older package than the
   one Helm records, for example the one in `inputs-v1/values.json`. Use that
   file in every command below. Keep Coordinator, Messaging, the Document Store
   and Session off.

   A copy and its original show the same activation, so check the database URLs
   too. The host in both URLs, runtime and migration, must be the copy. Then
   run the operator's `status` while the original is off, and compare
   `activationId` with your backup record.

   If the ConfigMap `<release>-operator-upgrade` exists, an upgrade was
   interrupted before the restore. Its `previousActivationId` is the activation
   that the upgrade started from. Delete the ConfigMap when `status` shows that
   activation. Another activation means that the recovery point is older, or
   that the upgrade had already changed the database. Check it against your
   backup record before you delete the ConfigMap.
4. While BReg is stopped, [repeat what the backup undid](../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#repeat-what-the-backup-undid).
   Step 5 starts BReg at once, so this is your only chance before it serves and
   sends.

   - **Erasures.** Do them first. The copy uses revision numbers again, so after
     anyone saves new data an old request can also erase that data. An erasure
     also stops the waiting BReg hook deliveries of the revisions it erases. Put
     the request files in the one-time Secret, with one `--from-file` for each.
     Preview each erasure, compare it with your ticket, and then apply it:

     ```bash
     k3s kubectl -n "$NS" create secret generic directory-one-time --from-file=/root/erase-001.json
     one_time_job breg erase-001-preview history erase --request-file /etc/breg-secrets/erase-001.json
     one_time_job breg erase-001-apply history erase --request-file /etc/breg-secrets/erase-001.json --apply
     k3s kubectl -n "$NS" delete secret directory-one-time
     ```

   - **Waiting hooks.** BReg sends every waiting delivery as soon as it serves,
     also when the receiver got it after the recovery point. List them with
     `one_time_job breg hooks-001 hook list --limit 100`. The `eventId` is the
     `webhook-id` that the receiver got. If the receiver already has it and
     `discardEligible` is `true`, discard the delivery. It is then never sent:

     `one_time_job breg discard-001 hook discard --event-id '<eventId>' --delivery-id '<deliveryId>' --expected-generation '<generation>'`

     The list shows at most 100 deliveries. List again after you discard some.
     If it stays full, you cannot see the others before BReg sends them.
   - **External projections.** If BReg uses them, check whether you must
     [purge them](../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#after-a-physical-restore).
     Preview it with
     `one_time_job breg purge-001 external-projection purge --projection '<id>'`,
     then run it with a new name and `--apply`.
   - **Messaging.** Mark the waiting messages. The Messaging image in your values
     must be v0.63.0 or later for this command:

     `one_time_job messaging park-001 messages park-restored --accepted-before "$(date -u +%Y-%m-%dT%H:%M:%SZ)"`

     `acceptedLater` must be `0`. Then run it with a new name and `--apply`, and
     [settle the messages](../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#mark-messages-that-may-have-left).
     Messaging stays off in step 5, so you can also do this later, but before
     Messaging starts.
5. Decide whether you accept what goes out again. The chart cannot hold a
   restored BReg or Casework back. As soon as they serve:

   - BReg sends every waiting delivery that you did not discard.
   - Casework sends every waiting result. No command lists or discards them
     first.

   Each delivery keeps its `webhook-id`. A receiver that does not drop a
   `webhook-id` it already has acts on the delivery twice. Ask the owner of each
   receiver, and do not continue until you can accept this.

   Keep traffic closed at DNS or the firewall, then adopt the copy:

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
     --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
     --release directory --database-id directory-db \
     --values /srv/registry-directory/inputs/values.json \
     adopt-restored --confirm-original-fenced --physical-copy
   ```

   The operator checks the database ID, that the active package is the staged
   one, and that the activation is ready. Without a receipt it cannot check
   which backup the copy came from, whether the recovery reached the point you
   wanted, or whether the Secrets name the original by mistake. It prints this
   with the activation it found, and does not wait for an answer.

   The operator then always claims the copy again before BReg serves it. This
   supersedes every open import authority and holds the Record timers.

   If the command stops, run it again. If Helm had already started BReg, the
   command refuses. Run `stop`, then the same command. The command waits for
   the Pods of the release to end, and refuses when one still runs after
   `--timeout` seconds, 300 by default.
6. Do what needs a serving or adopted BReg. First reconcile what other systems
   received after the recovery point, and recover the reviews that BReg or
   Casework lost, as [Repeat what the backup undid](../docs/site/src/content/docs/operate/advanced/back-up-and-restore.mdx#repeat-what-the-backup-undid)
   describes. Then open again the import authorities you still need, with
   `bregctl import-authority open` as a one-time Job. You cannot do this before
   step 5, because adoption ends every open authority. Last, look at the Record
   timers with `one_time_job breg timers-001 timer status` and
   [resume them](../docs/site/src/content/docs/configure/breg-record-timers.mdx#inspect-and-control-timer-work).
   They stay on hold until you do.

   When the Messaging messages are settled,
   [turn Messaging on](#turn-messaging-on-after-a-restore). Keep
   `messaging.serve: false` until then.
7. Start Coordinator only with `--recovery-only`, place the restore hold, which
   also closes new runs, and keep it until you can account for every request.
   [Coordinator restore order and holds](../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore)

Continue with step 6 of [Restore to a clean target](#restore-to-a-clean-target)
and with [Restore participating products](#restore-participating-products).

### Restore participating products

1. Fence the original workloads and writers before restoring their state.
   Restore the paired databases, roles, keys, exact immutable inputs and
   audit streams while traffic stays closed. Restore issuer identity and
   signing continuity, and verify receiving products' state and retained
   receipts before allowing Coordinator to dispatch to them.
   For Functions, restore the service store and connection databases with
   the matching bundle and provider bindings. Keep callers paused while you
   [check each unknown function outcome](#check-an-unknown-function-outcome).
2. Keep the Messaging worker off and outbound delivery fenced while you
   compare the recovered queue and receipts with the caller's records and
   the provider's evidence, especially sends after the recovery point. An
   older backup can make work appear queued after the provider accepted it.
   Use the product's inspection and settlement procedures for recorded
   `unknown` outcomes. Keep delivery fenced if you cannot account for work
   that could be sent again. [Operate messages](../docs/site/src/content/docs/operate/messaging.mdx#operate-messages) · [Settle an unknown send](../docs/site/src/content/docs/operate/messaging.mdx#settle-an-unknown-outcome)
   When the messages are settled, [turn Messaging on](#turn-messaging-on-after-a-restore).
3. Before you serve the Document Store, set `cleanup.erasure: paused` in its
   runtime file and keep its callers closed. Keep the audit stream written
   since the backup: it records the grant revocations and document removals
   the restored database lacks. Have each original caller repeat them, and
   with S3 storage delete the objects no restored row names. Then set
   erasure to `active` and restart it. [Restore the Document Store](../docs/site/src/content/docs/operate/documents.mdx#restore-from-a-backup)
4. Start Coordinator in `--recovery-only` mode under operator control. The
   chart's normal serving Deployment starts an ordinary worker, so leave it
   off during reconciliation. Place the restore hold, reconcile external
   effects using original-key receipts, and follow the runbook to release
   execution only when the evidence permits it. Release the separate
   admission hold only when the full spent-key history is established and
   the prior deployment is fenced. [Coordinator restore order and holds](../docs/site/src/content/docs/operate/coordinator.mdx#back-up-and-restore)
5. Once the issuer and the gateway's required upstreams are ready, start
   the single Session Pod with the recovered, matching runtime and gateway
   inputs. Check the Pod probe, sign in again and verify public routing and
   audit continuity before reopening access. [Session chart inputs](helm/registry-stack/README.md#session-gateway-and-application-input-contract) · [Check a running Session service](../docs/site/src/content/docs/configure/session.mdx#4-runtime-calls-errors-and-sign-out)

### Turn Messaging on after a restore

Do this only when the messages that waited in the backup are marked and settled.
The `upgrade` command below does not ask for it.

An adopted installation needs a new backup, because the earlier ones hold the
state before the adoption. Use that backup to turn Messaging on:

1. Follow steps 1 to 4 of [Back up a consistent installation](#back-up-a-consistent-installation)
   with Messaging still off. Use new names for the bundle and its receipt.
   Skip step 5 and leave the release stopped.
2. Set `messaging.serve` to `true` in the values file. Change nothing else.
3. Run `upgrade` with the new receipt. It keeps the active package, so it needs
   no `--operator-reference`. It starts BReg and Messaging.

   ```bash
   sudo env KUBECONFIG=/etc/rancher/k3s/k3s.yaml python3 deploy/stack_operator.py \
     --helm-bin /usr/local/lib/registry-stack/helm --kube-context default --namespace directory \
     --release directory --database-id directory-db \
     --values /srv/registry-directory/inputs/values.json \
     upgrade --backup-receipt /srv/registry-directory/backup-02-receipt.json
   ```

`state_bundle.py capture` reads the databases from the PostgreSQL Pod in the
release namespace, so these steps need PostgreSQL in the cluster. For a
physical copy on PostgreSQL outside the cluster, adopt the copy a second time.
Do this before step 6 of [Restore a physical copy](#restore-a-physical-copy),
because the second adoption also ends every open import authority and holds the
Record timers:

1. Run the operator's `stop`.
2. Set `messaging.serve` to `true` in the values file. Change nothing else.
3. Run the command in step 5 of [Restore a physical copy](#restore-a-physical-copy)
   again, with `--confirm-messages-settled` added at the end. It starts BReg and
   Messaging. If it stops after Messaging started, set `messaging.serve` to
   `false` in the applied Helm values before you run `stop` and the command
   again. `stop` does not stop Messaging itself.

## Renew certificates

Use a new versioned application TLS Secret and update the Helm values through the guarded upgrade path. For the reference PostgreSQL workload, put the renewed leaf and key in the input directory, then rerun preparation with `--postgres-tls-secret registry-postgres-tls-v2` and the original namespace and release. The StatefulSet starts a Pod with the new certificate. Keep the chosen Secret name in the preparation command for that installation. Allow for a short database interruption on one server. When changing the CA, first deploy client trust for both roots and renew the leaf. Remove the previous root after every client verifies the new chain.

## Isolate customers

Use a separate namespace and Helm release per deployment. Give each one its own PostgreSQL roles and databases, audit claims, identity clients, signing keys, bucket credentials and backup permissions. Give operators access only to their scope. In the release namespace, the operator needs these permissions as well as those Helm needs to apply the chart. It reads and lists Pods, Deployments and ReplicaSets, creates, reads and lists Jobs and reads their logs, creates, reads, updates and deletes Leases, creates, reads, lists, patches and deletes NetworkPolicies, and creates, reads and deletes ConfigMaps for its upgrade record, the Coordinator activation receipt and the reviewed bundle's ConfigMaps. `kubectl patch` reads the NetworkPolicy before it patches it, so a Role without `get` on NetworkPolicies is refused. To limit the Lease rules to the operator's lock, grant `create` on Leases in a rule without `resourceNames` (Kubernetes cannot check the name of an object being created), and `get`, `update` and `delete` in a second rule with `resourceNames: [<release>-operator-lock]`. Apply Restricted Pod Security and verify enforced NetworkPolicies. Use separate clusters for customers who need independent administration or stronger workload isolation.
