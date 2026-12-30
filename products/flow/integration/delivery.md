# Configuring independent delivery activities

The disposable journey builds a Flow project for a single authorized machine caller. It uses real Document Generation, Documents and Notifications services and a loopback gateway. No external recipients are contacted. Run the scripts from the repository root with the Python environment and local dependencies used by the hosted Flow checks.

```sh
python3 products/flow/integration/delivery_runs.py --project "$EMPTY_DIRECTORY" --case combined
"$FLOW_BIN_DIR/flow" check "$EMPTY_DIRECTORY" --format json
```

Choose `letter`, `mail`, `sms`, `archive`, `grant` or `combined`. Each command emits a BPMN process, `flow.yaml` and only the selected source and owner contracts. The project, provider exports and installation declare `capabilityVersion: 2`. Review the provider bytes before pinning them. An installation grant selects one entry per exact settings tuple under `operations.<operation>.variants`. Each entry contains `settings` and `delivery`. Keep the endpoint, audience, role, access profile and credential reference on the operation or provider. Never put contact values or credentials into process data.

Use the `configuration` function in `delivery_runs.py` as a worked example with the disposable owners. The settings use strings. Set `delivery.type` in each variant to select the operation.

| `delivery.type` | Settings | Installation details |
| --- | --- | --- |
| `render` | `documentType`, `template`, `version`, `locale` | Pin the active Document Generation package digest. Map each permitted template field to one named input under `data`. Supply `issuedAt` separately. The Document Generation document type selects the template. |
| `store` | `policy`, `custodian` | Pin the policy id, version and digest. Bind the physical custodian and `contentRole` to an exact checked origin. For Casework set `fileField` and pass that result's exact version id as `content`. A repeated field requires a unique version match. Pass an application reference and optional label. |
| `grant` | `policy`, `selector`, `expiryHours`, `granteeKind` | Pin the policy, physical custodian and protected `directory`. Use `documentRole` to bind a prior store's exact document and version. For existing Documents versions omit this role and pin both identifiers in the authorized directory entry. No phone number is needed. |
| `message` | `sender`, `template`, `version`, `locale`, `evidence`, `selector` | Map typed scalar inputs under `data`, use a protected `directory`, and select `email`, `smtp`, `sms` or `sms-reports`. Only `sms-reports` supports `delivered` evidence. A notice using a stored document requires `access` with the exact grant and document roles, expiry hours, custodian and policy. |

A directory contains `entriesRef` and `entriesDigest` for one protected JSON array. Each entry binds a process, application, selector and recipient to either the verified machine issuer and subject or an event source and object type. A message entry also needs one channel-specific address. The owner checks the exact document and live grant again before submitting a document notice and on the delivery report. A withdrawn or expired grant cannot be restored by a late delivery.

The collection example uses `member` as the required unique row identity, a closed item schema, four rows and 2,048 bytes. Configure installation `workLimits` when using collections. The combined fixture binds both render settings to the same storage operation and binds the reporting SMS to the applicant's grant by a named evidence role. An extra field, mismatched step, changed credential identity, altered directory or mismatched protected receipt cannot substitute for the authorized projection.

## Hosted checks

Use a private working directory, disposable local PostgreSQL tools, and binaries built from the same revision. The script starts and stops its own services. The combined check with `--loss` drops every successful owner mutation reply, restarts Flow and counts each actual owner mutation and exact receipt read. The `--scenario` cases change only the disposable gateway and owner configuration.

```sh
run_delivery_check() {
  python3 products/flow/integration/delivery_runs.py --bin-dir "$BIN_DIR" \
    --flow-bin-dir "$FLOW_BIN_DIR" --postgres-bin-dir "$POSTGRES_BIN_DIR" "$@"
}
for fixture in letter mail sms archive grant combined
do
  run_delivery_check --case "$fixture" || exit 1
done
run_delivery_check --case combined --loss
for outcome in failed cancelled delivery-expired unknown
do
  run_delivery_check --case sms --scenario "$outcome" || exit 1
done
run_delivery_check --case combined --scenario late-revoked
python3 products/flow/integration/notification_recovery.py --bin-dir "$BIN_DIR" \
  --flow-bin-dir "$FLOW_BIN_DIR" --postgres-bin-dir "$POSTGRES_BIN_DIR"
```

The notification recovery check exercises both workers with the same SMS template and reporting gateway. In the v2 case the worker loses the acceptance and recovers it after the send deadline. It waits for the report across a second restart. The gateway must see one message.

To follow a letter that waits for the daily limit of its address:

```sh
python3 products/flow/integration/message_limit_runs.py --bin-dir "$BIN_DIR" \
  --flow-bin-dir "$FLOW_BIN_DIR" --postgres-bin-dir "$POSTGRES_BIN_DIR"
```

The check moves the first acceptance into the past instead of waiting a day.

The `unknown` case verifies an unresolved dispatch and checks the gateway attempt count over the observation interval. It does not settle the message. A store can recover an uncertain reservation or grant through the typed read-only receipt routes. Upload recovery starts from the owner's document version view. Only a protected dispatch may send bytes. Prior installations keep their existing handoff tables and serialization.
