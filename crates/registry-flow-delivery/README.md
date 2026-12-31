# Delivery recovery and content lifetime

Flow keeps rendered files in its private delivery journal. A process, its
normal output and the execution history carry references and digests. Each
store step has its own reservation and upload identities. Two steps can select
the same confirmed render, including through a one-to-one projection. Both
stores must independently satisfy their installed custody bindings. The
Document Store verifies each version under its own policy.

The host follows the checked routes for the current store's outcome. It keeps
the bytes while another store on a possible route needs the same render.
A final ready or rejected store clears them. A render with no storage consumer
clears them after staging. If a later decision bypasses storage, the terminal
transaction clears any remaining bytes. This includes cancellation, withdrawal,
a cancelled notice awaiting a late report and the block for delivery after
access became inactive. A recoverable interruption or denial preserves the
exact staging needed for authorized reconciliation. Replaying a cleared render
returns its original reference and cannot restore its bytes.

## Recover a letter or an email

After a lost answer Flow looks for the first request. A letter is found in this
journal. An email is found in Notifications, by its key. Only an answer that no
receipt exists permits the same request again, inside the original window. A
timeout, a server error or an unclear answer never does. If two workers receive
a PDF, the first one kept is the letter.

Cancelling settles the key for ever. For an email Notifications closes it. For a
letter the journal gets a closed row, and a slow worker can then keep no letter.
Document Store closes the key of a store or an access step in the same way. What
it already took stays there.

## Recover a reservation

A missing local receipt leads to a read of the owner's record for the original
actor, key and body. A grant also requires a live check of the same version
and current access. An absent receipt alone confers no authority to retry.
A protected repeat requires the worker's approved policy and original recovery
window. Before repeating, the adapter checks again for a delayed receipt.

For a one-attempt certificate, a found reservation can still be awaiting its
first upload. Lookup only observes that status. The worker must separately
authorize the upload, recheck access and record the `owner-upload` audit
event. The adapter verifies the saved reservation, reads its live version and
claims the original upload once before sending content. An interrupted attempt
after that claim allows lookup only. If the owner never confirms the outcome,
inspect the original reservation with the custodian. Reconciliation cannot
create another reservation, change the reader or extend the recovery window.

## Upgrade an installed host

Quiesce admissions and stop all prior workers on the ledger. Preserve the
protected database, original installations and pinned packages. Use
`flow-host migrate` before planning, applying or serving. The host checks the
digest of every private migration. The additive `handoff-upload-v1` migration
treats a pre-existing reservation receipt as potentially uploaded. It grants no
new upload attempt. A missing receipt is recoverable through the owner read.
`handoff-terminal-v1` clears bytes for previously ended runs and prevents a
late writer from staging them again. Neither migration changes operation keys
or restarts recovery clocks. An earlier build may already have cleared bytes
for an unfinished second store. The migration cannot reconstruct those files.
Investigate such a run against owner receipts before any separate remedy.
`handoff-spent-v1` removes the request digest of every attempt whose request
was erased, because the digest of a message covers its address. The spent key
stays, so a repeat is still recognised. The serving login needs the permission
to change that column, and `flow-host migrate` grants it.

Follow the [runtime guide](../registry-flow/README.md) for prior deployments,
retention and operator reconciliation.

## Check with disposable owners

Use the [integration prerequisites](../../products/flow/integration/README.md).
From the repository root, point `FLOW_BIN_DIR` at one matching set of installed
tools and `FLOW_PG_BIN` at the PostgreSQL server tools. Run both checks.

```sh
python3 -u products/flow/integration/render_reuse.py --bin-dir "$FLOW_BIN_DIR"
python3 -u products/flow/integration/render_reuse.py --bin-dir "$FLOW_BIN_DIR" --certificate-loss
```

The first check loses successful replies, restarts Flow and verifies two
distinct ready versions of the same PDF. A separate rejected request ends
before the second store. Both terminal runs have empty staging. The second
check loses the reservation, upload, grant and message replies in the original
certificate project. It checks the owner's receipts and exact version, the
worker's separate upload authorization and one delivery.
