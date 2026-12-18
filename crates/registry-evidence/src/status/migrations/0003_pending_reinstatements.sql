-- Pending reinstatements.
--
-- A hook or reconciliation that would lift a suspension is refused by the
-- transition table; the ledger records it here instead, and only an
-- operator approval applies it. A row names its entry, the requirement the
-- entry was issued for, the provenance of the source change and when it
-- was raised. Like every other table it holds no selector value, record
-- identifier or holder key.
--
-- At most one row per entry is open. The row closes when an operator
-- reinstates the entry (an approval or a direct reinstatement), when the
-- entry is revoked, or when a newer suspension of the entry is applied.
CREATE TABLE pending_reinstatements (
    pending_id uuid PRIMARY KEY,
    list_id text NOT NULL,
    idx integer NOT NULL,
    requirement_id text NOT NULL CHECK (octet_length(requirement_id) BETWEEN 1 AND 256),
    cause text NOT NULL CHECK (cause IN ('hook', 'reconciliation')),
    mapping_version integer NOT NULL CHECK (mapping_version > 0),
    reason_category text NOT NULL CHECK (reason_category ~ '^[a-z][a-z0-9-]{0,63}$'),
    event_id text CHECK (octet_length(event_id) BETWEEN 1 AND 256),
    source_revision bigint CHECK (source_revision > 0),
    package_revision text CHECK (octet_length(package_revision) BETWEEN 1 AND 256),
    event_source text CHECK (octet_length(event_source) BETWEEN 1 AND 256),
    run_id uuid,
    extract_digest bytea CHECK (octet_length(extract_digest) = 32),
    raised_at timestamptz NOT NULL,
    closed_at timestamptz,
    closed_by text CHECK (closed_by IN ('reinstated', 'revoked', 'suspended')),
    closing_transition_id uuid REFERENCES transitions (transition_id),
    CONSTRAINT pending_reinstatements_entry FOREIGN KEY (list_id, idx)
        REFERENCES allocations (list_id, idx),
    CONSTRAINT pending_reinstatements_closed
        CHECK ((closed_at IS NULL) = (closed_by IS NULL)),
    CONSTRAINT pending_reinstatements_hook_provenance CHECK (
        cause <> 'hook' OR (
            event_id IS NOT NULL AND source_revision IS NOT NULL
            AND package_revision IS NOT NULL AND event_source IS NOT NULL
            AND run_id IS NULL AND extract_digest IS NULL
        )
    ),
    CONSTRAINT pending_reinstatements_reconciliation_provenance CHECK (
        cause <> 'reconciliation' OR (
            run_id IS NOT NULL AND extract_digest IS NOT NULL
            AND event_id IS NULL AND package_revision IS NULL AND event_source IS NULL
        )
    )
);

CREATE UNIQUE INDEX pending_reinstatements_one_open ON pending_reinstatements (list_id, idx)
    WHERE closed_at IS NULL;
