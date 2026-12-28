-- SPDX-License-Identifier: Apache-2.0
-- Durations belong to the approving activation. A later deployment cannot
-- shorten an existing run's evidence or deduplication lifetime.
CREATE TABLE flow_retention (
    activation_id uuid PRIMARY KEY REFERENCES flow_packages,
    payload_seconds bigint NOT NULL CHECK (payload_seconds >= 60),
    history_seconds bigint NOT NULL CHECK (history_seconds >= 60),
    audit_seconds bigint NOT NULL CHECK (audit_seconds >= 60),
    backup_seconds bigint NOT NULL CHECK (backup_seconds >= 60)
);
ALTER TABLE flow_runs ADD COLUMN payload_erased_at timestamptz;
ALTER TABLE flow_runs ADD COLUMN history_erased_at timestamptz;
CREATE INDEX flow_expiry ON flow_runs (ended_at)
    WHERE ended_at IS NOT NULL AND (payload_erased_at IS NULL OR history_erased_at IS NULL);
INSERT INTO flow_migrations VALUES (4);
