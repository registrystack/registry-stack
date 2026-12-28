-- SPDX-License-Identifier: Apache-2.0
CREATE TABLE flow_extension_migrations (
    id text PRIMARY KEY,
    digest text NOT NULL,
    installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE flow_runs ADD COLUMN producer jsonb;
INSERT INTO flow_migrations VALUES (2);
