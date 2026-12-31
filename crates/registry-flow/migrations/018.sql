-- SPDX-License-Identifier: Apache-2.0
-- A busy connection takes no attempt. Keep the retry interval across restarts.
ALTER TABLE flow_runs ADD COLUMN busy_retries smallint NOT NULL DEFAULT 0
    CHECK (busy_retries BETWEEN 0 AND 5);
INSERT INTO flow_migrations VALUES (18);
