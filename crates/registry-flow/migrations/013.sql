-- SPDX-License-Identifier: Apache-2.0
-- Names of the returned fields that rest on a value nobody confirmed. NULL on
-- a run with an output means that the run ended before this was kept.
ALTER TABLE flow_runs ADD COLUMN proposed text[];
INSERT INTO flow_migrations VALUES (13);
