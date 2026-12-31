-- SPDX-License-Identifier: Apache-2.0
-- The cases of one person, newest first. source_key is the keyed reference of
-- whoever started the run. It stays when the content is erased.
CREATE INDEX flow_runs_own_order ON flow_runs (source_key, admitted_at DESC, run_id DESC);
INSERT INTO flow_migrations VALUES (17);
