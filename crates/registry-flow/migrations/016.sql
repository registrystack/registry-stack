-- SPDX-License-Identifier: Apache-2.0
-- The revisions that only checks have added, up to and including quiet_to.
-- quiet_from is the first one of them since a request was last sent.
-- quiet_for_stop does not count a send either.
ALTER TABLE flow_runs
    ADD COLUMN quiet_from bigint,
    ADD COLUMN quiet_for_stop bigint,
    ADD COLUMN quiet_to bigint;
-- The revision of the run in which a request was settled. A person who has read
-- an earlier one does not know the result.
ALTER TABLE flow_effects ADD COLUMN settled_revision bigint;
INSERT INTO flow_migrations VALUES (16);
