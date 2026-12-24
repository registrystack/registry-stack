-- The suspended entries in list and index order, so a page of pending
-- reinstatements reads the suspended entries after its cursor and never
-- walks the valid ones between them.
CREATE INDEX allocations_suspended ON allocations (list_id, idx)
    WHERE status = 2;

-- The highest status pseudonym key version any process has started with. A
-- process whose current key has a lower version may record, look up and
-- commit nothing, because observations move entries to the newer key. The
-- rows already stored name the versions that earlier processes wrote with.
CREATE TABLE pseudonym_key_versions (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    highest integer NOT NULL CHECK (highest > 0)
);

INSERT INTO pseudonym_key_versions (highest)
SELECT max(version) FROM (
    SELECT max(pseudonym_key_version) AS version FROM allocations
    UNION ALL
    SELECT max(pseudonym_key_version) FROM observations
) AS stored
HAVING max(version) IS NOT NULL;
