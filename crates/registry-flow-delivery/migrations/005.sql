-- SPDX-License-Identifier: Apache-2.0
-- The binding of an attempt is a plain digest of the whole request, for a
-- message with its address. While the request is stored it adds nothing. Once
-- the request is erased, a reader of this table could use the digest to test
-- guesses about the address. So the digest goes with the request. The key, the
-- first time and the tombstone stay, and they still recognise a repeat.
CREATE OR REPLACE FUNCTION flow_retire_delivery_children() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    UPDATE flow_delivery_attempts a SET receipt = 'null'::jsonb, binding = ''
        FROM flow_delivery_children c
        WHERE c.parent_key = OLD.operation_key AND c.child_key = a.operation_key;
    UPDATE flow_delivery_content f SET content = NULL,
        cleared_at = COALESCE(f.cleared_at, clock_timestamp())
        FROM flow_delivery_children c
        WHERE c.parent_key = OLD.operation_key AND c.child_key = f.operation_key;
    RETURN NULL;
END;
$$;

UPDATE flow_delivery_attempts SET binding = '' WHERE receipt = 'null'::jsonb;

-- An attempt that can still be asked for always keeps its digest.
ALTER TABLE flow_delivery_attempts ADD CONSTRAINT flow_delivery_attempts_bound
    CHECK (binding <> '' OR receipt IS NOT DISTINCT FROM 'null'::jsonb);
