-- SPDX-License-Identifier: Apache-2.0
-- Bind a child to one reserved effect before dispatch. Do not infer
-- ownership from a recipient, a document ID or a mutable configuration.
CREATE TABLE flow_delivery_children (
    child_key TEXT PRIMARY KEY,
    parent_key TEXT NOT NULL REFERENCES flow_effects(operation_key)
);
CREATE INDEX flow_delivery_children_by_parent ON flow_delivery_children(parent_key);

-- The runtime sweeps a terminal effect by erasing its protected request.
-- Retire child payloads in that transaction. Keep the spent key, binding
-- and original clock. JSON null is a tombstone, distinct from SQL NULL
-- (an attempted operation with a reply still outstanding).
CREATE FUNCTION flow_retire_delivery_children() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    UPDATE flow_delivery_attempts a SET receipt = 'null'::jsonb
        FROM flow_delivery_children c
        WHERE c.parent_key = OLD.operation_key AND c.child_key = a.operation_key;
    UPDATE flow_delivery_content f SET content = NULL,
        cleared_at = COALESCE(f.cleared_at, clock_timestamp())
        FROM flow_delivery_children c
        WHERE c.parent_key = OLD.operation_key AND c.child_key = f.operation_key;
    RETURN NULL;
END;
$$;

CREATE TRIGGER flow_retire_delivery_children
    AFTER UPDATE OF request ON flow_effects
    FOR EACH ROW WHEN (OLD.request <> '{}'::jsonb AND NEW.request = '{}'::jsonb)
    EXECUTE FUNCTION flow_retire_delivery_children();
