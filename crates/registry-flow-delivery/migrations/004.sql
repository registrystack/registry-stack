-- SPDX-License-Identifier: Apache-2.0
-- A render can feed multiple stores or a branch with no store at all.
-- At terminal decision time, retire any remaining private bytes immediately.
-- A cancelled delivery may still need receipt reconciliation, never a PDF.
-- The inactive-access block permits only cancellation. Other blocks can resume.
CREATE FUNCTION flow_clear_ended_content() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    UPDATE flow_delivery_content f SET content = NULL, cleared_at = clock_timestamp()
    FROM flow_effects e JOIN flow_delivery_children c ON c.parent_key = e.operation_key
    WHERE e.run_id = NEW.run_id AND f.operation_key = c.child_key AND f.content IS NOT NULL;
    RETURN NULL;
END;
$$;

CREATE TRIGGER flow_clear_ended_content
    AFTER UPDATE OF ended_at, state, reason ON flow_runs
    FOR EACH ROW WHEN ((OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL) OR
        (NEW.state = 'blocked' AND NEW.reason = 'delivered-access-inactive'))
    EXECUTE FUNCTION flow_clear_ended_content();

-- A worker that finishes rendering late must not insert after cleanup.
-- Serialize this short local write with finalization on the same run lock.
CREATE FUNCTION flow_guard_staging() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    PERFORM 1 FROM flow_runs r JOIN flow_effects e USING (run_id)
        JOIN flow_delivery_children c ON c.parent_key = e.operation_key
        WHERE c.child_key = NEW.operation_key AND e.request <> '{}'::jsonb
          AND r.ended_at IS NULL
          AND (r.state <> 'blocked' OR r.reason IS DISTINCT FROM 'delivered-access-inactive')
        FOR SHARE OF r;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER flow_guard_staging BEFORE INSERT ON flow_delivery_content
    FOR EACH ROW EXECUTE FUNCTION flow_guard_staging();

UPDATE flow_delivery_content f SET content = NULL, cleared_at = clock_timestamp()
FROM flow_runs r JOIN flow_effects e USING (run_id)
    JOIN flow_delivery_children c ON c.parent_key = e.operation_key
WHERE f.operation_key = c.child_key AND f.content IS NOT NULL
  AND (r.ended_at IS NOT NULL OR (r.state = 'blocked' AND r.reason = 'delivered-access-inactive'));
