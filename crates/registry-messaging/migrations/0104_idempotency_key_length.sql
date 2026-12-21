-- Widen Messaging idempotency key column check to match the shared 256-byte limit.
DO $$
DECLARE
    constraint_name text;
BEGIN
    SELECT c.conname INTO constraint_name
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE t.relname = 'messaging_idempotency'
      AND pg_table_is_visible(t.oid)
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) LIKE '%idempotency_key%128%';
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE messaging_idempotency DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

ALTER TABLE messaging_idempotency
    ADD CONSTRAINT messaging_idempotency_key_length
        CHECK (octet_length(idempotency_key) BETWEEN 1 AND 256);
