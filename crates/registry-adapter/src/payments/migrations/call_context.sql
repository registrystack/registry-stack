DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_constraint
        WHERE conrelid = 'adapter_payment_events'::regclass
          AND conname = 'adapter_payment_events_call_context_check'
    ) THEN
        ALTER TABLE adapter_payment_events ADD COLUMN call_context jsonb;
        ALTER TABLE adapter_payment_events
            ADD CONSTRAINT adapter_payment_events_call_context_check
            CHECK (call_context IS NULL OR (jsonb_typeof(call_context) = 'object' AND octet_length(call_context::text) <= 4096));
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_constraint
        WHERE conrelid = 'adapter_payment_events'::regclass
          AND conname = 'adapter_payment_events_trace_id_check'
    ) THEN
        ALTER TABLE adapter_payment_events
            ADD COLUMN IF NOT EXISTS trace_id text,
            ADD CONSTRAINT adapter_payment_events_trace_id_check
            CHECK (trace_id IS NULL OR (trace_id COLLATE "C" ~ '^[0-9a-f]{32}$' AND trace_id <> repeat('0', 32)));
    END IF;
END
$$;
