-- An explicitly prevented key has no message, receipt, raw caller, key or
-- request hash. A key erased by normal retention never acquires this proof.
ALTER TABLE messaging_idempotency
    ADD COLUMN prevention_binding text
        CHECK (prevention_binding IS NULL OR (
            prevention_binding ~ '^sha256:[0-9a-f]{64}$'
            AND erased_at IS NOT NULL AND message_id IS NULL
        ));
