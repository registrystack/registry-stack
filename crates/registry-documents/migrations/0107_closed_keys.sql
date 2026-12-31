-- SPDX-License-Identifier: Apache-2.0
--
-- An idempotency key its caller closed before it created anything. The row
-- names no resource, and the key stays spent whatever its expiry says, so a
-- request that arrives late creates nothing.

ALTER TABLE documents_idempotency ALTER COLUMN resource_id DROP NOT NULL;

-- Who closed the key, as the audit names the caller: a keyed digest. It counts
-- how many keys one caller closed lately.
ALTER TABLE documents_idempotency ADD COLUMN closed_by text;
ALTER TABLE documents_idempotency
    ADD CONSTRAINT documents_idempotency_closed_by_check
    CHECK ((resource_id IS NULL) = (closed_by IS NOT NULL));
CREATE INDEX documents_idempotency_closed_by_idx
    ON documents_idempotency (closed_by, created_at) WHERE closed_by IS NOT NULL;
