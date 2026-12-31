-- SPDX-License-Identifier: Apache-2.0
--
-- An idempotency key its caller closed before it created anything. The row
-- names no resource, and the key stays spent whatever its expiry says, so a
-- request that arrives late creates nothing.

ALTER TABLE documents_idempotency ALTER COLUMN resource_id DROP NOT NULL;
