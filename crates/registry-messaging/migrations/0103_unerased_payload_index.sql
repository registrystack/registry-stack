-- SPDX-License-Identifier: Apache-2.0
--
-- Retention finds the payloads it still has to erase among the payloads not
-- yet erased. An erased payload keeps its row until its message record is
-- deleted `retention.recordDays` after the terminal state, so without this
-- index every batch walked the terminal jobs oldest first past every payload
-- it had already erased. The index holds only the rows still carrying a
-- recipient, and shrinks as retention erases them.
--
-- The index is built inside the activation transaction, which blocks writes
-- to the payload table while it builds. The rows it holds are the payloads
-- of messages not yet past `retention.payloadDays`.
SET LOCAL lock_timeout = '5s';

CREATE INDEX messaging_message_payloads_unerased_idx
    ON messaging_message_payloads (message_id)
    WHERE erased_at IS NULL;
