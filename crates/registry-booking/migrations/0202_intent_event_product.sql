-- SPDX-License-Identifier: Apache-2.0
--
-- The dispatcher renders the envelope at send time, including on a retry.
-- Keep the product that issued the intent with the row. Existing intents
-- and any predecessor writer omitting this column use the historical source.
-- New writers name Booking explicitly. The stored payload never changes.
ALTER TABLE scheduling_outbox
    ADD COLUMN event_product text NOT NULL DEFAULT 'scheduling'
        CHECK (event_product IN ('scheduling', 'booking'));
