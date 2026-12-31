-- SPDX-License-Identifier: Apache-2.0
--
-- The messages each address was sent lately, one row for each accepted
-- message, for an access profile's `maximumMessagesPerRecipientPerDay`. A row
-- names no address, message or profile. The reference is an HMAC of the access
-- profile, the template id and the address under `audit.hashKeyRef`, which the database does
-- not hold, so a reader of this table cannot test guesses about an address.
-- Retention deletes a row once it is a day old.

CREATE TABLE messaging_recipient_counts (
    recipient_reference text NOT NULL
        CHECK (recipient_reference ~ '^hmac-sha256:[0-9a-f]{64}$'),
    accepted_at timestamptz NOT NULL
);

CREATE INDEX messaging_recipient_counts_reference_idx
    ON messaging_recipient_counts (recipient_reference, accepted_at);
CREATE INDEX messaging_recipient_counts_accepted_idx
    ON messaging_recipient_counts (accepted_at);
