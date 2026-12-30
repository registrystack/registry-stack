-- SPDX-License-Identifier: Apache-2.0
-- A legacy retryable marker did not distinguish an absent receipt from
-- transport failure. Revalidate it by lookup under the original binding.
UPDATE flow_effects SET phase='unknown' WHERE phase='retryable';

-- Preserve deduplication after payload erasure. The row keeps
-- an unkeyed hash of the business key, so a short key can be guessed from it.
CREATE TABLE flow_business_identities (
    provider text NOT NULL,
    action text NOT NULL,
    destination text NOT NULL,
    key_digest text NOT NULL,
    run_id uuid NOT NULL REFERENCES flow_runs,
    step text NOT NULL,
    PRIMARY KEY (provider, action, key_digest),
    UNIQUE (destination, action, key_digest),
    UNIQUE (run_id, step)
);

-- A renamed event start still owns the original subscriber's admissions.
CREATE TABLE flow_event_scopes (
    activation_id uuid NOT NULL REFERENCES flow_packages,
    trigger_id text NOT NULL,
    source text NOT NULL,
    event_name text NOT NULL,
    admission_scope text NOT NULL,
    PRIMARY KEY (activation_id, trigger_id)
);
CREATE INDEX flow_subscriptions ON flow_event_scopes(source, event_name);
INSERT INTO flow_migrations VALUES (5);
