-- SPDX-License-Identifier: Apache-2.0
-- A ledger serves one institution and project. Old ownership rows preserve
-- the first admission scope even when the replacement renames its trigger.
CREATE UNIQUE INDEX flow_one_active_package ON flow_packages ((true)) WHERE NOT closed;
CREATE TABLE flow_exclusive_targets (
    activation_id uuid NOT NULL REFERENCES flow_packages,
    trigger_id text NOT NULL,
    admission_scope text NOT NULL,
    provider text NOT NULL,
    action text NOT NULL,
    destination text NOT NULL,
    business_key text NOT NULL,
    released_at timestamptz,
    PRIMARY KEY (activation_id, provider, action)
);
CREATE UNIQUE INDEX flow_provider_action ON flow_exclusive_targets(provider,action)
    WHERE released_at IS NULL;
CREATE UNIQUE INDEX flow_destination_action ON flow_exclusive_targets(destination,action)
    WHERE released_at IS NULL;
INSERT INTO flow_migrations VALUES (3);
