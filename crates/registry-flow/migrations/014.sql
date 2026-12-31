-- SPDX-License-Identifier: Apache-2.0
-- One signed call context names the person of one run. Its identifier is
-- random and says nothing about the person. Rows go when the context expired.
CREATE TABLE flow_used_contexts (
    trust_domain text NOT NULL,
    context_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (trust_domain, context_id)
);
CREATE INDEX flow_used_contexts_expiry ON flow_used_contexts (expires_at);
INSERT INTO flow_migrations VALUES (14);
