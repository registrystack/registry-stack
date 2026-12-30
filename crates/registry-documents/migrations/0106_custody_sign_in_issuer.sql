-- SPDX-License-Identifier: Apache-2.0
--
-- The issuer a person signs in with, for the custodian of a document and for
-- the one who reserved its version, when the token they present names another
-- issuer. A subject is unique only at the issuer that gave it. A row recorded
-- without one stays without one: it is about a person of the token's issuer.
-- A service does not sign in.

ALTER TABLE documents_documents
    ADD COLUMN custodian_sign_in_issuer text
        CONSTRAINT documents_documents_custodian_sign_in_issuer CHECK (
            custodian_sign_in_issuer IS NULL
            OR (custodian_sign_in_issuer <> '' AND custodian_kind = 'human')
        );

ALTER TABLE documents_versions
    ADD COLUMN actor_sign_in_issuer text
        CONSTRAINT documents_versions_actor_sign_in_issuer CHECK (
            actor_sign_in_issuer IS NULL
            OR (actor_sign_in_issuer <> '' AND actor_kind = 'human')
        );
