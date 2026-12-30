-- SPDX-License-Identifier: Apache-2.0
--
-- The issuer a grant's recipient signs in with, when the token that recipient
-- presents names another one. A subject is unique only at the issuer that gave
-- it, so such a grant opens only for a call that proves both. A grant recorded
-- without one stays without one. A service does not sign in.

ALTER TABLE documents_grants
    ADD COLUMN grantee_sign_in_issuer text
        CONSTRAINT documents_grants_sign_in_issuer CHECK (
            grantee_sign_in_issuer IS NULL
            OR (grantee_sign_in_issuer <> '' AND grantee_kind = 'human')
        );
