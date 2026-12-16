-- SPDX-License-Identifier: Apache-2.0
--
-- Freeze the register audience and party together at reservation. Earlier
-- custody records identify no party, even when they name a principal.
ALTER TABLE documents_documents
    ADD COLUMN party_register text CHECK (party_register <> ''),
    ADD COLUMN party uuid,
    ADD CONSTRAINT documents_party_binding CHECK ((party_register IS NULL) = (party IS NULL));
