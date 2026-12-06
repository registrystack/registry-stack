-- SPDX-License-Identifier: Apache-2.0
ALTER TABLE casework_review_requests
    ADD COLUMN title text CHECK (octet_length(title) BETWEEN 1 AND 1024);
