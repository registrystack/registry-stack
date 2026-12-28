-- SPDX-License-Identifier: Apache-2.0
-- A pre-upgrade reservation receipt may already have launched its upload.
-- Only a newly journalled reservation may open the one-use first upload.
ALTER TABLE flow_delivery_attempts ADD COLUMN first_upload_due boolean NOT NULL DEFAULT false;
