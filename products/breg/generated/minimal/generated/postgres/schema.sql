CREATE SCHEMA IF NOT EXISTS registry_data;
CREATE SCHEMA IF NOT EXISTS registry_source;
CREATE SCHEMA IF NOT EXISTS registry_derived;
CREATE SCHEMA IF NOT EXISTS registry_context;
CREATE OR REPLACE FUNCTION registry_context.evaluation_date()
              RETURNS date
              LANGUAGE sql
              STABLE
              SECURITY INVOKER
              AS $breg_function$
                  SELECT NULLIF(current_setting('registry.evaluation_date', true), '')::date
              $breg_function$;
CREATE TABLE registry_data."breg_e_contact_67133dce65a54144" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_contact_email_81e3bc296a8eee9d" varchar(254) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_contact_email_81e3bc296a8eee9d") >= 1), "breg_f_contact_jurisdiction_2f8e3324037bb7f5" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_contact_jurisdiction_2f8e3324037bb7f5") >= 1), "breg_f_contact_name_65097df652ed4b63" varchar(160) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_contact_name_65097df652ed4b63") >= 1));
CREATE INDEX "breg_bi_contact_jurisdiction_6ecfaabece6ae5ff" ON registry_data."breg_e_contact_67133dce65a54144" ("breg_f_contact_jurisdiction_2f8e3324037bb7f5", record_id);
ALTER TABLE registry_data."breg_e_contact_67133dce65a54144" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_contact_67133dce65a54144" FORCE ROW LEVEL SECURITY;
CREATE VIEW registry_source."contact"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_contact_name_65097df652ed4b63" AS "name", "breg_f_contact_email_81e3bc296a8eee9d" AS "email", "breg_f_contact_jurisdiction_2f8e3324037bb7f5" AS "jurisdiction"
                    FROM registry_data."breg_e_contact_67133dce65a54144"
                   WHERE record_lifecycle = 'active';
