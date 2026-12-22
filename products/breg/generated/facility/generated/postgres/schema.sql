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
CREATE TABLE registry_data."breg_e_directory_entry_7749c98ffacfd2fa" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_directory_entry_email_52312bfceceb72d2" varchar(254) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_directory_entry_email_52312bfceceb72d2") >= 1), "breg_f_directory_entry_jurisdiction_07920d2f3781053a" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_directory_entry_jurisdiction_07920d2f3781053a") >= 1), "breg_f_directory_entry_name_670ab7df6d39437e" varchar(160) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_directory_entry_name_670ab7df6d39437e") >= 1));
CREATE TABLE registry_data."breg_e_facility_675cdbdae206c49c" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_facility_address_line_9fdc255005a3f27d" varchar(240) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_address_line_9fdc255005a3f27d") >= 1), "breg_f_facility_city_6448672b8c1dc624" varchar(120) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_city_6448672b8c1dc624") >= 1), "breg_f_facility_facility_code_fcdd21b7440c580b" varchar(64) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_facility_code_fcdd21b7440c580b") >= 1), "breg_f_facility_jurisdiction_3f30c6f43d727a01" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_jurisdiction_3f30c6f43d727a01") >= 1), "breg_f_facility_name_dd4952476d0a98c0" varchar(200) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_name_dd4952476d0a98c0") >= 1), "breg_f_facility_postal_code_ea103f5772628647" varchar(24) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_postal_code_ea103f5772628647") >= 1), "breg_f_facility_status_9d25f0af6dd3af59" text COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK ("breg_f_facility_status_9d25f0af6dd3af59" IN ('active', 'inactive')));
CREATE TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_facility_assignment_facility_7e20b6ef1c1e3c53" uuid NOT NULL, "breg_f_facility_assignment_jurisdiction_3d2151082481a455" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_facility_assignment_jurisdiction_3d2151082481a455") >= 1), "breg_f_facility_assignment_operator_a1c886577b591b54" uuid NOT NULL);
CREATE TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_operator_jurisdiction_dbc56c1b79599a92" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_operator_jurisdiction_dbc56c1b79599a92") >= 1), "breg_f_operator_operator_code_3694ef0a22200362" varchar(64) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_operator_operator_code_3694ef0a22200362") >= 1), "breg_f_operator_status_270775d5b9b0abba" text COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK ("breg_f_operator_status_270775d5b9b0abba" IN ('active', 'inactive')));
ALTER TABLE registry_data."breg_e_facility_675cdbdae206c49c" ADD CONSTRAINT "breg_rk_facility_03fcee9becbbddde" UNIQUE (record_id, record_lifecycle);
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ADD COLUMN record_reference_lifecycle text COLLATE pg_catalog.pg_c_utf8
                     GENERATED ALWAYS AS (CASE WHEN record_lifecycle = 'active' THEN 'active'::text ELSE NULL::text END) STORED;
ALTER TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" ADD CONSTRAINT "breg_rk_operator_1dd7541ac167e817" UNIQUE (record_id, record_lifecycle);
CREATE INDEX "breg_bi_directory_entry_jurisdiction_5ccd1bbb31a3c9d4" ON registry_data."breg_e_directory_entry_7749c98ffacfd2fa" ("breg_f_directory_entry_jurisdiction_07920d2f3781053a", record_id);
CREATE INDEX "breg_bi_facility_jurisdiction_dc3895f5f7e4a999" ON registry_data."breg_e_facility_675cdbdae206c49c" ("breg_f_facility_jurisdiction_3f30c6f43d727a01", record_id);
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ADD CONSTRAINT "breg_r_facility_assignment_facility_395a42a8ee07d1c8" FOREIGN KEY ("breg_f_facility_assignment_facility_7e20b6ef1c1e3c53") REFERENCES registry_data."breg_e_facility_675cdbdae206c49c" (record_id) ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_675cdbdae206c49c" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ADD CONSTRAINT "breg_ar_facility_assignment_facility_a0769507dc779efd" FOREIGN KEY ("breg_f_facility_assignment_facility_7e20b6ef1c1e3c53", record_reference_lifecycle) REFERENCES registry_data."breg_e_facility_675cdbdae206c49c" (record_id, record_lifecycle) MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_675cdbdae206c49c" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ADD CONSTRAINT "breg_r_facility_assignment_operator_77d7314e67a83fc3" FOREIGN KEY ("breg_f_facility_assignment_operator_a1c886577b591b54") REFERENCES registry_data."breg_e_operator_81bd5233dc15cfc8" (record_id) ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ADD CONSTRAINT "breg_ar_facility_assignment_operator_07b723ba3f193078" FOREIGN KEY ("breg_f_facility_assignment_operator_a1c886577b591b54", record_reference_lifecycle) REFERENCES registry_data."breg_e_operator_81bd5233dc15cfc8" (record_id, record_lifecycle) MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" FORCE ROW LEVEL SECURITY;
CREATE INDEX "breg_i_facility_assignment_by_facility_50c129597b44ca5e" ON registry_data."breg_e_facility_assignment_4204e7def2a858e1" ("breg_f_facility_assignment_facility_7e20b6ef1c1e3c53", record_id);
CREATE INDEX "breg_i_facility_assignment_by_operator_4dd9f29e7dd262f7" ON registry_data."breg_e_facility_assignment_4204e7def2a858e1" ("breg_f_facility_assignment_operator_a1c886577b591b54", record_id);
CREATE INDEX "breg_bi_facility_assignment_jurisdiction_7a5fe7091603b2ff" ON registry_data."breg_e_facility_assignment_4204e7def2a858e1" ("breg_f_facility_assignment_jurisdiction_3d2151082481a455", record_id);
CREATE INDEX "breg_bi_operator_jurisdiction_883182f140dc45dd" ON registry_data."breg_e_operator_81bd5233dc15cfc8" ("breg_f_operator_jurisdiction_dbc56c1b79599a92", record_id);
ALTER TABLE registry_data."breg_e_directory_entry_7749c98ffacfd2fa" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_directory_entry_7749c98ffacfd2fa" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_675cdbdae206c49c" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_675cdbdae206c49c" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_facility_assignment_4204e7def2a858e1" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_operator_81bd5233dc15cfc8" FORCE ROW LEVEL SECURITY;
CREATE VIEW registry_source."directory_entry"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_directory_entry_name_670ab7df6d39437e" AS "name", "breg_f_directory_entry_email_52312bfceceb72d2" AS "email", "breg_f_directory_entry_jurisdiction_07920d2f3781053a" AS "jurisdiction"
                    FROM registry_data."breg_e_directory_entry_7749c98ffacfd2fa"
                   WHERE record_lifecycle = 'active';
CREATE VIEW registry_source."facility"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_facility_facility_code_fcdd21b7440c580b" AS "facility_code", "breg_f_facility_name_dd4952476d0a98c0" AS "name", "breg_f_facility_address_line_9fdc255005a3f27d" AS "address_line", "breg_f_facility_city_6448672b8c1dc624" AS "city", "breg_f_facility_postal_code_ea103f5772628647" AS "postal_code", "breg_f_facility_status_9d25f0af6dd3af59" AS "status", "breg_f_facility_jurisdiction_3f30c6f43d727a01" AS "jurisdiction"
                    FROM registry_data."breg_e_facility_675cdbdae206c49c"
                   WHERE record_lifecycle = 'active';
CREATE VIEW registry_source."facility_assignment"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_facility_assignment_facility_7e20b6ef1c1e3c53" AS "facility", "breg_f_facility_assignment_operator_a1c886577b591b54" AS "operator", "breg_f_facility_assignment_jurisdiction_3d2151082481a455" AS "jurisdiction"
                    FROM registry_data."breg_e_facility_assignment_4204e7def2a858e1"
                   WHERE record_lifecycle = 'active';
CREATE VIEW registry_source."operator"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_operator_operator_code_3694ef0a22200362" AS "operator_code", "breg_f_operator_status_270775d5b9b0abba" AS "status", "breg_f_operator_jurisdiction_dbc56c1b79599a92" AS "jurisdiction"
                    FROM registry_data."breg_e_operator_81bd5233dc15cfc8"
                   WHERE record_lifecycle = 'active';
