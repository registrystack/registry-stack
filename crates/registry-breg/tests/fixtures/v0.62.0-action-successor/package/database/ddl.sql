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
CREATE TABLE registry_data."breg_e_permit_c41383d96b950de7" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_permit_expires_on_a704be090fe9f698" date NOT NULL, "breg_f_permit_holder_6c769260a34aeea5" varchar(80) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_permit_holder_6c769260a34aeea5") >= 1), "breg_f_permit_number_80d94d601cd5cccc" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_permit_number_80d94d601cd5cccc") >= 1), "breg_f_permit_remark_f72f7257b71e59b0" varchar(200) COLLATE pg_catalog.pg_c_utf8, "breg_f_permit_status_30ceeaeb479c1f2f" text COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK ("breg_f_permit_status_30ceeaeb479c1f2f" IN ('active', 'suspended')));
ALTER TABLE registry_data."breg_e_permit_c41383d96b950de7" ADD CONSTRAINT "breg_c_permit_unique_9c8fdc12a4396cf2_a3f150ef36fa9d2f" UNIQUE ("breg_f_permit_number_80d94d601cd5cccc");
ALTER TABLE registry_data."breg_e_permit_c41383d96b950de7" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_permit_c41383d96b950de7" FORCE ROW LEVEL SECURITY;
CREATE VIEW registry_source."permit"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", record_revision AS "__registry$record_revision", "breg_f_permit_number_80d94d601cd5cccc" AS "number", "breg_f_permit_holder_6c769260a34aeea5" AS "holder", "breg_f_permit_status_30ceeaeb479c1f2f" AS "status", "breg_f_permit_expires_on_a704be090fe9f698" AS "expires_on", "breg_f_permit_remark_f72f7257b71e59b0" AS "remark"
                    FROM registry_data."breg_e_permit_c41383d96b950de7"
                   WHERE record_lifecycle = 'active';
