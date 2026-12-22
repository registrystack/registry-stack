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
CREATE TABLE registry_data."breg_e_grant_dfbba6d6cea04c5a" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_grant_appealed_ebb3099b1476a2d0" boolean NOT NULL, "breg_f_grant_area_code_ba0d01a708205c90" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_grant_area_code_ba0d01a708205c90") >= 1), "breg_f_grant_budget_a278b8f67150f987" numeric(28,0), "breg_f_grant_issued_on_e0f30c2f133b88f3" date NOT NULL, "breg_f_grant_number_eac5265b9e0f0797" varchar(40) COLLATE pg_catalog.pg_c_utf8 NOT NULL CHECK (char_length("breg_f_grant_number_eac5265b9e0f0797") >= 1), "breg_f_grant_remarks_bb06ae58cabf74f6" varchar(120) COLLATE pg_catalog.pg_c_utf8);
ALTER TABLE registry_data."breg_e_grant_dfbba6d6cea04c5a" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_grant_dfbba6d6cea04c5a" FORCE ROW LEVEL SECURITY;
CREATE POLICY "registry_rls_select_6b37e8f29b4131f84eee1e3d" ON registry_data."breg_e_grant_dfbba6d6cea04c5a" FOR SELECT USING ((NULLIF(current_setting('registry.access_profile', true), '') = 'grant-officer' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND NULLIF(current_setting('registry.purpose', true), '') IN ('permit-administration') AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND (record_lifecycle = 'active'));
COMMENT ON POLICY "registry_rls_select_6b37e8f29b4131f84eee1e3d" ON registry_data."breg_e_grant_dfbba6d6cea04c5a" IS 'breg/policy/v1/845e81c197e1f1f2fe3c32dde1d078458e2760227ede663e2434cf7715d74532';
CREATE POLICY "registry_rls_insert_9f153ef0c7d6cd5e815e7653" ON registry_data."breg_e_grant_dfbba6d6cea04c5a" FOR INSERT WITH CHECK ((NULLIF(current_setting('registry.access_profile', true), '') = 'grant-officer' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND NULLIF(current_setting('registry.purpose', true), '') IN ('permit-administration') AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND record_lifecycle = 'active');
COMMENT ON POLICY "registry_rls_insert_9f153ef0c7d6cd5e815e7653" ON registry_data."breg_e_grant_dfbba6d6cea04c5a" IS 'breg/policy/v1/eebedc83d0f5259345de6df3b688f4c9e352c1b3d944067905671106830e8842';
CREATE VIEW registry_source."grant"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", "breg_f_grant_number_eac5265b9e0f0797" AS "number", "breg_f_grant_area_code_ba0d01a708205c90" AS "area_code", "breg_f_grant_remarks_bb06ae58cabf74f6" AS "remarks", "breg_f_grant_budget_a278b8f67150f987" AS "budget", "breg_f_grant_appealed_ebb3099b1476a2d0" AS "appealed", "breg_f_grant_issued_on_e0f30c2f133b88f3" AS "issued_on"
                    FROM registry_data."breg_e_grant_dfbba6d6cea04c5a"
                   WHERE record_lifecycle = 'active';
