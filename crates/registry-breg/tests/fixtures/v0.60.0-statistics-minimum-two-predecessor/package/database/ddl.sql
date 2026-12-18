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
CREATE TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_entry_active_9e45d213e612b642" boolean NOT NULL, "breg_f_entry_recorded_on_d8ca6ae2d341dcf4" date NOT NULL);
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" FORCE ROW LEVEL SECURITY;
CREATE POLICY "registry_rls_select_6c8d1cf1047695024e09c9c4" ON registry_data."breg_e_entry_c691cfb82ab6e25e" FOR SELECT USING ((NULLIF(current_setting('registry.access_profile', true), '') = 'analyst' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND (record_lifecycle = 'active'));
COMMENT ON POLICY "registry_rls_select_6c8d1cf1047695024e09c9c4" ON registry_data."breg_e_entry_c691cfb82ab6e25e" IS 'breg/policy/v1/f899defece16c3ddd167de5f3151c2342551b522a0e40643afab0dc4307f8193';
CREATE VIEW registry_source."entry"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", "breg_f_entry_active_9e45d213e612b642" AS "active", "breg_f_entry_recorded_on_d8ca6ae2d341dcf4" AS "recorded_on"
                    FROM registry_data."breg_e_entry_c691cfb82ab6e25e"
                   WHERE record_lifecycle = 'active';
