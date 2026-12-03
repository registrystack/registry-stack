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
CREATE TABLE registry_data."breg_e_category_284c16a2a34063e5" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_category_name_b74daabde89a5552" varchar(64) COLLATE pg_catalog.pg_c_utf8);
CREATE TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" (record_id uuid NOT NULL, record_revision bigint NOT NULL DEFAULT 1 CHECK (record_revision > 0), record_lifecycle text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT 'active' CHECK (record_lifecycle IN ('active', 'tombstoned')), created_at timestamptz NOT NULL DEFAULT transaction_timestamp(), updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(), active_package_revision text COLLATE pg_catalog.pg_c_utf8 NOT NULL DEFAULT NULLIF(current_setting('registry.active_package_revision', true), '') CHECK (active_package_revision <> ''), PRIMARY KEY (record_id), "breg_f_entry_category_0a2a03f0519a4bb7" uuid, "breg_f_entry_name_b223a4d2b68b84ee" varchar(64) COLLATE pg_catalog.pg_c_utf8);
ALTER TABLE registry_data."breg_e_category_284c16a2a34063e5" ADD CONSTRAINT "breg_rk_category_e09350e5c007cb8e" UNIQUE (record_id, record_lifecycle);
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" ADD COLUMN record_reference_lifecycle text COLLATE pg_catalog.pg_c_utf8
                     GENERATED ALWAYS AS (CASE WHEN record_lifecycle = 'active' THEN 'active'::text ELSE NULL::text END) STORED;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" ADD CONSTRAINT "breg_r_entry_category_5aba7f6cb64640e7" FOREIGN KEY ("breg_f_entry_category_0a2a03f0519a4bb7") REFERENCES registry_data."breg_e_category_284c16a2a34063e5" (record_id) ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_category_284c16a2a34063e5" NO FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" ADD CONSTRAINT "breg_ar_entry_category_7b190379404e320b" FOREIGN KEY ("breg_f_entry_category_0a2a03f0519a4bb7", record_reference_lifecycle) REFERENCES registry_data."breg_e_category_284c16a2a34063e5" (record_id, record_lifecycle) MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_category_284c16a2a34063e5" FORCE ROW LEVEL SECURITY;
CREATE INDEX "breg_ri_entry_category_ff9998a3c15186b6" ON registry_data."breg_e_entry_c691cfb82ab6e25e" ("breg_f_entry_category_0a2a03f0519a4bb7");
ALTER TABLE registry_data."breg_e_category_284c16a2a34063e5" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_category_284c16a2a34063e5" FORCE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_data."breg_e_entry_c691cfb82ab6e25e" FORCE ROW LEVEL SECURITY;
CREATE POLICY "registry_rls_insert_c20605ed93691b2b174e27bc" ON registry_data."breg_e_entry_c691cfb82ab6e25e" FOR INSERT WITH CHECK ((NULLIF(current_setting('registry.access_profile', true), '') = 'editor' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND record_lifecycle = 'active');
COMMENT ON POLICY "registry_rls_insert_c20605ed93691b2b174e27bc" ON registry_data."breg_e_entry_c691cfb82ab6e25e" IS 'breg/policy/v1/aac8da39bc88f49c906e0a58432a7340b49909bce3d0a0caab365c86f4847071';
CREATE POLICY "registry_create_returning_rls_93972995e60731bc7464c338" ON registry_data."breg_e_entry_c691cfb82ab6e25e" FOR SELECT USING ((NULLIF(current_setting('registry.access_profile', true), '') = 'editor' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND record_lifecycle = 'active' AND 'entry' = NULLIF(current_setting('registry.created_entity_id', true), '') AND record_id = NULLIF(current_setting('registry.created_record_id', true), '')::uuid);
COMMENT ON POLICY "registry_create_returning_rls_93972995e60731bc7464c338" ON registry_data."breg_e_entry_c691cfb82ab6e25e" IS 'breg/policy/v1/a7736c35bb0a78bc4f0a557b10ee5d4199921da7e15134436d10f2c4c0ea78d3';
CREATE POLICY "registry_rls_select_a949aa044b11815c56813b65" ON registry_data."breg_e_entry_c691cfb82ab6e25e" FOR SELECT USING ((NULLIF(current_setting('registry.access_profile', true), '') = 'reader' AND NULLIF(current_setting('registry.principal', true), '') IS NOT NULL AND jsonb_typeof(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 'array' AND jsonb_array_length(NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb) = 0) AND (record_lifecycle = 'active'));
COMMENT ON POLICY "registry_rls_select_a949aa044b11815c56813b65" ON registry_data."breg_e_entry_c691cfb82ab6e25e" IS 'breg/policy/v1/db3a8229a6ca7c86cba13bd0889ac61c2bb486fd1fcb5bc88dfce541bf639627';
CREATE VIEW registry_source."category"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", "breg_f_category_name_b74daabde89a5552" AS "name"
                    FROM registry_data."breg_e_category_284c16a2a34063e5"
                   WHERE record_lifecycle = 'active';
CREATE VIEW registry_source."entry"
                 WITH (security_invoker=true)
                 AS SELECT record_id AS "id", "breg_f_entry_name_b223a4d2b68b84ee" AS "name", "breg_f_entry_category_0a2a03f0519a4bb7" AS "category"
                    FROM registry_data."breg_e_entry_c691cfb82ab6e25e"
                   WHERE record_lifecycle = 'active';
