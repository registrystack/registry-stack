-- SPDX-License-Identifier: Apache-2.0
-- One permission list for migration and verification. Unlisted tables,
-- including both migration histories and the activation ledger, are read-only.
WITH permissions AS (
    SELECT c.oid, n.nspname, c.relname,
        CASE
            WHEN n.nspname='registry_flow_engine' THEN
                CASE WHEN c.relname='_duroxide_migrations' THEN ''
                     ELSE ',INSERT,UPDATE,DELETE' END
            WHEN c.relname IN ('flow_notices','flow_execution','flow_outbox','flow_proposal_submissions')
                THEN ',INSERT,UPDATE,DELETE'
            WHEN c.relname IN ('flow_runs','flow_effects','flow_review_returns') THEN ',INSERT,UPDATE'
            WHEN c.relname IN ('flow_business_identities','flow_activity_receipts','flow_signals',
                               'flow_audit_intents','flow_used_contexts') THEN ',INSERT,DELETE'
            WHEN c.relname IN ('flow_commands','flow_schedule_slots','flow_effect_conflicts',
                               'flow_delivery_attempts','flow_delivery_content','flow_delivery_children')
                THEN ',INSERT'
            ELSE ''
        END AS writes,
        CASE c.relname
            WHEN 'flow_packages' THEN ARRAY['admission_fence']
            WHEN 'flow_schedules' THEN ARRAY['cursor_date','last_run']
            WHEN 'flow_audit_intents' THEN ARRAY['exported_at']
            WHEN 'flow_effect_conflicts' THEN ARRAY['evidence']
            WHEN 'flow_delivery_attempts' THEN ARRAY['binding','receipt','first_upload_due']
            WHEN 'flow_delivery_content' THEN ARRAY['content','cleared_at']
            WHEN 'flow_delivery_children' THEN ARRAY['parent_key']
        END AS update_columns
    FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
    WHERE n.nspname IN ('registry_flow','registry_flow_engine') AND c.relkind='r'
)
SELECT format('GRANT SELECT%s%s ON %I.%I TO %I;',writes,
              ',UPDATE(' || array_to_string(update_columns,',') || ')',nspname,relname,$1::text),
       has_table_privilege($1::text,oid,'SELECT')
       AND NOT has_table_privilege($1::text,oid,'TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
       AND has_table_privilege($1::text,oid,'DELETE') = (writes LIKE '%DELETE%')
       AND CASE WHEN writes LIKE '%INSERT%' THEN has_table_privilege($1::text,oid,'INSERT')
                ELSE NOT has_any_column_privilege($1::text,oid,'INSERT') END
       AND CASE WHEN update_columns IS NOT NULL THEN
                    NOT EXISTS (
                        SELECT 1 FROM pg_attribute a WHERE a.attrelid=permissions.oid
                        AND a.attnum>0 AND NOT a.attisdropped
                        AND has_column_privilege($1::text,permissions.oid,a.attnum,'UPDATE')
                            <> (a.attname::text=ANY(update_columns)))
                WHEN writes LIKE '%UPDATE%' THEN has_table_privilege($1::text,oid,'UPDATE')
                ELSE NOT has_any_column_privilege($1::text,oid,'UPDATE') END
FROM permissions
