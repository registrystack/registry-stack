-- SPDX-License-Identifier: Apache-2.0
-- BReg draft, unnumbered. Only after the Action tables, inside the owning
-- schema transaction, with compatible readers. No new runtime privilege.
ALTER TABLE registry_internal.registry_idempotency
    ADD COLUMN association jsonb,
    ADD COLUMN association_application uuid
        REFERENCES registry_internal.registry_immediate_action_applications(application_id),
    ALTER COLUMN response_status DROP NOT NULL,
    ALTER COLUMN response_headers DROP NOT NULL,
    ALTER COLUMN receipt_expires_at DROP NOT NULL,
    DROP CONSTRAINT registry_idempotency_result_kind_values,
    DROP CONSTRAINT registry_idempotency_caller_shape,
    DROP CONSTRAINT registry_idempotency_erasure_shape,
    DROP CONSTRAINT registry_idempotency_result_shape,
    ADD CONSTRAINT registry_idempotency_result_kind_values CHECK (
        result_kind IN ('record','batch','proposal','immediate_action','release','erased','association')
    ),
    ADD CONSTRAINT registry_idempotency_caller_shape CHECK (result_kind = 'association' OR (
        key_scope IN ('mutation', 'ingestion_chunk', 'hook_proposal')
        AND receipt_expires_at > created_at
        AND (
            (receipt_dropped_at IS NULL
                AND caller_issuer IS NOT NULL AND caller_subject IS NOT NULL
                AND idempotency_key IS NOT NULL
                AND caller_issuer <> '' AND caller_subject <> ''
                AND idempotency_key <> ''
                AND octet_length(idempotency_key) <= 256)
            OR
            (receipt_dropped_at IS NOT NULL
                AND caller_issuer IS NULL AND caller_subject IS NULL
                AND idempotency_key IS NULL)
        )
    )),
    ADD CONSTRAINT registry_idempotency_erasure_shape CHECK (result_kind = 'association' OR (
        (response_body IS NULL) =
            (erased_at IS NOT NULL OR receipt_dropped_at IS NOT NULL)
    )),
    ADD CONSTRAINT registry_idempotency_result_shape CHECK (result_kind = 'association' OR (
        (result_kind = 'record' AND record_reference IS NOT NULL
            AND record_revision IS NOT NULL AND result_count IS NULL
            AND submission_version IS NULL)
        OR
        (result_kind = 'batch' AND record_reference IS NULL
            AND record_revision IS NULL AND result_count IS NOT NULL
            AND submission_version IS NULL)
        OR
        (result_kind = 'proposal' AND record_reference IS NOT NULL
            AND record_revision IS NOT NULL AND result_count IS NOT NULL
            AND result_count BETWEEN 0 AND 16
            AND submission_version IS NOT NULL)
        OR
        (result_kind = 'immediate_action' AND record_reference IS NULL
            AND record_revision IS NULL AND result_count IS NOT NULL
            AND result_count BETWEEN 0 AND 128
            AND submission_version IS NULL)
        OR
        (result_kind = 'release' AND record_reference IS NOT NULL
            AND record_revision IS NOT NULL AND result_count IS NULL
            AND submission_version IS NULL)
        OR
        (result_kind = 'erased' AND record_reference IS NULL
            AND record_revision IS NULL AND result_count IS NULL
            AND submission_version IS NULL)
    )),
    ADD CONSTRAINT registry_idempotency_private_shape CHECK ((
        CASE WHEN result_kind <> 'association' THEN
            association IS NULL AND association_application IS NULL
            AND response_status IS NOT NULL AND response_headers IS NOT NULL
            AND receipt_expires_at IS NOT NULL AND key_reference NOT LIKE 'association-v1/%'
        ELSE
            key_scope = 'association' AND record_reference IS NULL AND record_revision IS NULL
            AND result_count IS NULL AND submission_version IS NULL
            AND caller_issuer IS NULL AND caller_subject IS NULL AND idempotency_key IS NULL
            AND response_status IS NULL AND response_body IS NULL AND response_headers IS NULL
            AND receipt_expires_at IS NULL AND receipt_dropped_at IS NULL AND erased_at IS NULL
            AND binding_reference ~ '^sha256:[0-9a-f]{64}$'
            AND jsonb_typeof(association) = 'object' AND octet_length(association::text) <= 4096
            AND association - ARRAY['original','event'] = '{}'::jsonb
            AND association #>> '{original,root}' ~ '^association-v1/sha256:[0-9a-f]{64}$'
            AND association #>> '{original,slot}' ~ '^sha256:[0-9a-f]{64}$'
            AND association #>> '{original,nativeKey}' ~ '^sha256:[0-9a-f]{64}$'
            AND association #>> '{original,command}' ~ '^sha256:[0-9a-f]{64}$'
            AND association #> '{original,intent,version}' = '1'::jsonb
            AND association #>> '{original,intent,operation}' = 'associate'
            AND (association #>> '{original,intent,key,binding}')::uuid <> '00000000-0000-0000-0000-000000000000'
            AND (association #>> '{original,intent,key,attempt}')::uuid <> '00000000-0000-0000-0000-000000000000'
            AND (association #>> '{original,intent,generation}')::uuid <> '00000000-0000-0000-0000-000000000000'
            AND (association #>> '{original,intent,selection}')::uuid <> '00000000-0000-0000-0000-000000000000'
            AND (association #>> '{original,intent,scope}')::uuid <> '00000000-0000-0000-0000-000000000000'
            AND association #>> '{original,intent,work}' ~ '^sha256:[0-9a-f]{64}$'
            AND association #>> '{original,intent,target}' ~ '^sha256:[0-9a-f]{64}$'
            AND (association #>> '{original,intent,validBefore}')::bigint BETWEEN 1 AND 9007199254740991
            AND key_reference = (association #>> '{original,root}') ||
                CASE association #>> '{event,kind}'
                    WHEN 'prepared' THEN '/start' WHEN 'fenced' THEN '/start'
                    WHEN 'linked' THEN '/terminal' WHEN 'stopped' THEN '/terminal'
                    WHEN 'published' THEN '/published'
                END
            AND (association_application IS NOT NULL) = (association #>> '{event,kind}' = 'linked')
            AND CASE association #>> '{event,kind}'
                WHEN 'linked' THEN
                    (association #>> '{event,receipt}')::uuid <> '00000000-0000-0000-0000-000000000000'
                    AND association #>> '{event,link}' ~ '^sha256:[0-9a-f]{64}$'
                    AND association #>> '{event,results}' ~ '^sha256:[0-9a-f]{64}$'
                    AND association #>> '{event,audit,digest}' ~ '^sha256:[0-9a-f]{64}$'
                    AND (association #>> '{event,audit,request}')::uuid <> '00000000-0000-0000-0000-000000000000'
                WHEN 'stopped' THEN
                    association #>> '{event,reason}' IN ('cancelled','expired','preconditionRefused')
                    AND association #>> '{event,audit,digest}' ~ '^sha256:[0-9a-f]{64}$'
                    AND (association #>> '{event,audit,request}')::uuid <> '00000000-0000-0000-0000-000000000000'
                WHEN 'published' THEN
                    association #>> '{event,terminal,event,kind}' IN ('linked','stopped')
                ELSE TRUE
            END
        END
    ) IS TRUE);

-- The existing PK admits one start, one terminal and one publication per
-- original. A stop before prepare inserts a fenced start and stop together.
CREATE UNIQUE INDEX registry_association_binding_generation
    ON registry_internal.registry_idempotency
        ((association #>> '{original,intent,key,binding}'), (association #>> '{original,intent,generation}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced');
CREATE UNIQUE INDEX registry_association_slot_generation
    ON registry_internal.registry_idempotency
        ((association #>> '{original,slot}'), (association #>> '{original,intent,generation}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced');
CREATE UNIQUE INDEX registry_association_slot_selection
    ON registry_internal.registry_idempotency
        ((association #>> '{original,slot}'), (association #>> '{original,intent,selection}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced');
CREATE UNIQUE INDEX registry_association_native_key
    ON registry_internal.registry_idempotency
        ((association #>> '{original,nativeKey}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced');
CREATE UNIQUE INDEX registry_association_linked_slot
    ON registry_internal.registry_idempotency
        ((association #>> '{original,slot}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked';
CREATE UNIQUE INDEX registry_association_link
    ON registry_internal.registry_idempotency
        ((association #>> '{event,link}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked';
CREATE UNIQUE INDEX registry_association_receipt
    ON registry_internal.registry_idempotency
        ((association #>> '{event,receipt}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked';
CREATE UNIQUE INDEX registry_association_application
    ON registry_internal.registry_idempotency (association_application)
    WHERE association_application IS NOT NULL;
CREATE UNIQUE INDEX registry_association_audit_request
    ON registry_internal.registry_idempotency ((association #>> '{event,audit,request}'))
    WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('linked','stopped');
