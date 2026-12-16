// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    derive_acting_for_reference, derive_client_pseudonym, derive_principal_pseudonym,
    CallContextActingFor, CallContextAudit, CallContextAuditError, CallContextPerson,
    CallContextRun, FunctionCallMeta, ServiceCallRoles,
};
use crate::{AuditKeyHasher, AuditProfile};

const SYNTHETIC_CALL_ID: &str = "call-0123456789abcdef";
const SYNTHETIC_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SYNTHETIC_ISSUER_A: &str = "https://issuer-a.example";
const SYNTHETIC_ISSUER_B: &str = "https://issuer-b.example";
const SYNTHETIC_PERSON_SUB: &str = "synthetic-person-subject-canary";
const SYNTHETIC_CLIENT_SUB: &str = "synthetic-machine-client-canary";
const SYNTHETIC_INLINE_WEBHOOK_SUB: &str =
    "urn:registry:service:permits-portal:function:intake-hook";
const SYNTHETIC_REGISTER_A: &str = "https://register-a.example/api";
const SYNTHETIC_REGISTER_B: &str = "https://register-b.example/api";
const SYNTHETIC_PARTY_UUID: &str = "00000000-0000-4000-8000-000000000001";
const SYNTHETIC_PARTY_UUID_OTHER: &str = "00000000-0000-4000-8000-000000000002";
const SYNTHETIC_RUN_ID: &str = "run-synthetic-01";
const SYNTHETIC_RUN_STEP: &str = "verify_record";
const SYNTHETIC_WEBHOOK_EVENT_ID: &str = "evt-synthetic-01";

fn keyed_hasher() -> AuditKeyHasher {
    AuditProfile::production_from_secret_bytes(Zeroizing::new((0_u8..32).collect()))
        .expect("synthetic production profile")
        .key_hasher()
}

fn synthetic_acting_for(register: &'static str) -> CallContextActingFor<'static> {
    CallContextActingFor {
        register,
        party: SYNTHETIC_PARTY_UUID,
    }
}

fn synthetic_call(function: &'static str) -> FunctionCallMeta<'static> {
    FunctionCallMeta {
        call_id: SYNTHETIC_CALL_ID,
        function,
        declaration_digest: SYNTHETIC_DIGEST,
    }
}

fn synthetic_person(sign_in: &'static str) -> CallContextPerson<'static> {
    CallContextPerson {
        sign_in_issuer: SYNTHETIC_ISSUER_A,
        subject: SYNTHETIC_PERSON_SUB,
        sign_in,
    }
}

fn synthetic_run() -> CallContextRun<'static> {
    CallContextRun {
        id: SYNTHETIC_RUN_ID,
        step: SYNTHETIC_RUN_STEP,
        attempt: 2,
    }
}

fn role_combinations() -> [(ServiceCallRoles<'static>, Value); 4] {
    [
        (ServiceCallRoles::default(), json!({})),
        (
            ServiceCallRoles {
                caller_role: Some("batch-sync"),
                service_role: None,
            },
            json!({ "callerRole": "batch-sync" }),
        ),
        (
            ServiceCallRoles {
                caller_role: None,
                service_role: Some("lookup"),
            },
            json!({ "serviceRole": "lookup" }),
        ),
        (
            ServiceCallRoles {
                caller_role: Some("batch-sync"),
                service_role: Some("lookup"),
            },
            json!({
                "callerRole": "batch-sync",
                "serviceRole": "lookup",
            }),
        ),
    ]
}

fn merge_fields(mut base: Value, extras: Value) -> Value {
    base.as_object_mut()
        .expect("base object")
        .extend(extras.as_object().expect("extras object").clone());
    base
}

fn service_base_json(via: &str, function: &str, client: &str) -> Value {
    json!({
        "callerKind": "service",
        "via": via,
        "callId": SYNTHETIC_CALL_ID,
        "function": function,
        "declarationDigest": SYNTHETIC_DIGEST,
        "clientPseudonym": client,
    })
}

fn run_fields_json() -> Value {
    json!({
        "runId": SYNTHETIC_RUN_ID,
        "runStep": SYNTHETIC_RUN_STEP,
        "runAttempt": 2,
    })
}

const KEYED_ONLY_FIELDS: [&str; 4] = [
    "principalPseudonym",
    "clientPseudonym",
    "actingForReference",
    "actingForRegister",
];

fn all_seven_shapes(hasher: Option<&AuditKeyHasher>) -> [CallContextAudit; 7] {
    let both_roles = ServiceCallRoles {
        caller_role: Some("sync-role"),
        service_role: Some("lookup"),
    };
    [
        CallContextAudit::direct_page(
            hasher,
            SYNTHETIC_CALL_ID,
            synthetic_person("citizen"),
            synthetic_acting_for(SYNTHETIC_REGISTER_A),
        )
        .expect("direct page"),
        CallContextAudit::person_function(
            hasher,
            synthetic_call("submit-application"),
            synthetic_person("citizen"),
            Some(synthetic_acting_for(SYNTHETIC_REGISTER_A)),
            Some("lookup"),
        )
        .expect("person function"),
        CallContextAudit::machine(
            hasher,
            synthetic_call("sync-records"),
            SYNTHETIC_CLIENT_SUB,
            both_roles,
        )
        .expect("machine"),
        CallContextAudit::coordinator(
            hasher,
            synthetic_call("issue-certificate"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            both_roles,
        )
        .expect("coordinator"),
        CallContextAudit::schedule(
            hasher,
            synthetic_call("nightly-sweep"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            both_roles,
        )
        .expect("schedule"),
        CallContextAudit::queued_webhook(
            hasher,
            synthetic_call("process-event"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            SYNTHETIC_WEBHOOK_EVENT_ID,
            both_roles,
        )
        .expect("queued webhook"),
        CallContextAudit::inline_webhook(
            hasher,
            synthetic_call("intake-hook"),
            SYNTHETIC_INLINE_WEBHOOK_SUB,
            SYNTHETIC_WEBHOOK_EVENT_ID,
            Some("lookup"),
        )
        .expect("inline webhook"),
    ]
}

fn without_keyed_fields(mut value: Value) -> Value {
    let obj = value.as_object_mut().expect("call context JSON object");
    for key in KEYED_ONLY_FIELDS {
        obj.remove(key);
    }
    value
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyntheticAuditRecord {
    event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    call_context: Option<CallContextAudit>,
}

#[test]
fn audit_records_call_context_with_pseudonyms_only() {
    let hasher = keyed_hasher();
    let principal =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).unwrap();
    let inline_client = derive_client_pseudonym(&hasher, SYNTHETIC_INLINE_WEBHOOK_SUB).unwrap();
    let party_ref =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();

    for digest in [&principal, &client, &inline_client, &party_ref] {
        assert!(digest.starts_with("hmac-sha256:"));
    }

    for context in all_seven_shapes(Some(&hasher)) {
        let record = serde_json::to_value(SyntheticAuditRecord {
            event: "synthetic.read".to_owned(),
            call_context: Some(context),
        })
        .expect("record serializes");
        let call_context = record
            .get("callContext")
            .expect("callContext present on record");
        assert!(call_context.get("callerKind").is_some());
        assert!(call_context.get("via").is_some());
        assert_eq!(call_context["callId"], SYNTHETIC_CALL_ID);

        let text = record.to_string();
        for forbidden in [
            SYNTHETIC_PERSON_SUB,
            SYNTHETIC_ISSUER_A,
            SYNTHETIC_CLIENT_SUB,
            SYNTHETIC_INLINE_WEBHOOK_SUB,
            SYNTHETIC_PARTY_UUID,
        ] {
            assert!(
                !text.contains(forbidden),
                "raw identity value leaked into audit record"
            );
        }
    }
}

#[test]
fn missing_context_omits_call_context_field() {
    let record = serde_json::to_value(SyntheticAuditRecord {
        event: "synthetic.read".to_owned(),
        call_context: None,
    })
    .expect("record serializes");

    assert_eq!(record, json!({ "event": "synthetic.read" }));
    assert!(record.get("callContext").is_none());
}

#[test]
fn direct_page_with_party_exact_json_shape_records_call_id_and_omits_function_and_role_fields() {
    let hasher = keyed_hasher();
    let expected_principal =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let expected_party_ref =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();

    let context = CallContextAudit::direct_page(
        Some(&hasher),
        SYNTHETIC_CALL_ID,
        synthetic_person("citizen"),
        synthetic_acting_for(SYNTHETIC_REGISTER_A),
    )
    .expect("direct page with party");

    assert_eq!(
        serde_json::to_value(&context).expect("serializes"),
        json!({
            "callerKind": "person",
            "via": "page",
            "callId": SYNTHETIC_CALL_ID,
            "principalPseudonym": expected_principal,
            "signIn": "citizen",
            "actingForRegister": SYNTHETIC_REGISTER_A,
            "actingForReference": expected_party_ref,
        })
    );
}

#[test]
fn person_function_exact_json_shapes_preserve_optional_acting_for_and_service_role() {
    let hasher = keyed_hasher();
    let expected_principal =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let expected_party_ref =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();

    let base = json!({
        "callerKind": "person",
        "via": "page",
        "callId": SYNTHETIC_CALL_ID,
        "function": "submit-application",
        "declarationDigest": SYNTHETIC_DIGEST,
        "principalPseudonym": expected_principal,
        "signIn": "citizen",
    });

    for (party, service_role, extras) in [
        (None, None, json!({})),
        (
            Some(synthetic_acting_for(SYNTHETIC_REGISTER_A)),
            None,
            json!({
                "actingForRegister": SYNTHETIC_REGISTER_A,
                "actingForReference": expected_party_ref,
            }),
        ),
        (None, Some("lookup"), json!({ "serviceRole": "lookup" })),
        (
            Some(synthetic_acting_for(SYNTHETIC_REGISTER_A)),
            Some("coordinator-start"),
            json!({
                "actingForRegister": SYNTHETIC_REGISTER_A,
                "actingForReference": expected_party_ref,
                "serviceRole": "coordinator-start",
            }),
        ),
    ] {
        let context = CallContextAudit::person_function(
            Some(&hasher),
            synthetic_call("submit-application"),
            synthetic_person("citizen"),
            party,
            service_role,
        )
        .expect("person function context");
        assert_eq!(
            serde_json::to_value(&context).expect("serializes"),
            merge_fields(base.clone(), extras)
        );
    }
}

#[test]
fn machine_call_preserves_independent_caller_role_and_service_role() {
    let hasher = keyed_hasher();
    let client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).unwrap();
    let base = service_base_json("machine", "sync-records", &client);

    for (roles, extras) in role_combinations() {
        let context = CallContextAudit::machine(
            Some(&hasher),
            synthetic_call("sync-records"),
            SYNTHETIC_CLIENT_SUB,
            roles,
        )
        .expect("machine context");
        assert_eq!(
            serde_json::to_value(&context).expect("serializes"),
            merge_fields(base.clone(), extras)
        );
    }
}

#[test]
fn coordinator_and_schedule_shapes_preserve_independent_roles_and_omit_schedule_occurrence() {
    let hasher = keyed_hasher();
    let client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).unwrap();
    let coordinator_base = merge_fields(
        service_base_json("coordinator", "issue-certificate", &client),
        run_fields_json(),
    );
    let schedule_base = merge_fields(
        service_base_json("schedule", "nightly-sweep", &client),
        run_fields_json(),
    );

    for (roles, extras) in role_combinations() {
        let coordinator = CallContextAudit::coordinator(
            Some(&hasher),
            synthetic_call("issue-certificate"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            roles,
        )
        .expect("coordinator shape");
        assert_eq!(
            serde_json::to_value(&coordinator).expect("serializes"),
            merge_fields(coordinator_base.clone(), extras.clone())
        );

        let schedule = CallContextAudit::schedule(
            Some(&hasher),
            synthetic_call("nightly-sweep"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            roles,
        )
        .expect("schedule shape");
        assert_eq!(
            serde_json::to_value(&schedule).expect("serializes"),
            merge_fields(schedule_base.clone(), extras)
        );
    }
}

#[test]
fn webhook_queued_and_inline_shapes_preserve_allowed_roles_and_omit_webhook_delivery() {
    let hasher = keyed_hasher();
    let queued_client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).unwrap();
    let inline_client = derive_client_pseudonym(&hasher, SYNTHETIC_INLINE_WEBHOOK_SUB).unwrap();

    let queued_base = merge_fields(
        merge_fields(
            service_base_json("webhook", "process-event", &queued_client),
            run_fields_json(),
        ),
        json!({ "webhookEventId": SYNTHETIC_WEBHOOK_EVENT_ID }),
    );
    for (roles, extras) in role_combinations() {
        let queued = CallContextAudit::queued_webhook(
            Some(&hasher),
            synthetic_call("process-event"),
            SYNTHETIC_CLIENT_SUB,
            synthetic_run(),
            SYNTHETIC_WEBHOOK_EVENT_ID,
            roles,
        )
        .expect("queued webhook shape");
        assert_eq!(
            serde_json::to_value(&queued).expect("serializes"),
            merge_fields(queued_base.clone(), extras)
        );
    }

    let inline_base = merge_fields(
        service_base_json("webhook", "intake-hook", &inline_client),
        json!({ "webhookEventId": SYNTHETIC_WEBHOOK_EVENT_ID }),
    );
    for (service_role, extras) in [
        (None, json!({})),
        (Some("lookup"), json!({ "serviceRole": "lookup" })),
    ] {
        let inline = CallContextAudit::inline_webhook(
            Some(&hasher),
            synthetic_call("intake-hook"),
            SYNTHETIC_INLINE_WEBHOOK_SUB,
            SYNTHETIC_WEBHOOK_EVENT_ID,
            service_role,
        )
        .expect("inline webhook shape");
        assert_eq!(
            serde_json::to_value(&inline).expect("serializes"),
            merge_fields(inline_base.clone(), extras)
        );
    }
}

#[test]
fn same_issuer_and_subject_across_sign_in_kinds_produce_same_principal_pseudonym() {
    let hasher = keyed_hasher();
    let acting_for = synthetic_acting_for(SYNTHETIC_REGISTER_A);

    let citizen_val = serde_json::to_value(
        CallContextAudit::direct_page(
            Some(&hasher),
            SYNTHETIC_CALL_ID,
            synthetic_person("citizen"),
            acting_for,
        )
        .expect("citizen direct"),
    )
    .unwrap();
    let staff_val = serde_json::to_value(
        CallContextAudit::direct_page(
            Some(&hasher),
            SYNTHETIC_CALL_ID,
            synthetic_person("staff"),
            acting_for,
        )
        .expect("staff direct"),
    )
    .unwrap();
    let external_val = serde_json::to_value(
        CallContextAudit::person_function(
            Some(&hasher),
            synthetic_call("submit-application"),
            synthetic_person("external-eid"),
            None,
            None,
        )
        .expect("external function"),
    )
    .unwrap();

    assert_eq!(
        citizen_val["principalPseudonym"],
        staff_val["principalPseudonym"]
    );
    assert_eq!(
        citizen_val["principalPseudonym"],
        external_val["principalPseudonym"]
    );
    assert_eq!(citizen_val["signIn"], "citizen");
    assert_eq!(staff_val["signIn"], "staff");
    assert_eq!(external_val["signIn"], "external-eid");
}

#[test]
fn same_subject_at_distinct_issuers_produces_distinct_principal_pseudonyms() {
    let hasher = keyed_hasher();

    let issuer_a =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let issuer_b =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_B, SYNTHETIC_PERSON_SUB).unwrap();
    assert_ne!(issuer_a, issuer_b);

    // Pair framing must prevent boundary ambiguity between issuer and subject.
    let split_a = derive_principal_pseudonym(&hasher, "https://issuer.example/a", "b").unwrap();
    let split_b = derive_principal_pseudonym(&hasher, "https://issuer.example/", "ab").unwrap();
    assert_ne!(split_a, split_b);
}

#[test]
fn same_party_in_distinct_registers_produces_distinct_acting_for_references() {
    let hasher = keyed_hasher();

    let reg_a_first =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let reg_a_second =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let reg_b =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_B, SYNTHETIC_PARTY_UUID).unwrap();
    let other_party =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID_OTHER)
            .unwrap();

    assert_eq!(reg_a_first, reg_a_second);
    assert_ne!(reg_a_first, reg_b);
    assert_ne!(reg_a_first, other_party);

    let ctx_a = serde_json::to_value(
        CallContextAudit::direct_page(
            Some(&hasher),
            SYNTHETIC_CALL_ID,
            synthetic_person("citizen"),
            synthetic_acting_for(SYNTHETIC_REGISTER_A),
        )
        .expect("register A direct"),
    )
    .unwrap();
    let ctx_b = serde_json::to_value(
        CallContextAudit::direct_page(
            Some(&hasher),
            SYNTHETIC_CALL_ID,
            synthetic_person("citizen"),
            synthetic_acting_for(SYNTHETIC_REGISTER_B),
        )
        .expect("register B direct"),
    )
    .unwrap();

    assert_eq!(ctx_a["actingForRegister"], SYNTHETIC_REGISTER_A);
    assert_eq!(ctx_b["actingForRegister"], SYNTHETIC_REGISTER_B);
    assert_eq!(ctx_a["actingForReference"], reg_a_first);
    assert_eq!(ctx_b["actingForReference"], reg_b);
    assert_ne!(ctx_a["actingForReference"], ctx_b["actingForReference"]);
}

#[test]
fn pseudonym_classes_and_profiles_are_domain_separated() {
    let keyed = keyed_hasher();
    let unkeyed = AuditKeyHasher::unkeyed_dev_only();
    let pair_json = json!([SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID]).to_string();

    let principal_keyed =
        derive_principal_pseudonym(&keyed, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let client_from_value = derive_client_pseudonym(&keyed, SYNTHETIC_PARTY_UUID).unwrap();
    let client_from_pair_json = derive_client_pseudonym(&keyed, &pair_json).unwrap();
    let acting_for_keyed =
        derive_acting_for_reference(&keyed, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let raw_hash = keyed.hash(&pair_json);
    let sensitive_hash = keyed.sensitive_value_hash("party", SYNTHETIC_PARTY_UUID);
    let breg_top_level_empty_scope = keyed
        .audit_reference_hash("breg-acting-for-v1", "", SYNTHETIC_PARTY_UUID)
        .unwrap();
    let breg_top_level_register_scope = keyed
        .audit_reference_hash(
            "breg-acting-for-v1",
            SYNTHETIC_REGISTER_A,
            SYNTHETIC_PARTY_UUID,
        )
        .unwrap();

    for distinct in [
        &client_from_value,
        &client_from_pair_json,
        &acting_for_keyed,
        &raw_hash,
        &sensitive_hash,
        &breg_top_level_empty_scope,
        &breg_top_level_register_scope,
    ] {
        assert_ne!(&principal_keyed, distinct);
    }
    for distinct in [
        &client_from_value,
        &client_from_pair_json,
        &raw_hash,
        &sensitive_hash,
        &breg_top_level_empty_scope,
        &breg_top_level_register_scope,
    ] {
        assert_ne!(&acting_for_keyed, distinct);
    }
    assert_ne!(client_from_value, raw_hash);
    assert_ne!(client_from_value, breg_top_level_empty_scope);

    assert!(principal_keyed.starts_with("hmac-sha256:"));
    assert!(client_from_value.starts_with("hmac-sha256:"));
    assert!(acting_for_keyed.starts_with("hmac-sha256:"));
    assert_eq!(
        principal_keyed,
        keyed
            .audit_reference_hash("call-context-principal-v1", "", &pair_json)
            .unwrap()
    );
    assert_eq!(
        client_from_value,
        keyed
            .audit_reference_hash("call-context-client-v1", "", SYNTHETIC_PARTY_UUID)
            .unwrap()
    );
    assert_eq!(
        acting_for_keyed,
        keyed
            .audit_reference_hash("call-context-acting-for-v1", "", &pair_json)
            .unwrap()
    );

    for unkeyed_hasher in [unkeyed, AuditProfile::unkeyed_dev_only().key_hasher()] {
        for err in [
            derive_principal_pseudonym(&unkeyed_hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID)
                .unwrap_err(),
            derive_client_pseudonym(&unkeyed_hasher, SYNTHETIC_PARTY_UUID).unwrap_err(),
            derive_acting_for_reference(
                &unkeyed_hasher,
                SYNTHETIC_REGISTER_A,
                SYNTHETIC_PARTY_UUID,
            )
            .unwrap_err(),
        ] {
            assert_eq!(err, CallContextAuditError::UnkeyedHasher);
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains(SYNTHETIC_REGISTER_A));
            assert!(!rendered.contains(SYNTHETIC_PARTY_UUID));
        }
    }
}

#[test]
fn rejects_invalid_acting_for_blank_fields_and_zero_attempt_without_echo() {
    let h = keyed_hasher();
    let unkeyed = AuditKeyHasher::unkeyed_dev_only();
    let acting_for = synthetic_acting_for(SYNTHETIC_REGISTER_A);
    let call = synthetic_call("fn");
    let person = synthetic_person("citizen");
    let run = synthetic_run();

    use CallContextAuditError::{InvalidField, InvalidRunAttempt};

    let prehashed_party = format!("hmac-sha256:{}", "a".repeat(64));
    for bad_party in [
        "",
        "   ",
        "party-raw-canary",
        "00000000-0000-4000-8000-00000000000A",
        "00000000000040008000000000000001",
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        "{00000000-0000-4000-8000-000000000001}",
        "00000000-0000-4000-8000-000000000001\n",
        prehashed_party.as_str(),
    ] {
        let bad_acting_for = CallContextActingFor {
            register: SYNTHETIC_REGISTER_A,
            party: bad_party,
        };
        let err = derive_acting_for_reference(&h, SYNTHETIC_REGISTER_A, bad_party).unwrap_err();
        assert_eq!(err, InvalidField("actingForParty"));
        for builder_hasher in [Some(&h), None, Some(&unkeyed)] {
            for err in [
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    person,
                    bad_acting_for,
                )
                .unwrap_err(),
                CallContextAudit::person_function(
                    builder_hasher,
                    call,
                    person,
                    Some(bad_acting_for),
                    None,
                )
                .unwrap_err(),
            ] {
                assert_eq!(err, InvalidField("actingForParty"));
                let msg = format!("{err} {err:?}");
                assert!(!msg.contains("party-raw-canary"));
                assert!(!msg.contains(&prehashed_party));
                assert!(!msg.contains("00000000-0000-4000-8000-00000000000A"));
            }
        }
    }

    for bad_register in ["", "   ", "https://canary.example\n"] {
        let bad_acting_for = CallContextActingFor {
            register: bad_register,
            party: SYNTHETIC_PARTY_UUID,
        };
        let err = derive_acting_for_reference(&h, bad_register, SYNTHETIC_PARTY_UUID).unwrap_err();
        assert_eq!(err, InvalidField("actingForRegister"));
        for builder_hasher in [Some(&h), None, Some(&unkeyed)] {
            for err in [
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    person,
                    bad_acting_for,
                )
                .unwrap_err(),
                CallContextAudit::person_function(
                    builder_hasher,
                    call,
                    person,
                    Some(bad_acting_for),
                    None,
                )
                .unwrap_err(),
            ] {
                assert_eq!(err, InvalidField("actingForRegister"));
                let msg = format!("{err} {err:?}");
                assert!(!msg.contains("canary.example"));
                assert!(!msg.contains(SYNTHETIC_PARTY_UUID));
            }
        }
    }

    let bad_person = CallContextPerson {
        sign_in: " ",
        ..person
    };
    let bad_issuer_person = CallContextPerson {
        sign_in_issuer: "   ",
        ..person
    };
    let bad_subject_person = CallContextPerson {
        subject: "bad\nsubject",
        ..person
    };
    let bad_calls = [
        (
            FunctionCallMeta {
                call_id: " ",
                ..call
            },
            "callId",
        ),
        (
            FunctionCallMeta {
                function: "",
                ..call
            },
            "function",
        ),
        (
            FunctionCallMeta {
                declaration_digest: "sha256:abc\t",
                ..call
            },
            "declarationDigest",
        ),
    ];
    let bad_runs = [
        (CallContextRun { id: "", ..run }, InvalidField("runId")),
        (
            CallContextRun {
                step: "step\r\n",
                ..run
            },
            InvalidField("runStep"),
        ),
        (CallContextRun { attempt: 0, ..run }, InvalidRunAttempt),
    ];

    assert_eq!(
        derive_principal_pseudonym(&h, "   ", SYNTHETIC_PERSON_SUB).unwrap_err(),
        InvalidField("signInIssuer")
    );
    assert_eq!(
        derive_principal_pseudonym(&h, SYNTHETIC_ISSUER_A, "bad\nsubject").unwrap_err(),
        InvalidField("subject")
    );
    assert_eq!(
        derive_client_pseudonym(&h, "").unwrap_err(),
        InvalidField("clientId")
    );

    for builder_hasher in [Some(&h), None, Some(&unkeyed)] {
        let errors = [
            (
                CallContextAudit::direct_page(builder_hasher, " ", person, acting_for).unwrap_err(),
                InvalidField("callId"),
            ),
            (
                CallContextAudit::direct_page(builder_hasher, "call\nid", person, acting_for)
                    .unwrap_err(),
                InvalidField("callId"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    bad_issuer_person,
                    acting_for,
                )
                .unwrap_err(),
                InvalidField("signInIssuer"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    bad_subject_person,
                    acting_for,
                )
                .unwrap_err(),
                InvalidField("subject"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    CallContextPerson {
                        sign_in_issuer: " ",
                        subject: " ",
                        sign_in: " ",
                    },
                    acting_for,
                )
                .unwrap_err(),
                InvalidField("signInIssuer"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    CallContextPerson {
                        subject: " ",
                        sign_in: " ",
                        ..person
                    },
                    acting_for,
                )
                .unwrap_err(),
                InvalidField("subject"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    person,
                    CallContextActingFor {
                        register: " ",
                        party: "bad-party",
                    },
                )
                .unwrap_err(),
                InvalidField("actingForRegister"),
            ),
            (
                CallContextAudit::direct_page(
                    builder_hasher,
                    SYNTHETIC_CALL_ID,
                    bad_person,
                    acting_for,
                )
                .unwrap_err(),
                InvalidField("signIn"),
            ),
            (
                CallContextAudit::person_function(builder_hasher, call, person, None, Some(" "))
                    .unwrap_err(),
                InvalidField("serviceRole"),
            ),
            (
                CallContextAudit::machine(builder_hasher, call, "", ServiceCallRoles::default())
                    .unwrap_err(),
                InvalidField("clientId"),
            ),
            (
                CallContextAudit::machine(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    ServiceCallRoles {
                        caller_role: Some(""),
                        service_role: None,
                    },
                )
                .unwrap_err(),
                InvalidField("callerRole"),
            ),
            (
                CallContextAudit::machine(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    ServiceCallRoles {
                        caller_role: Some("sync-role"),
                        service_role: Some("bad\nrole"),
                    },
                )
                .unwrap_err(),
                InvalidField("serviceRole"),
            ),
            (
                CallContextAudit::coordinator(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    run,
                    ServiceCallRoles {
                        caller_role: Some(" "),
                        service_role: Some("lookup"),
                    },
                )
                .unwrap_err(),
                InvalidField("callerRole"),
            ),
            (
                CallContextAudit::schedule(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    run,
                    ServiceCallRoles {
                        caller_role: None,
                        service_role: Some(""),
                    },
                )
                .unwrap_err(),
                InvalidField("serviceRole"),
            ),
            (
                CallContextAudit::queued_webhook(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    run,
                    SYNTHETIC_WEBHOOK_EVENT_ID,
                    ServiceCallRoles {
                        caller_role: Some("bad\tcaller"),
                        service_role: None,
                    },
                )
                .unwrap_err(),
                InvalidField("callerRole"),
            ),
            (
                CallContextAudit::inline_webhook(
                    builder_hasher,
                    call,
                    SYNTHETIC_INLINE_WEBHOOK_SUB,
                    " ",
                    None,
                )
                .unwrap_err(),
                InvalidField("webhookEventId"),
            ),
            (
                CallContextAudit::inline_webhook(
                    builder_hasher,
                    call,
                    SYNTHETIC_INLINE_WEBHOOK_SUB,
                    SYNTHETIC_WEBHOOK_EVENT_ID,
                    Some(" "),
                )
                .unwrap_err(),
                InvalidField("serviceRole"),
            ),
        ];
        for (err, expected) in errors {
            assert_eq!(err, expected);
            let msg = err.to_string();
            assert!(!msg.contains(SYNTHETIC_PERSON_SUB));
            assert!(!msg.contains("bad\nsubject"));
            assert!(!msg.contains("bad\nrole"));
            assert!(!msg.contains("bad\tcaller"));
        }
        for (bad_call, field) in bad_calls {
            assert_eq!(
                CallContextAudit::machine(
                    builder_hasher,
                    bad_call,
                    SYNTHETIC_CLIENT_SUB,
                    ServiceCallRoles::default(),
                )
                .unwrap_err(),
                InvalidField(field)
            );
        }
        for (bad_run, expected) in bad_runs {
            assert_eq!(
                CallContextAudit::schedule(
                    builder_hasher,
                    call,
                    SYNTHETIC_CLIENT_SUB,
                    bad_run,
                    ServiceCallRoles::default(),
                )
                .unwrap_err(),
                expected
            );
        }
    }
}

#[test]
fn debug_redacts_raw_person_party_inputs_and_derived_pseudonyms() {
    let hasher = keyed_hasher();
    let person = synthetic_person("citizen");
    let person_debug = format!("{person:?}");
    assert!(!person_debug.contains(SYNTHETIC_ISSUER_A));
    assert!(!person_debug.contains(SYNTHETIC_PERSON_SUB));
    assert!(person_debug.contains("citizen"));

    let acting_for = synthetic_acting_for(SYNTHETIC_REGISTER_A);
    let acting_for_debug = format!("{acting_for:?}");
    assert!(!acting_for_debug.contains(SYNTHETIC_PARTY_UUID));
    assert!(acting_for_debug.contains(SYNTHETIC_REGISTER_A));

    let expected_party_ref =
        derive_acting_for_reference(&hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let expected_principal =
        derive_principal_pseudonym(&hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let expected_client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).unwrap();

    let person_ctx = CallContextAudit::person_function(
        Some(&hasher),
        synthetic_call("submit-application"),
        person,
        Some(acting_for),
        Some("lookup"),
    )
    .expect("person context");
    let person_ctx_debug = format!("{person_ctx:?}");
    assert!(person_ctx_debug.contains(SYNTHETIC_REGISTER_A));
    for secret in [
        expected_principal.as_str(),
        expected_party_ref.as_str(),
        SYNTHETIC_PERSON_SUB,
        SYNTHETIC_ISSUER_A,
        SYNTHETIC_PARTY_UUID,
    ] {
        assert!(!person_ctx_debug.contains(secret));
    }

    let machine_ctx = CallContextAudit::machine(
        Some(&hasher),
        synthetic_call("sync-records"),
        SYNTHETIC_CLIENT_SUB,
        ServiceCallRoles {
            caller_role: Some("sync-role"),
            service_role: Some("lookup"),
        },
    )
    .expect("machine context");
    let machine_ctx_debug = format!("{machine_ctx:?}");
    assert!(!machine_ctx_debug.contains(&expected_client));
    assert!(!machine_ctx_debug.contains(SYNTHETIC_CLIENT_SUB));
    assert!(machine_ctx_debug.contains("sync-role"));
    assert!(machine_ctx_debug.contains("lookup"));
}

#[test]
fn keyless_none_and_unkeyed_profiles_omit_pseudonyms_and_acting_for_register_across_all_shapes() {
    let keyed = keyed_hasher();
    let unkeyed = AuditKeyHasher::unkeyed_dev_only();
    let profile_unkeyed = AuditProfile::unkeyed_dev_only().key_hasher();
    let keyless_profiles = [None, Some(&unkeyed), Some(&profile_unkeyed)];

    for unkeyed_hasher in [&unkeyed, &profile_unkeyed] {
        assert_eq!(
            derive_principal_pseudonym(unkeyed_hasher, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB),
            Err(CallContextAuditError::UnkeyedHasher)
        );
        assert_eq!(
            derive_client_pseudonym(unkeyed_hasher, SYNTHETIC_CLIENT_SUB),
            Err(CallContextAuditError::UnkeyedHasher)
        );
        assert_eq!(
            derive_acting_for_reference(unkeyed_hasher, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID),
            Err(CallContextAuditError::UnkeyedHasher)
        );
    }

    let assert_matches_keyed_minus_four =
        |keyless: &CallContextAudit, keyed_ctx: &CallContextAudit| {
            let actual = serde_json::to_value(keyless).expect("serializes");
            let expected =
                without_keyed_fields(serde_json::to_value(keyed_ctx).expect("serializes"));
            assert_eq!(actual, expected);

            let obj = actual.as_object().expect("json object");
            for omitted in KEYED_ONLY_FIELDS {
                assert!(!obj.contains_key(omitted), "unexpected key {omitted}");
            }

            let text = format!("{actual} {keyless:?}");
            for forbidden in [
                "hmac-sha256:",
                SYNTHETIC_PERSON_SUB,
                SYNTHETIC_ISSUER_A,
                SYNTHETIC_CLIENT_SUB,
                SYNTHETIC_INLINE_WEBHOOK_SUB,
                SYNTHETIC_PARTY_UUID,
                SYNTHETIC_REGISTER_A,
            ] {
                assert!(
                    !text.contains(forbidden),
                    "keyless context leaked a raw identity value or keyed digest"
                );
            }
            // Only the synthetic declarationDigest carries `sha256:`; no identity digest may appear.
            let without_declaration = text.replace(SYNTHETIC_DIGEST, "");
            assert!(
                !without_declaration.contains("sha256:"),
                "keyless context must not emit an unkeyed sha256 digest"
            );
        };

    let optional_variant_shapes = |hasher: Option<&AuditKeyHasher>| -> Vec<CallContextAudit> {
        let mut shapes = Vec::new();
        for (acting_for, service_role) in [
            (None, None),
            (Some(synthetic_acting_for(SYNTHETIC_REGISTER_A)), None),
            (None, Some("lookup")),
            (
                Some(synthetic_acting_for(SYNTHETIC_REGISTER_A)),
                Some("coordinator-start"),
            ),
        ] {
            shapes.push(
                CallContextAudit::person_function(
                    hasher,
                    synthetic_call("submit-application"),
                    synthetic_person("citizen"),
                    acting_for,
                    service_role,
                )
                .unwrap(),
            );
        }
        for (roles, _) in role_combinations() {
            shapes.extend([
                CallContextAudit::machine(
                    hasher,
                    synthetic_call("sync-records"),
                    SYNTHETIC_CLIENT_SUB,
                    roles,
                )
                .unwrap(),
                CallContextAudit::coordinator(
                    hasher,
                    synthetic_call("issue-certificate"),
                    SYNTHETIC_CLIENT_SUB,
                    synthetic_run(),
                    roles,
                )
                .unwrap(),
                CallContextAudit::schedule(
                    hasher,
                    synthetic_call("nightly-sweep"),
                    SYNTHETIC_CLIENT_SUB,
                    synthetic_run(),
                    roles,
                )
                .unwrap(),
                CallContextAudit::queued_webhook(
                    hasher,
                    synthetic_call("process-event"),
                    SYNTHETIC_CLIENT_SUB,
                    synthetic_run(),
                    SYNTHETIC_WEBHOOK_EVENT_ID,
                    roles,
                )
                .unwrap(),
            ]);
        }
        for service_role in [None, Some("lookup")] {
            shapes.push(
                CallContextAudit::inline_webhook(
                    hasher,
                    synthetic_call("intake-hook"),
                    SYNTHETIC_INLINE_WEBHOOK_SUB,
                    SYNTHETIC_WEBHOOK_EVENT_ID,
                    service_role,
                )
                .unwrap(),
            );
        }
        shapes
    };

    let keyed_shapes = all_seven_shapes(Some(&keyed));
    let none_shapes = all_seven_shapes(None);
    let keyed_variants = optional_variant_shapes(Some(&keyed));
    let none_variants = optional_variant_shapes(None);

    for hasher in keyless_profiles {
        for ((keyless_ctx, none_ctx), keyed_ctx) in all_seven_shapes(hasher)
            .into_iter()
            .zip(none_shapes.iter())
            .zip(keyed_shapes.iter())
            .chain(
                optional_variant_shapes(hasher)
                    .into_iter()
                    .zip(none_variants.iter())
                    .zip(keyed_variants.iter()),
            )
        {
            assert_eq!(&keyless_ctx, none_ctx);
            assert_matches_keyed_minus_four(&keyless_ctx, keyed_ctx);
        }
    }
}

#[test]
fn deserializes_strictly_round_trips_all_shapes_and_refuses_unknown_or_missing_required_fields() {
    let keyed = keyed_hasher();
    let unkeyed = AuditKeyHasher::unkeyed_dev_only();

    for hasher in [Some(&keyed), None, Some(&unkeyed)] {
        for context in all_seven_shapes(hasher) {
            let encoded = serde_json::to_string(&context).expect("serializes");
            let decoded: CallContextAudit =
                serde_json::from_str(&encoded).expect("round-trips call context");
            assert_eq!(decoded, context);
            assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                serde_json::to_value(&context).unwrap()
            );

            let record = SyntheticAuditRecord {
                event: "synthetic.read".to_owned(),
                call_context: Some(context),
            };
            let record_json = serde_json::to_string(&record).expect("record serializes");
            let decoded_record: SyntheticAuditRecord =
                serde_json::from_str(&record_json).expect("record round-trips");
            assert_eq!(decoded_record, record);
        }
    }

    // Minimal shape with every optional field omitted deserializes with defaults.
    let minimal_json = json!({
        "callerKind": "person",
        "via": "page",
        "callId": SYNTHETIC_CALL_ID,
    });
    let minimal: CallContextAudit =
        serde_json::from_value(minimal_json.clone()).expect("minimal shape deserializes");
    assert_eq!(serde_json::to_value(&minimal).unwrap(), minimal_json);

    // Outer record without optional callContext also deserializes cleanly.
    let without_context: SyntheticAuditRecord =
        serde_json::from_value(json!({ "event": "synthetic.read" }))
            .expect("missing optional callContext deserializes");
    assert_eq!(
        without_context,
        SyntheticAuditRecord {
            event: "synthetic.read".to_owned(),
            call_context: None,
        }
    );

    // Pseudonym strings stay unconstrained on read (e.g., key-versioned or custom strings).
    let versioned_principal = format!("hmac-sha256:v7:{}", "a".repeat(64));
    let custom_client = "custom-opaque-client-pseudonym";
    let versioned_acting_for = format!("hmac-sha256:v7:{}", "b".repeat(64));
    let unconstrained_json = json!({
        "callerKind": "person",
        "via": "page",
        "callId": SYNTHETIC_CALL_ID,
        "principalPseudonym": versioned_principal,
        "clientPseudonym": custom_client,
        "actingForReference": versioned_acting_for,
    });
    let unconstrained: CallContextAudit = serde_json::from_value(unconstrained_json.clone())
        .expect("unconstrained pseudonym strings deserialize");
    assert_eq!(
        serde_json::to_value(&unconstrained).unwrap(),
        unconstrained_json
    );
    let unconstrained_debug = format!("{unconstrained:?}");
    assert!(!unconstrained_debug.contains(&versioned_principal));
    assert!(!unconstrained_debug.contains(custom_client));
    assert!(!unconstrained_debug.contains(&versioned_acting_for));

    // Unknown members are refused by deny_unknown_fields.
    for unknown in [
        json!({
            "callerKind": "person",
            "via": "page",
            "callId": SYNTHETIC_CALL_ID,
            "unexpectedMember": "value",
        }),
        json!({
            "callerKind": "service",
            "via": "machine",
            "callId": SYNTHETIC_CALL_ID,
            "sub": "raw-subject",
        }),
    ] {
        let err = serde_json::from_value::<CallContextAudit>(unknown)
            .expect_err("unknown member must be refused");
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    // Missing required fields and invalid enum spellings are refused.
    for invalid in [
        json!({ "via": "page", "callId": SYNTHETIC_CALL_ID }),
        json!({ "callerKind": "person", "callId": SYNTHETIC_CALL_ID }),
        json!({ "callerKind": "person", "via": "page" }),
        json!({ "callerKind": "admin", "via": "page", "callId": SYNTHETIC_CALL_ID }),
        json!({ "callerKind": "service", "via": "batch", "callId": SYNTHETIC_CALL_ID }),
    ] {
        assert!(
            serde_json::from_value::<CallContextAudit>(invalid).is_err(),
            "invalid callContext must fail deserialization"
        );
    }
}

#[test]
fn try_map_pseudonyms_rewrites_only_present_pseudonyms_and_propagates_caller_errors() {
    #[derive(Debug, Eq, PartialEq)]
    enum SyntheticRewriteError {
        UnexpectedPrefix,
        RejectedSecond,
    }

    let keyed = keyed_hasher();
    let expected_principal =
        derive_principal_pseudonym(&keyed, SYNTHETIC_ISSUER_A, SYNTHETIC_PERSON_SUB).unwrap();
    let expected_party_ref =
        derive_acting_for_reference(&keyed, SYNTHETIC_REGISTER_A, SYNTHETIC_PARTY_UUID).unwrap();
    let expected_client = derive_client_pseudonym(&keyed, SYNTHETIC_CLIENT_SUB).unwrap();

    let version_prefix = |value: &str| -> Result<String, SyntheticRewriteError> {
        let digest = value
            .strip_prefix("hmac-sha256:")
            .ok_or(SyntheticRewriteError::UnexpectedPrefix)?;
        Ok(format!("hmac-sha256:v7:{digest}"))
    };

    let [direct, person_fn, _machine, _coordinator, _schedule, queued_webhook, _inline] =
        all_seven_shapes(Some(&keyed));
    let [keyless_direct, ..] = all_seven_shapes(None);
    let all_three: CallContextAudit = serde_json::from_value(json!({
        "callerKind": "person",
        "via": "page",
        "callId": SYNTHETIC_CALL_ID,
        "principalPseudonym": expected_principal,
        "clientPseudonym": expected_client,
        "actingForReference": expected_party_ref,
    }))
    .unwrap();

    let rewrite_cases = [
        (
            "person function with acting_for",
            person_fn,
            vec![
                ("principalPseudonym", expected_principal.as_str()),
                ("actingForReference", expected_party_ref.as_str()),
            ],
        ),
        (
            "queued webhook",
            queued_webhook,
            vec![("clientPseudonym", expected_client.as_str())],
        ),
        (
            "all three pseudonyms present",
            all_three,
            vec![
                ("principalPseudonym", expected_principal.as_str()),
                ("clientPseudonym", expected_client.as_str()),
                ("actingForReference", expected_party_ref.as_str()),
            ],
        ),
    ];

    for (label, ctx, expected_fields) in rewrite_cases {
        let mut expected_json = serde_json::to_value(&ctx).unwrap();
        let mut seen = Vec::new();
        let rewritten = ctx
            .try_map_pseudonyms(|value| {
                seen.push(value.to_owned());
                version_prefix(value)
            })
            .expect(label);

        let expected_inputs: Vec<String> = expected_fields
            .iter()
            .map(|(_, val)| (*val).to_owned())
            .collect();
        assert_eq!(seen, expected_inputs);

        let obj = expected_json.as_object_mut().unwrap();
        let debug = format!("{rewritten:?}");
        for (key, original) in &expected_fields {
            let v7 = version_prefix(original).unwrap();
            assert!(!debug.contains(&v7), "rewritten pseudonym leaked in Debug");
            obj.insert((*key).to_owned(), json!(v7));
        }
        let rewritten_json = serde_json::to_value(&rewritten).unwrap();
        assert_eq!(rewritten_json, expected_json);
        let round_trip: CallContextAudit = serde_json::from_value(rewritten_json).unwrap();
        assert_eq!(round_trip, rewritten);
    }

    // Keyless context has zero present pseudonyms: closure is never invoked.
    let mut keyless_calls = 0usize;
    let keyless_after = keyless_direct
        .clone()
        .try_map_pseudonyms(|_| -> Result<String, SyntheticRewriteError> {
            keyless_calls += 1;
            Err(SyntheticRewriteError::UnexpectedPrefix)
        })
        .expect("keyless context skips absent pseudonyms");
    assert_eq!(keyless_calls, 0);
    assert_eq!(keyless_after, keyless_direct);

    // Caller prefix errors propagate directly and short-circuit on the failing field.
    let missing_prefix: CallContextAudit = serde_json::from_value(json!({
        "callerKind": "service",
        "via": "machine",
        "callId": SYNTHETIC_CALL_ID,
        "clientPseudonym": "unprefixed-digest",
    }))
    .unwrap();
    let mut missing_prefix_calls = 0usize;
    assert_eq!(
        missing_prefix.try_map_pseudonyms(|value| {
            missing_prefix_calls += 1;
            version_prefix(value)
        }),
        Err(SyntheticRewriteError::UnexpectedPrefix)
    );
    assert_eq!(missing_prefix_calls, 1);

    for (fail_on_call, expected_err) in [
        (1usize, SyntheticRewriteError::UnexpectedPrefix),
        (2usize, SyntheticRewriteError::RejectedSecond),
    ] {
        let mut calls = 0usize;
        let err = direct
            .clone()
            .try_map_pseudonyms(|value| {
                calls += 1;
                if calls == fail_on_call {
                    return Err(match fail_on_call {
                        1 => SyntheticRewriteError::UnexpectedPrefix,
                        _ => SyntheticRewriteError::RejectedSecond,
                    });
                }
                version_prefix(value)
            })
            .unwrap_err();
        assert_eq!(err, expected_err);
        assert_eq!(calls, fail_on_call);
    }
}
