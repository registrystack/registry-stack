// SPDX-License-Identifier: Apache-2.0
#[path = "support/proposal_hooks_model.rs"]
mod model;
use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::model::{CompiledActionExecution, CompiledEventOwner};
use registry_breg::package::{compiled_registry_change_set, CompiledRegistryChangeCode};
use serde_json::{json, Value};

fn compile(source: &Value, assets: &[ModuleAssetSource]) -> registry_breg::CompiledRegistry {
    compile_project_with_assets(
        &parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap(),
        &[],
        assets,
        CompileProfile::Authoring,
    )
    .unwrap()
}

#[test]
fn additions_hooks_select_added_by_default_and_by_explicit_transition() {
    use registry_breg::contract::ProposalEventTransition;
    use std::collections::BTreeSet;
    assert!(
        registry_breg::proposal_hooks::matching_transitions(&BTreeSet::new())
            .any(|transition| transition == ProposalEventTransition::Added)
    );
    assert_eq!(
        registry_breg::proposal_hooks::matching_transitions(&BTreeSet::from([
            ProposalEventTransition::Added
        ]))
        .collect::<Vec<_>>(),
        vec![ProposalEventTransition::Added]
    );
}

#[test]
fn proposal_observers_compile_native_owners_fixed_schema_and_reviewed_handlers() {
    let script = b"fn handle(ctx) { #{answer: \"none\"} }";
    let registry = compile(
        &model::source(json!([
            model::url_hook(),
            model::local_hook("local", json!([]))
        ])),
        &[ModuleAssetSource {
            module: None,
            path: "hooks/local.rhai".into(),
            bytes: script.to_vec(),
        }],
    );
    assert_eq!(registry.event_deliveries().deliveries.len(), 2);
    for delivery in &registry.event_deliveries().deliveries {
        assert!(
            matches!(&delivery.owner,CompiledEventOwner::ProposalAction{action} if action=="correct-name")
        );
        assert_eq!(
            delivery.data_schema,
            registry_breg::proposal_hooks::PROPOSAL_EVENT_SCHEMA
        );
        assert!(delivery.projection_fields.is_empty());
        assert!(delivery.principal.is_none());
        assert!(delivery.when.is_none());
        let package_schema = registry
            .artifacts()
            .get(&delivery.data_schema_artifact_path)
            .expect("the package includes its advertised Proposal event schema");
        assert_eq!(
            package_schema.bytes,
            include_bytes!(
                "../../../products/breg/generated/event-schemas/proposal-lifecycle.schema.json"
            )
        );
    }
    let local = registry
        .event_deliveries()
        .deliveries
        .iter()
        .find(|delivery| delivery.event_id == "local")
        .unwrap();
    assert_eq!(local.handler.as_ref().unwrap().bytes, script);
    let CompiledActionExecution::Proposal { proposal } = &registry.actions().actions[0].execution
    else {
        panic!("Proposal")
    };
    assert_eq!(proposal.hooks.len(), 2);
}

fn read_committed_event_schema(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/generated/event-schemas")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "committed event schema must exist at {}: {error}",
            path.display()
        )
    })
}

fn compile_draft202012(schema: &Value) -> jsonschema::JSONSchema {
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(schema)
        .expect("schema compiles as Draft 2020-12")
}

fn assert_valid_against(validator: &jsonschema::JSONSchema, instance: &Value, label: &str) {
    if let Err(errors) = validator.validate(instance) {
        let messages: Vec<String> = errors.map(|error| error.to_string()).collect();
        panic!("{label} must validate: {messages:?}");
    }
}

fn sample_hook_envelope(
    id: &str,
    event_type: &str,
    subject: registry_platform_hooks::EventSubject,
    dataschema: &str,
    data: Value,
    causation: registry_platform_hooks::Causation,
) -> Value {
    use registry_platform_hooks::{EnvelopeLimits, HookEnvelope};
    let envelope = HookEnvelope {
        id: id.to_owned(),
        event_type: event_type.to_owned(),
        source: "urn:registrystack:registry:directory:instance:prod".to_owned(),
        time: time::macros::datetime!(2026-09-18 12:00:00 UTC),
        subject,
        dataschema: dataschema.to_owned(),
        data,
        causation,
    };
    let canonical = envelope
        .to_canonical_bytes(&EnvelopeLimits::default())
        .expect("sample hook envelope serializes to canonical JSON");
    serde_json::from_slice(&canonical).expect("canonical hook envelope parses as JSON")
}

#[test]
fn committed_hook_envelope_schema_validates_serialized_subjects_and_refuses_invalid_shapes() {
    use registry_platform_hooks::{Causation, EventSubject};

    let envelope_bytes = read_committed_event_schema("hook-envelope.schema.json");
    let lifecycle_bytes = read_committed_event_schema("proposal-lifecycle.schema.json");
    assert_ne!(
        envelope_bytes, lifecycle_bytes,
        "outer hook envelope schema must stay distinct from the proposal lifecycle data schema"
    );
    assert_eq!(
        lifecycle_bytes.as_slice(),
        registry_platform_canonical_json::canonicalize_json(
            &registry_breg::proposal_hooks::proposal_event_schema()
        )
        .expect("proposal lifecycle schema canonicalizes")
        .as_slice(),
        "existing proposal lifecycle data schema must remain byte-identical"
    );

    let schema_value: Value = serde_json::from_slice(&envelope_bytes)
        .expect("committed hook envelope schema is valid JSON");
    assert_eq!(
        envelope_bytes,
        registry_platform_canonical_json::canonicalize_json(&schema_value)
            .expect("hook envelope schema canonicalizes"),
        "committed hook envelope schema must use canonical JSON bytes"
    );
    assert_eq!(
        schema_value.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema"),
        "hook envelope schema must target JSON Schema Draft 2020-12"
    );
    let validator = compile_draft202012(&schema_value);

    let record_event_id = "4e2f6d6c-6f0a-4c2f-9c1a-2d0f7a8b6c51";
    let record_ref = "hmac-sha256:8f14e45fceea467a9cc18b2a4b9e2a1103b41d5ad4c88c8f2a0a9ac4f4c0d2b7";
    let record_dataschema =
        "urn:breg:event-schema:directory:entry:entry.created:sha256:3f786850e387550fdab836ed7e6dc881de23001b";
    let record_envelope = sample_hook_envelope(
        record_event_id,
        "entry.created",
        EventSubject::record(record_ref, 3),
        record_dataschema,
        json!({
            "recordType": "entry",
            "recordId": "8f14e45f-ceea-467a-9cc1-8b2a4b9e2a11",
            "revision": 3,
            "trigger": "created",
            "packageRevision": "sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
            "values": {"status": "active"}
        }),
        Causation::root(record_event_id),
    );
    assert_eq!(record_envelope["type"], json!("entry.created"));
    assert_eq!(record_envelope["dataschema"], json!(record_dataschema));
    assert_eq!(
        record_envelope["subject"],
        json!({"recordReference": record_ref, "recordRevision": 3})
    );
    assert_valid_against(
        &validator,
        &record_envelope,
        "serialized record-subject envelope",
    );

    let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let proposal_data = json!({
        "actionId": "correct-name",
        "actionRevision": digest,
        "proposalId": "019934b2-1f2e-7c3a-9d4b-6f1e2a3b4c5f",
        "submissionVersion": 1,
        "revision": 7,
        "fromState": "draft",
        "state": "submitted",
        "transition": "submitted",
        "effectDigest": digest,
        "authorityKind": "caller",
        "systemApplyGrantRevision": null,
        "turn": "official"
    });
    let lifecycle_schema: Value =
        serde_json::from_slice(&lifecycle_bytes).expect("lifecycle schema is valid JSON");
    assert_valid_against(
        &compile_draft202012(&lifecycle_schema),
        &proposal_data,
        "proposal lifecycle payload",
    );

    let proposal_root_id = "019934b2-1f2e-7c3a-9d4b-6f1e2a3b4c5d";
    let proposal_event_id = "019934b2-1f2e-7c3a-9d4b-6f1e2a3b4c5e";
    let proposal_ref = "/v1/proposals/019934b2-1f2e-7c3a-9d4b-6f1e2a3b4c5f";
    let proposal_envelope = sample_hook_envelope(
        proposal_event_id,
        "proposal.submitted",
        EventSubject::proposal(proposal_ref, 7),
        registry_breg::proposal_hooks::PROPOSAL_EVENT_SCHEMA,
        proposal_data,
        Causation::root(proposal_root_id)
            .child(proposal_root_id)
            .expect("child causation is valid"),
    );
    assert_eq!(proposal_envelope["type"], json!("proposal.submitted"));
    assert_eq!(
        proposal_envelope["subject"],
        json!({"proposalReference": proposal_ref, "proposalRevision": 7})
    );
    assert_valid_against(
        &validator,
        &proposal_envelope,
        "serialized proposal-subject envelope",
    );

    // Closed outer envelope and causation object, required fields, hop ceiling, and non-null parent.
    type EnvelopeMutation = fn(&mut Value);
    let envelope_mutations: [(&str, EnvelopeMutation); 5] = [
        ("extra top-level envelope field", |value| {
            value["attempt"] = json!(1);
        }),
        ("missing required top-level field", |value| {
            value.as_object_mut().expect("object").remove("subject");
        }),
        ("extra causation field", |value| {
            value["causation"]["extra"] = json!(true);
        }),
        ("causation hop above ceiling", |value| {
            value["causation"]["hop"] = json!(registry_platform_hooks::HOP_CEILING + 1);
        }),
        ("null causation parent", |value| {
            value["causation"]["parent"] = Value::Null;
        }),
    ];
    for (label, mutate) in envelope_mutations {
        let mut candidate = proposal_envelope.clone();
        mutate(&mut candidate);
        assert!(!validator.is_valid(&candidate), "{label} must be rejected");
    }

    // Mixed, open, and nonpositive-revision subject shapes are refused.
    for (label, invalid_subject) in [
        (
            "mixed recordReference and proposalRevision",
            json!({"recordReference": record_ref, "proposalRevision": 1}),
        ),
        (
            "mixed proposalReference and recordRevision",
            json!({"proposalReference": proposal_ref, "recordRevision": 1}),
        ),
        (
            "proposal subject with extra recordReference",
            json!({"proposalReference": proposal_ref, "proposalRevision": 1, "recordReference": record_ref}),
        ),
        (
            "record subject with extra proposalReference",
            json!({"recordReference": record_ref, "recordRevision": 1, "proposalReference": proposal_ref}),
        ),
        (
            "record subject with unknown extra field",
            json!({"recordReference": record_ref, "recordRevision": 1, "extra": true}),
        ),
        (
            "proposal subject with unknown extra field",
            json!({"proposalReference": proposal_ref, "proposalRevision": 1, "extra": true}),
        ),
        (
            "record subject with zero revision",
            json!({"recordReference": record_ref, "recordRevision": 0}),
        ),
        (
            "record subject with negative revision",
            json!({"recordReference": record_ref, "recordRevision": -1}),
        ),
        (
            "proposal subject with zero revision",
            json!({"proposalReference": proposal_ref, "proposalRevision": 0}),
        ),
        (
            "proposal subject with negative revision",
            json!({"proposalReference": proposal_ref, "proposalRevision": -1}),
        ),
    ] {
        let mut candidate = record_envelope.clone();
        candidate["subject"] = invalid_subject;
        assert!(
            !validator.is_valid(&candidate),
            "invalid subject must be rejected: {label}"
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn committed_hook_envelope_schema_matches_derived_schemars_output() {
    let derived =
        serde_json::to_value(schemars::schema_for!(registry_platform_hooks::HookEnvelope))
            .expect("HookEnvelope derives JSON Schema");
    let canonical = registry_platform_canonical_json::canonicalize_json(&derived)
        .expect("derived hook envelope schema canonicalizes");
    assert_eq!(
        read_committed_event_schema("hook-envelope.schema.json"),
        canonical,
        "committed hook-envelope.schema.json must match canonical derived HookEnvelope schema"
    );
}

#[test]
fn observer_changes_bind_the_package_without_changing_frozen_action_semantics() {
    let original = compile(&model::source(json!([])), &[]);
    let changed = compile(&model::source(json!([model::url_hook()])), &[]);
    assert_eq!(
        original.actions().actions[0].definition_revision,
        changed.actions().actions[0].definition_revision
    );
    assert_ne!(original.revision(), changed.revision());
    assert_ne!(
        original.artifacts().canonical_inventory_bytes().unwrap(),
        changed.artifacts().canonical_inventory_bytes().unwrap()
    );
}

#[test]
fn observer_presentation_is_not_an_action_authority_change() {
    let mut before_hook = model::url_hook();
    before_hook["label"] = json!("Proposal submitted");
    let before = compile(&model::source(json!([before_hook.clone()])), &[]);

    let mut presented_hook = before_hook.clone();
    presented_hook["label"] = json!("Proposal sent");
    presented_hook["description"] = json!("Presentation only");
    let presented = compile(&model::source(json!([presented_hook.clone()])), &[]);
    let CompiledActionExecution::Proposal { proposal } = &presented.actions().actions[0].execution
    else {
        panic!("Proposal")
    };
    assert_eq!(
        proposal.hooks[0].display.label.as_deref(),
        Some("Proposal sent")
    );
    assert_ne!(before.revision(), presented.revision());
    assert!(
        compiled_registry_change_set(&before, &presented, "sha256:before")
            .changes
            .iter()
            .all(|change| change.code != CompiledRegistryChangeCode::ActionChanged),
        "Proposal-hook display is retained without changing Action authority"
    );

    let mut changed_destination = presented_hook.clone();
    changed_destination["handler"]["destinationId"] = json!("other-observer");
    let changed_destination = compile(&model::source(json!([changed_destination])), &[]);
    assert!(
        compiled_registry_change_set(&presented, &changed_destination, "sha256:before")
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
        "Proposal-hook destination changes remain operational"
    );

    presented_hook["transitions"] = json!(["submitted", "applied"]);
    let changed_transitions = compile(&model::source(json!([presented_hook])), &[]);
    assert!(
        compiled_registry_change_set(&presented, &changed_transitions, "sha256:before")
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
        "Proposal-hook transition changes remain operational"
    );
}

#[test]
fn proposal_observer_declarations_refuse_authority_projection_and_unknown_transitions() {
    for (key, value) in [
        ("phase", json!("before")),
        ("trigger", json!("request-lifecycle")),
        ("principal", json!("clerk")),
        ("projection", json!(["value"])),
        ("when", json!({"type":"fields"})),
    ] {
        let mut hook = model::url_hook();
        hook[key] = value;
        let error = parse_project_json(&serde_json::to_vec(&model::source(json!([hook]))).unwrap())
            .unwrap_err();
        assert!(format!("{error:?}").contains(key));
    }
    for transitions in [
        json!(["approve-request"]),
        json!(["submitted", "submitted"]),
    ] {
        let mut hook = model::url_hook();
        hook["transitions"] = transitions;
        assert!(
            parse_project_json(&serde_json::to_vec(&model::source(json!([hook]))).unwrap())
                .is_err()
        );
    }
    assert!(parse_project_json(
        &serde_json::to_vec(&model::source(json!([
            model::url_hook(),
            model::url_hook()
        ])))
        .unwrap()
    )
    .is_err());
}

#[test]
fn proposal_local_handlers_use_existing_abi_asset_and_build_admission() {
    let source = model::source(json!([model::local_hook("local", json!([]))]));
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let error =
        compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring).unwrap_err();
    assert!(format!("{error:?}").contains("breg.hook.handler-source-missing"));
    let asset = ModuleAssetSource {
        module: None,
        path: "hooks/local.rhai".into(),
        bytes: b"fn other(ctx) { #{} }".to_vec(),
    };
    let error = compile_project_with_assets(&project, &[], &[asset], CompileProfile::Authoring)
        .unwrap_err();
    assert!(format!("{error:?}").contains("breg.hook.handler-entrypoint"));
    #[cfg(not(feature = "wasm"))]
    {
        let mut source = source;
        source["actions"]["correct-name"]["execution"]["proposal"]["hooks"][0]["handler"] =
            json!({"type":"wasm","module":"hooks/local.wasm","abi":"registry.hook-handler/v1"});
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let error =
            compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring).unwrap_err();
        assert!(format!("{error:?}").contains("breg.hook.handler-wasm-build-unsupported"));
        assert!(!format!("{error:?}").contains("asset-missing"));
    }
}

#[test]
fn ask_hooks_select_asked_and_answered_by_default_and_explicit_filter() {
    use registry_breg::contract::ProposalEventTransition;
    use std::collections::BTreeSet;
    for transition in [
        ProposalEventTransition::Asked,
        ProposalEventTransition::Answered,
    ] {
        assert!(
            registry_breg::proposal_hooks::matching_transitions(&BTreeSet::new())
                .any(|item| item == transition)
        );
        assert_eq!(
            registry_breg::proposal_hooks::matching_transitions(&BTreeSet::from([transition]))
                .collect::<Vec<_>>(),
            vec![transition]
        );
    }
}
