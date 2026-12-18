// SPDX-License-Identifier: Apache-2.0
//! Authoring and compilation of statistical release hooks.

#[path = "support/release_hooks_model.rs"]
mod model;

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::{parse_project_json, ReleaseEventTransition};
use registry_breg::diagnostics::{CompileFailure, DiagnosticSeverity};
use registry_breg::model::CompiledEventOwner;
use serde_json::{json, Value};

fn compile(source: &Value) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    compile_project(
        &parse_project_json(&serde_json::to_vec(source).unwrap())?,
        &[],
        CompileProfile::Authoring,
    )
}

fn error_codes(failure: &CompileFailure) -> Vec<(String, String)> {
    failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect()
}

#[test]
fn release_hooks_compile_a_dataset_owner_fixed_schema_and_both_transitions_by_default() {
    let mut withdrawn_only = model::url_hook();
    withdrawn_only["id"] = json!("withdrawal-notice");
    withdrawn_only["transitions"] = json!(["withdrawn"]);
    let registry = compile(&model::source(json!([model::url_hook(), withdrawn_only])))
        .expect("release hooks compile");
    let dataset = &registry.statistical_datasets()["births"];
    assert_eq!(dataset.hooks.len(), 2);
    assert_eq!(
        registry_breg::release_hooks::matching_transitions(&dataset.hooks[0].transitions)
            .collect::<Vec<_>>(),
        [
            ReleaseEventTransition::Published,
            ReleaseEventTransition::Withdrawn
        ]
    );
    assert_eq!(
        registry_breg::release_hooks::matching_transitions(&dataset.hooks[1].transitions)
            .collect::<Vec<_>>(),
        [ReleaseEventTransition::Withdrawn]
    );
    assert_eq!(
        dataset.hooks[0].display.label.as_deref(),
        Some("Release notice")
    );
    let deliveries = &registry.event_deliveries().deliveries;
    assert_eq!(deliveries.len(), 2);
    for delivery in deliveries {
        assert_eq!(
            delivery.owner,
            CompiledEventOwner::StatisticalDataset {
                dataset: "births".into()
            }
        );
        assert_eq!(
            delivery.id,
            format!("events.statistics.births.{}.webhook", delivery.event_id)
        );
        assert_eq!(delivery.destination_id.as_deref(), Some("observer"));
        assert!(delivery.handler.is_none());
        assert!(delivery.principal.is_none());
        assert!(delivery.when.is_none());
        assert!(delivery.projection_fields.is_empty());
        assert!(delivery.operator_replay);
        assert_eq!(
            delivery.data_schema,
            registry_breg::release_hooks::RELEASE_EVENT_SCHEMA
        );
        assert_eq!(
            delivery.maximum_payload_bytes,
            registry_breg::release_hooks::MAX_RELEASE_EVENT_PAYLOAD_BYTES
        );
        let packaged = registry
            .artifacts()
            .get(&delivery.data_schema_artifact_path)
            .expect("the package includes its advertised release event schema");
        assert_eq!(
            packaged.bytes,
            registry_platform_canonical_json::canonicalize_json(
                &registry_breg::release_hooks::release_event_schema()
            )
            .unwrap()
        );
    }
}

#[test]
fn release_hooks_leave_the_definition_digest_unchanged() {
    let without = compile(&model::source(json!([]))).expect("dataset compiles");
    let with = compile(&model::source(json!([model::url_hook()]))).expect("dataset compiles");
    assert_eq!(
        without.statistical_datasets()["births"].definition_digest,
        with.statistical_datasets()["births"].definition_digest
    );
}

#[test]
fn committed_release_event_schema_is_the_packaged_schema() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/generated/event-schemas/statistical-release.schema.json");
    let committed = std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "committed release event schema must exist at {}: {error}",
            path.display()
        )
    });
    assert_eq!(
        committed,
        registry_platform_canonical_json::canonicalize_json(
            &registry_breg::release_hooks::release_event_schema()
        )
        .unwrap()
    );
}

#[test]
fn release_event_schema_admits_identifiers_only() {
    let schema = registry_breg::release_hooks::release_event_schema();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .expect("release event schema compiles");
    let data = json!({"datasetId":"births","periodCode":"2026-11","version":3,"status":"final",
        "transition":"withdrawn","definitionDigest":format!("sha256:{}", "a".repeat(64))});
    assert!(validator.is_valid(&data));
    for (member, value) in [
        ("cells", json!([])),
        ("reason", json!("source-data-error")),
        ("contentDigest", json!(format!("sha256:{}", "b".repeat(64)))),
        ("requester", json!("someone")),
        ("purpose", json!("research")),
    ] {
        let mut widened = data.clone();
        widened[member] = value;
        assert!(!validator.is_valid(&widened), "{member} is admitted");
    }
    for (member, value) in [
        ("transition", json!("corrected")),
        ("status", json!("draft")),
        ("version", json!(0)),
    ] {
        let mut changed = data.clone();
        changed[member] = value.clone();
        assert!(
            !validator.is_valid(&changed),
            "{member} {value} is admitted"
        );
    }
}

#[test]
fn an_unknown_release_transition_is_refused() {
    let mut hook = model::url_hook();
    hook["transitions"] = json!(["corrected"]);
    let failure = parse_project_json(&serde_json::to_vec(&model::source(json!([hook]))).unwrap())
        .expect_err("an unknown transition is refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.unknown-variant"),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn a_duplicate_release_hook_id_is_refused() {
    let failure = parse_project_json(
        &serde_json::to_vec(&model::source(json!([
            model::url_hook(),
            model::url_hook()
        ])))
        .unwrap(),
    )
    .expect_err("a repeated hook id is refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.duplicate-id"),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn a_release_hook_destination_follows_the_logical_destination_rules() {
    for destination in ["Observer", "1observer", "observer.example", &"o".repeat(65)] {
        let mut hook = model::url_hook();
        hook["handler"]["destinationId"] = json!(destination);
        let failure = compile(&model::source(json!([hook])))
            .expect_err("an invalid destination id is refused");
        assert!(
            error_codes(&failure).contains(&(
                "breg.event.hook-destination-invalid".to_owned(),
                "statisticalDatasets[id=births].hooks[id=release-notice].handler.destinationId"
                    .to_owned()
            )),
            "{destination}: {:?}",
            failure.diagnostics()
        );
    }
    for destination in ["observer", "release_observer-2", &"o".repeat(64)] {
        let mut hook = model::url_hook();
        hook["handler"]["destinationId"] = json!(destination);
        compile(&model::source(json!([hook])))
            .unwrap_or_else(|failure| panic!("{destination}: {:?}", failure.diagnostics()));
    }
}

#[test]
fn a_local_release_hook_handler_is_refused() {
    let hook = json!({"id":"local","handler":{"type":"rhai","script":"hooks/local.rhai","abi":"registry.hook-handler/v1"}});
    let failure = compile(&model::source(json!([hook])))
        .expect_err("a release hook answers nothing, so it has no local handler");
    assert!(
        error_codes(&failure).contains(&(
            "breg.statistical-dataset.hook-handler-unsupported".to_owned(),
            "statisticalDatasets[id=births].hooks[id=local].handler.type".to_owned()
        )),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn a_release_hook_on_a_dataset_nobody_publishes_is_refused() {
    let mut source = model::source(json!([model::url_hook()]));
    source["accessProfiles"]["publisher"]["permissions"]["datasets"] =
        json!([{"dataset":"births","operations":["read-live"]}]);
    let failure = compile(&source).expect_err("a hook with no release to observe is refused");
    assert!(
        error_codes(&failure).contains(&(
            "breg.statistical-dataset.hook-without-releases".to_owned(),
            "statisticalDatasets[id=births].hooks".to_owned()
        )),
        "{:?}",
        failure.diagnostics()
    );
}
