// SPDX-License-Identifier: Apache-2.0
//! Entity hooks are the shared hook contract's declaration shape, narrowed to
//! the Base Registry Engine's trigger and condition vocabulary.
//!
//! These tests hold the authored spelling: `hooks` is the only accepted key,
//! the replaced `events` key is refused by name, a hook reads as a shared
//! `HookDeclaration`, and the phases and handler kinds the engine cannot run
//! are refused rather than compiled into something that never fires.

use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{
    parse_module_json, parse_project_json, HookSource, ModuleAssetSource,
};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::model::CompiledHookHandlerKind;
use registry_platform_hooks::{HookDeclaration, HookHandlerKind, HookHandlerSource, HookPhase};
use serde_json::{json, Value};
fn project_with_hooks(hooks: Value) -> Value {
    json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id": "hook-contract", "version": "1", "defaultLanguage": "en",
                     "canonicalBaseIri": "https://hook-contract.example.test"},
        "recordTypes": {"case": {
            "primaryDataset": "test-dataset",
            "route": "cases",
            "mutationMode": "mutable",
            "tombstone": true,
            "classification": "internal",
            "fields": [
                {"id": "label", "type": "string", "maximumLength": 64, "classification": "public"},
                {"id": "region", "type": "string", "maximumLength": 32, "classification": "internal"}
            ],
            "hooks": hooks
        }}
    })
}

fn url_hook() -> Value {
    json!({
        "id": "case-created",
        "phase": "after",
        "trigger": "created",
        "projection": ["label", "region"],
        "when": {"type": "fields", "afterEquals": {"region": "north"}},
        "handler": {"type": "url", "destinationId": "case-operations"}
    })
}

const RHAI_HOOK_SOURCE: &str = "fn handle(ctx) { #{\"answer\": \"none\"} }";

fn rhai_asset(path: &str, source: &str) -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: path.to_owned(),
        bytes: source.as_bytes().to_vec(),
    }
}

fn compile(value: &Value) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    compile_with_assets(value, &[])
}

fn compile_with_assets(
    value: &Value,
    assets: &[ModuleAssetSource],
) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(value).expect("project serializes"))
        .expect("project parses");
    compile_project_with_assets(&project, &[], assets, CompileProfile::Authoring)
}

fn parse_failure(value: &Value) -> CompileFailure {
    parse_project_json(&serde_json::to_vec(value).expect("project serializes"))
        .expect_err("the replaced key is refused")
}

fn assert_diagnostic(failure: &CompileFailure, code: &str, needle: &str) {
    let matched = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .unwrap_or_else(|| panic!("missing diagnostic {code:?}: {:?}", failure.diagnostics()));
    assert!(
        matched.message.contains(needle),
        "diagnostic {code:?} does not name {needle:?}: {}",
        matched.message
    );
}

fn assert_diagnostic_path(failure: &CompileFailure, code: &str, expected_path: &str) {
    let matched = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .unwrap_or_else(|| panic!("missing diagnostic {code:?}: {:?}", failure.diagnostics()));
    assert_eq!(expected_path, matched.path, "diagnostic {code:?}");
}

#[test]
fn retired_module_hook_is_refused_before_asset_lookup() {
    let mut hook = url_hook();
    hook["handler"] = json!({"type": "wasm", "module": "hooks/case.wasm",
                             "abi": "registry.hook-handler/v1"});
    let failure = parse_failure(&project_with_hooks(json!([hook])));
    assert!(failure
        .diagnostics()
        .iter()
        .any(|d| d.path.contains("handler")));
}

#[test]
fn an_entity_declares_hooks_in_the_shared_declaration_shape() {
    let project = parse_project_json(
        &serde_json::to_vec(&project_with_hooks(json!([url_hook()]))).expect("project serializes"),
    )
    .expect("project parses");
    let hook = &project.entities[0].hooks[0];
    assert_eq!("case-created", hook.id);
    assert_eq!(HookPhase::After, hook.phase);
    assert_eq!(
        Some(&HookHandlerSource::Url {
            destination_id: "case-operations".to_owned()
        }),
        hook.handler.as_ref()
    );
}

#[test]
fn a_hook_reads_as_a_shared_hook_declaration() {
    let hook: HookSource = serde_json::from_value(url_hook()).expect("hook parses");
    let shared: HookDeclaration =
        serde_json::from_value(serde_json::to_value(&hook).expect("hook serializes"))
            .expect("a Base Registry Engine hook is a shared hook declaration");
    assert_eq!(hook.id, shared.id);
    assert_eq!(hook.phase, shared.phase);
    assert_eq!(hook.projection, shared.projection.into());
    assert_eq!(hook.handler.expect("handler declared"), shared.handler);
}

#[test]
fn an_events_member_is_refused_as_an_unknown_field_in_a_project() {
    let mut project = project_with_hooks(json!([]));
    let entity = project["recordTypes"]["case"]
        .as_object_mut()
        .expect("entity object");
    entity.remove("hooks");
    entity.insert("events".to_owned(), json!([url_hook()]));
    assert_diagnostic(
        &parse_failure(&project),
        "config.unknown-key",
        "`events` is not a member",
    );
}

#[test]
fn an_events_member_is_refused_as_an_unknown_field_in_a_module() {
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
        "id": "case-events",
        "version": "1",
        "extendRecordTypes": {"case": {"events": [url_hook()]}}
    });
    let failure = parse_module_json(&serde_json::to_vec(&module).expect("module serializes"))
        .expect_err("the unknown key is refused");
    assert_diagnostic(&failure, "config.unknown-key", "`events` is not a member");
}

#[test]
fn an_entity_hook_refuses_the_before_phase() {
    let mut hook = url_hook();
    hook["phase"] = json!("before");
    let failure = compile(&project_with_hooks(json!([hook]))).expect_err("before is refused");
    assert_diagnostic(&failure, "breg.hook.phase-unsupported", "after");
}

#[test]
fn a_before_phase_hook_still_refuses_the_url_handler_kind() {
    let mut hook = url_hook();
    hook["phase"] = json!("before");
    let failure = compile(&project_with_hooks(json!([hook]))).expect_err("before url is refused");
    assert_diagnostic(&failure, "breg.hook.handler-kind-unsupported", "before");
}

#[test]
fn an_after_phase_hook_compiles_a_rhai_handler_into_a_local_delivery() {
    let mut hook = url_hook();
    hook["handler"] = json!({"type": "rhai", "script": "hooks/case.rhai",
                             "abi": "registry.hook-handler/v1"});
    let compiled = compile_with_assets(
        &project_with_hooks(json!([hook])),
        &[rhai_asset("hooks/case.rhai", RHAI_HOOK_SOURCE)],
    )
    .expect("a rhai hook compiles");
    let delivery = &compiled.event_deliveries().deliveries[0];
    assert_eq!(None, delivery.destination_id);
    assert_eq!(HookHandlerKind::Rhai, delivery.handler_kind());
    let handler = delivery.handler.as_ref().expect("handler compiled");
    assert_eq!(CompiledHookHandlerKind::Rhai, handler.kind);
    assert_eq!("registry.hook-handler/v1", handler.abi);
    assert!(
        handler.digest.starts_with("sha256:"),
        "handler digest is not a sha256 spelling: {}",
        handler.digest
    );
    assert_eq!(RHAI_HOOK_SOURCE.as_bytes(), handler.bytes.as_slice());
}

#[test]
fn an_after_phase_rhai_hook_requires_its_script_asset() {
    let mut hook = url_hook();
    hook["handler"] = json!({"type": "rhai", "script": "hooks/case.rhai",
                             "abi": "registry.hook-handler/v1"});
    let failure = compile(&project_with_hooks(json!([hook]))).expect_err("the asset is missing");
    assert_diagnostic(
        &failure,
        "breg.hook.handler-source-missing",
        "hooks/case.rhai",
    );
}

#[test]
fn an_after_phase_rhai_hook_requires_a_handle_entry_point() {
    let mut hook = url_hook();
    hook["handler"] = json!({"type": "rhai", "script": "hooks/case.rhai",
                             "abi": "registry.hook-handler/v1"});
    let failure = compile_with_assets(
        &project_with_hooks(json!([hook])),
        &[rhai_asset("hooks/case.rhai", "fn other(ctx) { #{} }")],
    )
    .expect_err("a script without handle is refused");
    assert_diagnostic(&failure, "breg.hook.handler-entrypoint", "handle");
}

#[test]
fn a_rhai_hook_program_error_names_its_record_type_and_hook() {
    for (code, source) in [
        (
            "breg.hook.handler-parse",
            "fn handle(ctx) { #{answer: \"none\"",
        ),
        (
            "breg.hook.handler-entrypoint",
            "fn other(ctx) { #{answer: \"none\"} }",
        ),
    ] {
        let mut project = project_with_hooks(json!([url_hook()]));
        let mut second = project["recordTypes"]["case"].clone();
        second["route"] = json!("applications");
        second["hooks"] = json!([{
            "id": "application-created",
            "phase": "after",
            "trigger": "created",
            "projection": ["label", "region"],
            "handler": {
                "type": "rhai",
                "script": "hooks/application.rhai",
                "abi": "registry.hook-handler/v1"
            }
        }]);
        project["recordTypes"]
            .as_object_mut()
            .expect("recordTypes is a mapping")
            .insert("application".to_owned(), second);

        let failure =
            compile_with_assets(&project, &[rhai_asset("hooks/application.rhai", source)])
                .expect_err("the second Record type's hook program is refused");

        assert_diagnostic_path(
            &failure,
            code,
            "recordTypes[id=application].hooks[id=application-created].handler.script",
        );
    }
}

#[test]
fn an_after_phase_rhai_hook_refuses_a_handler_abi_version_one_does_not_define() {
    let mut hook = url_hook();
    hook["handler"] = json!({"type": "rhai", "script": "hooks/case.rhai",
                             "abi": "registry.hook-handler/v2"});
    let failure = compile_with_assets(
        &project_with_hooks(json!([hook])),
        &[rhai_asset("hooks/case.rhai", RHAI_HOOK_SOURCE)],
    )
    .expect_err("an unknown handler abi is refused");
    assert_diagnostic(
        &failure,
        "breg.hook.handler-abi-unsupported",
        "registry.hook-handler/v1",
    );
}

#[test]
fn a_url_hook_still_compiles_with_its_destination_and_no_handler() {
    let compiled = compile(&project_with_hooks(json!([url_hook()]))).expect("a url hook compiles");
    let delivery = &compiled.event_deliveries().deliveries[0];
    assert_eq!(Some("case-operations"), delivery.destination_id.as_deref());
    assert_eq!(HookHandlerKind::Url, delivery.handler_kind());
    assert!(
        delivery.handler.is_none(),
        "a url delivery holds no program"
    );
}

#[test]
fn a_hook_without_a_handler_is_recorded_outside_production_and_refused_in_it() {
    let mut hook = url_hook();
    hook.as_object_mut().expect("hook object").remove("handler");
    let value = project_with_hooks(json!([hook]));
    compile(&value).expect("a recorded-only hook compiles for authoring");

    let project = parse_project_json(&serde_json::to_vec(&value).expect("project serializes"))
        .expect("project parses");
    let failure = compile_project(&project, &[], CompileProfile::Production)
        .expect_err("production requires a delivery");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.event.delivery-required"),
        "missing production delivery diagnostic: {:?}",
        failure.diagnostics()
    );
}
