#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0
use registry_breg::{
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_json, read_module_yaml, read_project_yaml, ModuleAssetSource},
    diagnostics::{Diagnostic, DiagnosticSeverity},
    model::CompiledRegistry,
};
use serde_json::{json, Value};
fn project() -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"action-handler-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://example.test"},
        "datasets":{"test-dataset": {}},
        "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","fields":[
            {"id":"name","type":"string","maximumLength":160,"required":true,"classification":"restricted"},
            {"id":"friend","type":"reference","target":"person","classification":"restricted"}
        ]}},
        "actionPlans":{"register-plan": {"runtime":"rhai","source":"handlers/register.rhai","entrypoint":"plan","abi":"registry.action-plan/v1","capabilities":["evidence"]}},
        "actions":{"register-person": {"execution":{"mode":"immediate"},"inputs":[
            {"id":"given-name","apiName":"givenName","type":"string","maximumLength":80,"required":true,"classification":"restricted"},
            {"id":"family-name","type":"string","maximumLength":80,"classification":"restricted"},
            {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"}
        ],"plan":{"type":"scripted","actionPlan":"register-plan","inputs":["given-name","family-name","person"],"refusals":[{"code":"blank-name","label":"A name is required."}],"writes":[
            {"id":"person","target":{"recordType":"person"},"operation":"create","fields":["name","friend"]},
            {"id":"friend","target":{"recordType":"person"},"operation":"create","fields":["name","friend"]},
            {"id":"existing","target":{"fromInput":"person"},"operation":"patch","fields":["name","friend"]}
        ]}}},
        "accessProfiles":{"registrar": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"actions":[{"action":"register-person","operations":["invoke"],"targets":[{"recordType":"person","rowBoundaries":"unrestricted"}],"results":["person","friend","existing"]}]}}}
    })
}

fn contracts() -> Value {
    serde_json::from_str(r#"{"apiVersion": "id.registrystack.org/formats/evidence/client-contracts/v1", "kind": "EvidenceClientContracts", "assuranceProfile": "local", "audience": "urn:example:client:audience:relying-party", "issuedBy": "urn:example:client:issuer", "providedBy": "urn:example:client:provider", "definitions": [{"handle": "status-holds", "requirement": "urn:example:client:requirement:status:v1", "configurationRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "kind": "criterion", "evidenceType": "urn:example:client:evidence-type:status:v1", "purpose": "example-decision", "responseFormats": ["signed-jws", "sd-jwt-vc"], "referenceFrameworks": ["urn:example:client:framework:status:v1"], "subjects": [{"role": "subject", "cardinality": "one", "selector": {"profile": "record-lookup-v1", "valueOrigin": "request", "maximumAggregateBytes": 256, "fields": [{"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 200}, {"type": "date", "name": "recorded_on"}, {"type": "integer", "name": "sequence", "minimum": 0, "maximum": 10}, {"type": "boolean", "name": "confirmed"}, {"type": "controlled-code", "name": "office", "scheme": "urn:example:client:scheme:office", "version": "1", "maximumBytes": 32}]}}], "concepts": [{"handle": "status-holds", "concept": "urn:example:client:concept:status-holds", "required": true, "form": {"type": "boolean"}}]}]}"#).unwrap()
}
fn configured() -> Value {
    let mut source = project();
    source["evidenceProviders"] = json!({"provider": {"contracts":"evidence/contracts.json","subjectResolution":"trusted-provider-exact-selector"}});
    source["actions"]["register-person"]["evidence"] = json!([{"id":"status","provider":"provider","requirement":"urn:example:client:requirement:status:v1","subjects":{"subject":{"profile":"record-lookup-v1"}},"outputs":["status-holds"],"maximumObservationAgeSeconds":60}]);
    source
}
const MINIMAL_WASM_PLAN_WAT: &str = r#"
    (module
      (memory (export "memory") 1)
      (func (export "alloc") (param i32) (result i32) i32.const 0)
      (func (export "handle") (param i32 i32) (result i32) i32.const 0)
      (func (export "result_ptr") (result i32) i32.const 0)
      (func (export "result_len") (result i32) i32.const 0)
    )
"#;

fn contract_asset(contract: &Value) -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: "evidence/contracts.json".into(),
        bytes: serde_json::to_vec(contract).unwrap(),
    }
}

fn compile_with_assets(
    source: Value,
    assets: Vec<ModuleAssetSource>,
) -> Result<CompiledRegistry, registry_breg::CompileFailure> {
    let source = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect("fixture parses without earlier schema or syntax errors");
    compile_project_with_assets(&source, &[], &assets, CompileProfile::Authoring)
}

fn compile(
    source: Value,
    contract: Option<Value>,
) -> Result<CompiledRegistry, registry_breg::CompileFailure> {
    let mut assets = vec![ModuleAssetSource {
        module: None,
        path: "handlers/register.rhai".into(),
        bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
    }];
    if let Some(contract) = contract {
        assets.push(contract_asset(&contract));
    }
    compile_with_assets(source, assets)
}

fn compile_errors(failure: &registry_breg::CompileFailure) -> Vec<&Diagnostic> {
    failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .collect()
}

fn proposal_with_commit_evidence() -> (Value, Value) {
    let mut source = configured();
    let action = &mut source["actions"]["register-person"];
    action.as_object_mut().unwrap().remove("evidence");
    action["execution"] = json!({"mode":"proposal","proposal":{
        "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"operator-erase"}
    }});
    action["inputs"][0]["minimumLength"] = json!(1);
    action["commitGuards"] = json!({
        "targets":[{"input":"person","revision":"unchanged"}],
        "evidence":[{
            "id":"commit-status","provider":"provider","requirement":"urn:example:client:requirement:status:v1",
            "subjects":{"subject":{"profile":"record-lookup-v1","selectors":{"record_reference":{"type":"input","input":"given-name"}}}},
            "requires":[{"output":"status-holds","equals":true}],"maximumObservationAgeSeconds":60
        }]
    });
    source["actionPlans"]["register-plan"]["capabilities"] = json!([]);
    let permissions = &mut source["accessProfiles"]["registrar"]["permissions"];
    permissions["actions"][0]["operations"] = json!(["start"]);
    permissions["actions"][0]
        .as_object_mut()
        .unwrap()
        .remove("results");
    permissions["proposals"] = json!([{"action":"register-person","operations":["get","submit","apply"],
        "party":"owner","readableInputs":["given-name","family-name","person"],
        "targets":[{"recordType":"person","rowBoundaries":"unrestricted"}]}]);
    let mut contract = contracts();
    contract["definitions"][0]["subjects"][0]["selector"]["fields"] =
        json!([{"type":"string","name":"record_reference","minimumBytes":1,"maximumBytes":200}]);
    (source, contract)
}
#[test]
fn offline_contract_is_exact_and_fingerprinted() {
    let compiled = compile(configured(), Some(contracts())).unwrap();
    let action = &compiled.actions().actions[0];
    assert_eq!(action.evidence.len(), 1);
    assert!(action.definition_revision.starts_with("sha256:"));
    assert_eq!(action.definition_revision.len(), 71);
    assert_eq!(
        action,
        &compile(configured(), Some(contracts()))
            .unwrap()
            .actions()
            .actions[0]
    );
    assert!(action.evidence[0]
        .contract_fingerprint
        .starts_with("sha256:"));
    assert_eq!(
        action.evidence[0].definition.subjects[0]
            .selector
            .fields
            .len(),
        5
    );
    let mut changed = contracts();
    changed["definitions"][0]["configurationRevision"] =
        json!(format!("sha256:{}", "1".repeat(64)));
    let other = compile(configured(), Some(changed)).unwrap();
    assert_ne!(
        action.definition_revision,
        other.actions().actions[0].definition_revision
    );
    assert!(compile(configured(), None).is_err());
}

#[test]
fn commit_evidence_binds_typed_selectors_predicates_and_final_revision() {
    let mut source = configured();
    source["actions"]["register-person"]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    source["actions"]["register-person"]["inputs"][0]["minimumLength"] = json!(1);
    source["actions"]["register-person"]["commitGuards"] = json!({"evidence":[{
        "id":"commit-status","provider":"provider","requirement":"urn:example:client:requirement:status:v1",
        "subjects":{"subject":{"profile":"record-lookup-v1","selectors":{"record_reference":{"type":"input","input":"given-name"}}}},
        "requires":[{"output":"status-holds","equals":true}],"maximumObservationAgeSeconds":60
    }]});
    let mut reviewed = contracts();
    reviewed["definitions"][0]["subjects"][0]["selector"]["fields"] =
        json!([{"type":"string","name":"record_reference","minimumBytes":1,"maximumBytes":200}]);
    let model = compile(source.clone(), Some(reviewed.clone())).unwrap();
    assert_eq!(model.actions().actions[0].commit_evidence.len(), 1);
    let revision = &model.actions().actions[0].definition_revision;
    let mut changed = reviewed.clone();
    changed["definitions"][0]["configurationRevision"] =
        json!(format!("sha256:{}", "2".repeat(64)));
    assert_ne!(
        revision,
        &compile(source.clone(), Some(changed))
            .unwrap()
            .actions()
            .actions[0]
            .definition_revision
    );
    let mut bad_selector = source.clone();
    bad_selector["actions"]["register-person"]["commitGuards"]["evidence"][0]["subjects"]
        ["subject"]["selectors"]["record_reference"]["input"] = json!("missing");
    assert!(compile(bad_selector, Some(reviewed.clone())).is_err());
    source["actions"]["register-person"]["commitGuards"]["evidence"][0]["requires"][0]["equals"] =
        json!(1);
    assert!(compile(source, Some(reviewed)).is_err());
}

#[test]
fn proposal_apply_declares_commit_evidence_failure_but_submit_does_not() {
    let (source, contract) = proposal_with_commit_evidence();
    let registry = compile(source, Some(contract)).unwrap();
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    assert_eq!(
        api["paths"]["/v1/proposals/{proposal_id}/apply"]["post"]["responses"]["503"]["content"]
            ["application/problem+json"]["examples"]["action.evidence-failed"]["value"]["code"],
        "action.evidence-failed"
    );
    assert!(
        api["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]["responses"]["503"]["content"]
            ["application/problem+json"]["examples"]
            .get("action.evidence-failed")
            .is_none()
    );
}

#[test]
fn proposal_planning_is_input_only_and_keeps_commit_evidence_at_apply() {
    let (base_proposal, contract) = proposal_with_commit_evidence();
    let plan_evidence = configured()["actions"]["register-person"]["evidence"].clone();

    // Valid control: an input-only scripted Rhai Proposal with commitGuards.evidence compiles.
    let scripted_control = compile(base_proposal.clone(), Some(contract.clone()))
        .expect("input-only Rhai Proposal with Apply commitGuards.evidence compiles");
    let control_action = &scripted_control.actions().actions[0];
    assert!(control_action.handler.is_some());
    assert!(control_action.evidence.is_empty());
    assert_eq!(control_action.commit_evidence.len(), 1);

    // Scripted Rhai Proposal declaring plan-time Evidence is refused at actions[].plan.
    let mut rhai_with_evidence = base_proposal.clone();
    rhai_with_evidence["actionPlans"]["register-plan"]["capabilities"] = json!(["evidence"]);
    rhai_with_evidence["actions"]["register-person"]["evidence"] = plan_evidence.clone();
    let failure = compile(rhai_with_evidence, Some(contract.clone()))
        .expect_err("scripted Rhai Proposal declaring plan-time Evidence must be refused");
    let errors = compile_errors(&failure);
    assert_eq!(
        errors.len(),
        1,
        "expected only the Proposal capability refusal: {errors:?}"
    );
    assert_eq!(
        errors[0].code,
        "breg.action.proposal-capability-unsupported"
    );
    assert_eq!(errors[0].path, "actions[register-person].plan");
    assert!(errors[0].message.contains("input-only Rhai"));

    // Scripted Proposal declaring a WASM Action Plan is refused at actions[].plan.
    let mut wasm_proposal = base_proposal.clone();
    wasm_proposal["actionPlans"]["register-plan"] = json!({
        "runtime": "wasm",
        "source": "handlers/register.wasm",
        "entrypoint": "handle",
        "abi": "registry.action-plan/v1",
        "capabilities": []
    });
    let wasm_assets = vec![
        ModuleAssetSource {
            module: None,
            path: "handlers/register.wasm".into(),
            bytes: wat::parse_str(MINIMAL_WASM_PLAN_WAT).expect("minimal ABI wat assembles"),
        },
        contract_asset(&contract),
    ];
    let failure = compile_with_assets(wasm_proposal, wasm_assets)
        .expect_err("Proposal declaring a WASM Action Plan must be refused");
    let errors = compile_errors(&failure);
    let wasm_refusal = errors
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.action.proposal-capability-unsupported")
        .unwrap_or_else(|| panic!("expected the Proposal WASM refusal: {errors:?}"));
    assert_eq!(wasm_refusal.path, "actions[register-person].plan");
    assert!(wasm_refusal.message.contains("input-only Rhai"));
    #[cfg(feature = "wasm")]
    assert_eq!(
        errors.len(),
        1,
        "valid minimal WASM module avoids unrelated admission errors: {errors:?}"
    );
    #[cfg(not(feature = "wasm"))]
    {
        assert_eq!(
            errors.len(),
            2,
            "expected Proposal capability and build-support refusals without wasm feature: {errors:?}"
        );
        assert!(errors.iter().any(|diagnostic| {
            diagnostic.code == "breg.action.handler-wasm-build-unsupported"
                && diagnostic.path == "actionPlans[id=register-plan].runtime"
        }));
    }

    // Valid fixed-plan Proposal control compiles with Apply commitGuards.evidence;
    // declaring plan-time Evidence on that fixed plan is refused at actions[].evidence.
    let mut fixed_proposal = base_proposal;
    fixed_proposal
        .as_object_mut()
        .unwrap()
        .remove("actionPlans");
    fixed_proposal["actions"]["register-person"]["plan"] = json!({
        "type": "fixed",
        "effects": [{
            "id": "existing",
            "target": {"fromInput": "person"},
            "operation": "patch",
            "set": {"name": {"value": "Updated Name"}}
        }]
    });
    let fixed_control =
        compile_with_assets(fixed_proposal.clone(), vec![contract_asset(&contract)])
            .expect("fixed-plan Proposal with Apply commitGuards.evidence compiles");
    let fixed_action = &fixed_control.actions().actions[0];
    assert!(fixed_action.handler.is_none());
    assert!(fixed_action.evidence.is_empty());
    assert_eq!(fixed_action.commit_evidence.len(), 1);

    fixed_proposal["actions"]["register-person"]["evidence"] = plan_evidence;
    let failure = compile_with_assets(fixed_proposal, vec![contract_asset(&contract)])
        .expect_err("fixed-plan Proposal declaring plan-time Evidence must be refused");
    let errors = compile_errors(&failure);
    assert_eq!(
        errors.len(),
        1,
        "expected only the fixed-plan Evidence ceiling refusal: {errors:?}"
    );
    assert_eq!(errors[0].code, "breg.action.evidence-ceiling-invalid");
    assert_eq!(errors[0].path, "actions[register-person].evidence");
    assert!(errors[0].message.contains("Rhai action handler"));
}
#[test]
fn refuses_origin_profile_output_ambiguity_and_budget_widening() {
    for change in [
        "origin",
        "profile",
        "output",
        "ambiguous",
        "budget",
        "abi",
        "schema",
        "bounds",
    ] {
        let mut source = configured();
        let mut contract = contracts();
        match change {
            "origin" => {
                contract["definitions"][0]["subjects"][0]["selector"]["valueOrigin"] =
                    json!("authenticated-context")
            }
            "profile" => {
                source["actions"]["register-person"]["evidence"][0]["subjects"]["subject"]
                    ["profile"] = json!("wrong")
            }
            "output" => {
                source["actions"]["register-person"]["evidence"][0]["outputs"] =
                    json!(["undeclared"])
            }
            "ambiguous" => {
                let mut duplicate = contract["definitions"][0].clone();
                duplicate["handle"] = json!("other");
                contract["definitions"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            "budget" => {
                let cap = source["actions"]["register-person"]["evidence"][0].clone();
                source["actions"]["register-person"]["evidence"] = json!([cap, cap, cap]);
            }
            "abi" => {
                source["actionPlans"]["register-plan"]["abi"] = json!("registry.action-plan/v2")
            }
            "schema" => contract["schema"] = json!("unknown"),
            "bounds" => {
                contract["definitions"][0]["subjects"][0]["selector"]["fields"][0]["minimumBytes"] =
                    json!(9999)
            }
            _ => unreachable!(),
        }
        assert!(compile(source, Some(contract)).is_err(), "{change}");
    }
}
#[test]
fn the_evidence_declaration_selects_the_capability_under_the_one_handler_abi() {
    let declared = compile(configured(), Some(contracts())).unwrap();
    let action = &declared.actions().actions[0];
    assert_eq!(
        action.handler.as_ref().unwrap().abi,
        "registry.action-plan/v1"
    );
    assert_eq!(action.evidence.len(), 1);
    assert_eq!(
        action
            .handler
            .as_ref()
            .expect("the Action uses its named Function")
            .capabilities,
        ["evidence".to_owned()].into_iter().collect()
    );
    assert!(compile(project(), None).unwrap().actions().actions[0]
        .evidence
        .is_empty());

    let mut refused = configured();
    refused["actionPlans"]["register-plan"]["capabilities"] = json!([]);
    let failure = compile(refused, Some(contracts()))
        .expect_err("the Function capability list is a ceiling on its Evidence Action");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.action.plan-contract-invalid")
        .unwrap_or_else(|| {
            panic!(
                "expected the Function ceiling refusal: {:?}",
                failure.diagnostics()
            )
        });
    assert_eq!(diagnostic.path, "actions[register-person].plan.actionPlan");
}

#[test]
fn plan_capabilities_are_not_an_authored_grant() {
    let mut source = project();
    source["actions"]["register-person"]["plan"]["capabilities"] = json!(["evidence"]);
    let project_report = read_project_yaml("registry.json", &serde_json::to_vec(&source).unwrap())
        .expect_err("the project Action evidence declaration is the only authored grant");
    let module_report = read_module_yaml(
        "module.json",
        &serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1",
            "kind":"BRegModule", "id":"actions", "version":"1",
            "actions":{"register-person": source["actions"]["register-person"].clone()}
        }))
        .unwrap(),
    )
    .expect_err("the module Action evidence declaration is the only authored grant");
    for report in [&project_report, &module_report] {
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "/actions/register-person/plan/capabilities")
            .unwrap_or_else(|| panic!("expected the removed plan member refusal: {report:?}"));
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(diagnostic.suggested_action.contains("Action's Evidence"));
        assert!(diagnostic
            .suggested_action
            .contains("Action Plan's `capabilities`"));
    }
}

#[test]
fn function_capabilities_are_a_closed_value_free_vocabulary() {
    let mut source = project();
    source["actionPlans"]["register-plan"]["capabilities"] = json!(["private-capability-canary"]);
    let report = read_project_yaml("registry.json", &serde_json::to_vec(&source).unwrap())
        .expect_err("a Function capability outside the closed vocabulary is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/actionPlans/register-plan/capabilities/0")
        .unwrap_or_else(|| panic!("expected the Function capability refusal: {report:?}"));
    assert_eq!(diagnostic.code, "config.unknown-variant");
    assert!(diagnostic.message.contains("evidence"));
    assert!(!diagnostic.message.contains("private-capability-canary"));
    assert!(!diagnostic
        .suggested_action
        .contains("private-capability-canary"));
}
#[test]
fn the_retired_evidence_abi_is_refused_where_it_is_declared() {
    for (source, contract) in [(configured(), Some(contracts())), (project(), None)] {
        let mut source = source;
        source["actionPlans"]["register-plan"]["abi"] = json!("registry.action-plan/v2");
        let failure = compile(source, contract).expect_err("one handler ABI is accepted");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.action.handler-abi-invalid")
            .unwrap_or_else(|| panic!("expected the ABI refusal: {:?}", failure.diagnostics()));
        assert_eq!(diagnostic.path, "actionPlans[id=register-plan].abi");
        assert!(diagnostic.message.contains("registry.action-plan/v1"));
        assert!(!diagnostic.message.contains("v2"));
    }
}
#[test]
fn contract_paths_are_confined() {
    for path in [
        "/contracts.json",
        "../contracts.json",
        "a//b.json",
        "a/./b.json",
        "a\\b.json",
        "https://example.test/contracts.json",
    ] {
        assert!(!registry_breg::action_evidence_contracts::valid_contract_path(path));
    }
}

#[cfg(all(feature = "tooling", feature = "runtime"))]
#[test]
fn imported_contract_is_sealed_and_rederived() {
    use registry_breg::package::{
        inspect_package_integrity, prepare_package_with_project_assets, PackageBuildRequest,
        PackageMigrationPlanInput, PackageSourceFile,
    };
    let mut source = configured();
    source["package"] = json!({"sourceRevision":"compiler-source-revision"});
    let request = PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "compiler-source-revision".into(),
        schema_fingerprint: format!("sha256:{}", "2".repeat(64)),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: serde_json::to_vec(&source).unwrap(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n"
                .to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    };
    let assets = vec![
        PackageSourceFile {
            path: "handlers/register.rhai".into(),
            bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
        },
        PackageSourceFile {
            path: "evidence/contracts.json".into(),
            bytes: serde_json::to_vec(&contracts()).unwrap(),
        },
    ];
    let package = prepare_package_with_project_assets(request.clone(), assets.clone()).unwrap();
    assert!(prepare_package_with_project_assets(request, vec![assets[0].clone()]).is_err());
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let published = temp.path().join("package");
    package.publish_to_directory(&published).unwrap();
    inspect_package_integrity(&published).unwrap();
    std::fs::write(
        published.join("source/project/evidence/contracts.json"),
        b"{}",
    )
    .unwrap();
    assert!(inspect_package_integrity(&published).is_err());
}

#[test]
fn invalid_evidence_helper_dispatch_is_refused_offline_even_inside_catch() {
    let source = parse_project_json(&serde_json::to_vec(&configured()).unwrap()).unwrap();
    for call in [
        "evidence::resolve()",
        "evidence::resolve(\"status\")",
        "evidence::resolve(\"status\", #{}, 1)",
        "evidence::other(\"status\", #{})",
        "evidence::nested::resolve(\"status\", #{})",
    ] {
        let script =
            format!("fn plan(ctx) {{ try {{ {call}; }} catch (error) {{ }} #{{effects: []}} }}");
        let assets = vec![
            ModuleAssetSource {
                module: None,
                path: "handlers/register.rhai".into(),
                bytes: script.into_bytes(),
            },
            ModuleAssetSource {
                module: None,
                path: "evidence/contracts.json".into(),
                bytes: serde_json::to_vec(&contracts()).unwrap(),
            },
        ];
        assert!(
            compile_project_with_assets(&source, &[], &assets, CompileProfile::Authoring).is_err(),
            "{call}"
        );
    }
}

/// The reader refuses an identifier outside the local grammar at its own
/// position, and never repeats the refused value.
fn assert_refused_where_read(source: &Value, member: &str) {
    let error = parse_project_json(&serde_json::to_vec(source).unwrap())
        .expect_err("an identifier outside the grammar is refused where it is read");
    let error = format!("{error:?}");
    assert!(
        error.contains("a local identifier matching"),
        "{member}: {error}"
    );
}

#[test]
fn evidence_identifiers_use_the_governed_action_grammar() {
    for id in [
        "",
        "Upper",
        "status/selector",
        "status~selector",
        &"a".repeat(65),
    ] {
        let mut source = configured();
        source["actions"]["register-person"]["evidence"][0]["id"] = json!(id);
        assert_refused_where_read(&source, "alias");
        let mut source = configured();
        let provider = source["evidenceProviders"]["provider"].take();
        source["evidenceProviders"] = json!({ (id): provider });
        source["actions"]["register-person"]["evidence"][0]["provider"] = json!(id);
        assert_refused_where_read(&source, "provider");
    }
}

#[test]
fn evidence_calls_require_a_declared_capability_in_statements_expressions_and_nested_blocks() {
    for body in [
        r#"evidence::resolve("status", #{});"#,
        r#"let result = evidence::resolve("status", #{});"#,
        r#"if ctx.inputs.givenName != "" { evidence::resolve("status", #{}); }"#,
        r#"try { evidence::resolve("status", #{}); } catch (error) { }"#,
    ] {
        let script = format!("fn plan(ctx) {{ {body} #{{effects: []}} }}");
        for declared in [false, true] {
            // Both projects declare the one handler ABI and the same provider;
            // only the action's own Evidence declaration differs.
            let mut source = configured();
            if !declared {
                source["actions"]["register-person"]
                    .as_object_mut()
                    .unwrap()
                    .remove("evidence");
            }
            assert_eq!(
                source["actionPlans"]["register-plan"]["abi"],
                "registry.action-plan/v1"
            );
            let source = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
            let assets = vec![
                ModuleAssetSource {
                    module: None,
                    path: "handlers/register.rhai".into(),
                    bytes: script.as_bytes().to_vec(),
                },
                ModuleAssetSource {
                    module: None,
                    path: "evidence/contracts.json".into(),
                    bytes: serde_json::to_vec(&contracts()).unwrap(),
                },
            ];
            let result =
                compile_project_with_assets(&source, &[], &assets, CompileProfile::Authoring);
            if declared {
                assert!(
                    result.is_ok(),
                    "a declared capability admits {body}: {result:?}"
                );
            } else {
                let failure =
                    result.expect_err("an action declaring no Evidence must not admit the helper");
                let diagnostic = failure
                    .diagnostics()
                    .iter()
                    .find(|diagnostic| diagnostic.code == "breg.action.handler-helper-contract")
                    .unwrap_or_else(|| panic!("{body}: {:?}", failure.diagnostics()));
                assert_eq!(diagnostic.path, "actionPlans[id=register-plan].source");
                assert!(!diagnostic.message.contains("v2"), "{body}");
            }
        }
    }
}

#[cfg(feature = "schema")]
#[test]
fn published_authoring_schema_accepts_evidence_action_and_rejects_every_other_abi() {
    let documents = registry_breg::schema::documents().unwrap();
    let schema: Value =
        serde_json::from_str(&documents[registry_breg::schema::REGISTRY_PROJECT_SCHEMA_FILE])
            .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let mut source = configured();
    assert!(
        validator.is_valid(&source),
        "canonical Evidence Action validates"
    );
    let mut with_plan_capability = source.clone();
    with_plan_capability["actions"]["register-person"]["plan"]["capabilities"] =
        json!(["evidence"]);
    assert!(
        !validator.is_valid(&with_plan_capability),
        "the schema removes the redundant Action plan capability"
    );
    let mut with_unknown_capability = source.clone();
    with_unknown_capability["actionPlans"]["register-plan"]["capabilities"] =
        json!(["private-capability"]);
    assert!(
        !validator.is_valid(&with_unknown_capability),
        "the schema closes Function capabilities to evidence"
    );
    for other in ["registry.action-plan/v2", "registry.action-plan/v3"] {
        source["actionPlans"]["register-plan"]["abi"] = json!(other);
        assert!(!validator.is_valid(&source), "{other}");
    }
}
