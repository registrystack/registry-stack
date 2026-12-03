// SPDX-License-Identifier: Apache-2.0

//! WASM action-handler admission through the compiler and the package.
//!
//! These tests run only under the `wasm` feature, the only
//! build whose compiler can structurally validate guest modules: a WASM
//! handler module is admitted (read once, size-checked, hashed, structurally
//! validated against the platform ABI, captured into the compiled handler and
//! the package closure) or refused with a typed diagnostic naming the
//! violation. Runtime execution is covered separately; these admission tests
//! never run a guest.

use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource, ACTION_PLAN_ABI_V1};
use registry_breg::diagnostics::DiagnosticSeverity;
use registry_breg::model::CompiledPlanFunctionKind;
use registry_breg::wasm_handler::{MAXIMUM_WASM_MODULE_BYTES, MAX_PACKAGE_WASM_MODULES};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// A minimal module satisfying the guest byte ABI: zero imports, the exact
/// export set with wasm32 signatures.
const MINIMAL_ABI_WAT: &str = r#"
    (module
      (memory (export "memory") 1)
      (func (export "alloc") (param i32) (result i32) i32.const 0)
      (func (export "handle") (param i32 i32) (result i32) i32.const 0)
      (func (export "result_ptr") (result i32) i32.const 0)
      (func (export "result_len") (result i32) i32.const 0)
    )
"#;

fn binary(wat_text: &str) -> Vec<u8> {
    wat::parse_str(wat_text).expect("the wat fixture assembles")
}

/// Unsigned LEB128 encoding, for hand-built section headers.
fn leb128(mut value: usize) -> Vec<u8> {
    let mut encoded = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            encoded.push(byte);
            return encoded;
        }
        encoded.push(byte | 0x80);
    }
}

/// A structurally valid module padded to exactly `target_len` bytes: the
/// minimal ABI module plus one trailing custom section, which every
/// conforming consumer ignores. This is the shape of an oversized
/// pre-initialized module: real ABI, real payload, bytes past the default.
fn module_padded_to(target_len: usize) -> Vec<u8> {
    let mut bytes = binary(MINIMAL_ABI_WAT);
    assert!(
        target_len > bytes.len() + 4,
        "the target leaves room for the custom section"
    );
    // Section id 0x00, a one-byte name, then zero padding. The header length
    // depends on the payload length and vice versa, so resolve them together.
    for header_len in 1..=5 {
        let payload_len = target_len - bytes.len() - 1 - header_len;
        if leb128(payload_len).len() == header_len {
            bytes.push(0x00);
            bytes.extend(leb128(payload_len));
            bytes.extend(leb128(1));
            bytes.push(b'p');
            bytes.resize(target_len, 0);
            return bytes;
        }
    }
    panic!("no LEB128 header length fits {target_len}");
}

fn sha256(bytes: &[u8]) -> String {
    let value = Sha256::digest(bytes);
    let mut rendered = String::from("sha256:");
    for byte in value {
        use std::fmt::Write as _;

        write!(&mut rendered, "{byte:02x}").expect("digest writes");
    }
    rendered
}

fn wasm_project() -> Value {
    serde_json::from_str(
        r#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1",
          "kind":"BRegProject",
          "project":{"id":"wasm-admission","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "datasets":{"test-dataset": {}},
          "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable",
            "fields":[
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ]
          }},
          "actionPlans":{"person-plan": {"runtime":"wasm","source":"wasm/handler.wasm","entrypoint":"handle","abi":"registry.action-plan/v1"}},
          "actions":{"register-person": {"execution":{"mode":"immediate"},
            "inputs":[
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "plan":{
              "type":"scripted","actionPlan":"person-plan","inputs":["person-code","legal-name"],
              "writes":[{
                "id":"person","target":{"recordType":"person"},"operation":"create",
                "fields":["person-code","legal-name"]
              }]
            }
          }},
          "accessProfiles":{"registrar": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "permissions":{"actions":[{
              "action":"register-person","operations":["invoke"],
              "targets":[{"recordType":"person","rowBoundaries":"unrestricted"}],
              "results":["person"]
            }]}
          }}
        }"#,
    )
    .expect("the wasm admission project shape parses")
}

fn compile_with_module(
    project: Value,
    module_path: &str,
    bytes: Vec<u8>,
) -> Result<registry_breg::CompiledRegistry, registry_breg::CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
    compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: module_path.to_owned(),
            bytes,
        }],
        CompileProfile::Authoring,
    )
}

fn compiled_handler(
    registry: &registry_breg::CompiledRegistry,
) -> registry_breg::model::CompiledPlanFunction {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-person")
        .expect("the action compiled")
        .handler
        .clone()
        .expect("the action declares a handler")
}

fn first_code(
    failure: &registry_breg::CompileFailure,
    code: &str,
) -> registry_breg::diagnostics::Diagnostic {
    failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .unwrap_or_else(|| {
            panic!(
                "expected diagnostic {code}, got {:?}",
                failure
                    .diagnostics()
                    .iter()
                    .map(|diagnostic| diagnostic.code.as_str())
                    .collect::<Vec<_>>()
            )
        })
        .clone()
}

#[test]
fn a_minimal_abi_module_compiles_into_the_handler_inventory() {
    let bytes = binary(MINIMAL_ABI_WAT);
    let registry = compile_with_module(wasm_project(), "wasm/handler.wasm", bytes.clone())
        .expect("a minimal ABI module is admitted");
    let handler = compiled_handler(&registry);
    assert_eq!(handler.kind, CompiledPlanFunctionKind::Wasm);
    assert_eq!(handler.abi, ACTION_PLAN_ABI_V1);
    assert_eq!(handler.module_path, "wasm/handler.wasm");
    assert_eq!(handler.module_bytes, bytes);
    assert_eq!(
        handler.module_sha256.as_deref(),
        Some(sha256(&bytes).as_str())
    );
    // The Rhai-shaped members carry nothing for a WASM handler: limit units
    // are not silently reinterpreted across backends.
    assert_eq!(handler.script_path, "");
    assert!(handler.script_bytes.is_empty());
    assert_eq!(handler.script_sha256, None);
    assert_eq!(handler.rhai_version, None);
    assert_eq!(handler.limits, None);
    assert!(handler.writes.iter().any(|write| write.id == "person"));

    // The wire form carries the hash and never the bytes, mirroring how Rhai
    // script bytes travel: serde-skipped in memory, hashed on the wire.
    let rendered = serde_json::to_value(&handler).unwrap();
    assert_eq!(rendered["kind"], "wasm");
    assert_eq!(rendered["moduleSha256"], sha256(&bytes).as_str());
    assert!(rendered.get("scriptSha256").is_none());
    assert!(rendered.get("rhaiVersion").is_none());
    assert!(rendered.get("limits").is_none());
    assert!(rendered.get("moduleBytes").is_none());
}

#[test]
fn generated_only_create_accepts_an_empty_wasm_write_slot() {
    let mut project = wasm_project();
    project["recordTypes"]["person"]["fields"] = json!([{
        "id": "person-number",
        "type": "string",
        "minimumLength": 1,
        "maximumLength": 32,
        "required": true,
        "classification": "internal",
        "generate": {"type": "sequence", "minimumDigits": 1}
    }]);
    project["actions"]["register-person"]["plan"]["writes"][0]["fields"] = json!([]);

    let registry = compile_with_module(project, "wasm/handler.wasm", binary(MINIMAL_ABI_WAT))
        .expect("a generated-only create write slot compiles for WASM");
    let handler = compiled_handler(&registry);
    assert!(handler.writes[0].ceiling.fields.is_empty());
    assert!(handler.writes[0].ceiling.required_fields.is_empty());
}

#[test]
fn a_missing_module_asset_reports_the_authored_path() {
    // The module is declared but its asset is never supplied to the compiler.
    let project = parse_project_json(&serde_json::to_vec(&wasm_project()).unwrap()).unwrap();
    let failure = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
        .map(|_| ())
        .expect_err("a declared module without its asset is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-asset-missing");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
    assert!(
        diagnostic.message.contains("wasm/handler.wasm"),
        "the diagnostic names the authored path: {}",
        diagnostic.message
    );
}

#[test]
fn a_module_over_the_structural_ceiling_is_refused_before_validation() {
    let over_budget = vec![0u8; MAXIMUM_WASM_MODULE_BYTES + 1];
    let failure = compile_with_module(wasm_project(), "wasm/handler.wasm", over_budget)
        .map(|_| ())
        .expect_err("a module beyond the structural ceiling is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-bound");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
    // The refusal names the structural ceiling: the ceiling every build and
    // package enforces, not an operator's execution-time configuration.
    assert_eq!(MAXIMUM_WASM_MODULE_BYTES, 5 * 1024 * 1024);
    assert!(
        diagnostic
            .message
            .contains(&MAXIMUM_WASM_MODULE_BYTES.to_string()),
        "the diagnostic names the ceiling: {}",
        diagnostic.message
    );
}

#[test]
fn a_module_between_the_default_and_structural_ceilings_is_admitted() {
    // Structurally valid, past the 2 MiB execution default, under the 5 MiB
    // structural ceiling: authoring admission is structural, so such a module
    // compiles, and an operator whose deployment raises the configured
    // ceiling can execute it.
    let bytes = module_padded_to(2 * 1024 * 1024 + 64 * 1024);
    assert_eq!(MAXIMUM_WASM_MODULE_BYTES, 5 * 1024 * 1024);
    compile_with_module(wasm_project(), "wasm/handler.wasm", bytes)
        .expect("a module under the structural ceiling is admitted");
}

#[test]
fn wat_text_is_not_admitted_as_a_module_binary() {
    let failure = compile_with_module(
        wasm_project(),
        "wasm/handler.wasm",
        MINIMAL_ABI_WAT.as_bytes().to_vec(),
    )
    .map(|_| ())
    .expect_err("WebAssembly text is not a module binary");
    let diagnostic = first_code(&failure, "breg.action.handler-module-invalid");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
}

#[test]
fn a_module_with_a_disallowed_import_is_refused_by_name() {
    let wat = r#"
        (module
          (import "env" "log" (func $log (param i32)))
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "handle") (param i32 i32) (result i32) i32.const 0)
          (func (export "result_ptr") (result i32) i32.const 0)
          (func (export "result_len") (result i32) i32.const 0)
        )
    "#;
    let failure = compile_with_module(wasm_project(), "wasm/handler.wasm", binary(wat))
        .map(|_| ())
        .expect_err("a module with an import is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-import-unsupported");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
    assert!(
        diagnostic.message.contains("\"env\"") && diagnostic.message.contains("\"log\""),
        "the diagnostic names the disallowed import: {}",
        diagnostic.message
    );
}

#[test]
fn a_module_missing_a_required_export_is_refused_by_name() {
    let wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "handle") (param i32 i32) (result i32) i32.const 0)
          (func (export "result_ptr") (result i32) i32.const 0)
        )
    "#;
    let failure = compile_with_module(wasm_project(), "wasm/handler.wasm", binary(wat))
        .map(|_| ())
        .expect_err("a module missing result_len is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-export-missing");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
    assert!(
        diagnostic.message.contains("result_len"),
        "the diagnostic names the missing export: {}",
        diagnostic.message
    );
}

#[test]
fn a_module_with_an_unexpected_export_is_refused_by_name() {
    let wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "handle") (param i32 i32) (result i32) i32.const 0)
          (func (export "result_ptr") (result i32) i32.const 0)
          (func (export "result_len") (result i32) i32.const 0)
          (func (export "helper"))
        )
    "#;
    let failure = compile_with_module(wasm_project(), "wasm/handler.wasm", binary(wat))
        .map(|_| ())
        .expect_err("a module with an extra export is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-export-unexpected");
    assert!(
        diagnostic.message.contains("helper"),
        "the diagnostic names the unexpected export: {}",
        diagnostic.message
    );
}

#[test]
fn a_module_with_a_wrong_export_signature_is_refused_by_name() {
    let wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 0)
          (func (export "handle") (result i32) i32.const 0)
          (func (export "result_ptr") (result i32) i32.const 0)
          (func (export "result_len") (result i32) i32.const 0)
        )
    "#;
    let failure = compile_with_module(wasm_project(), "wasm/handler.wasm", binary(wat))
        .map(|_| ())
        .expect_err("a wrong-signature handle export is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-export-type");
    assert!(
        diagnostic.message.contains("handle"),
        "the diagnostic names the mistyped export: {}",
        diagnostic.message
    );
}

#[test]
fn wasm_handler_field_discipline_is_reported_per_backend() {
    // A WASM handler declares its module, never a script. The declaration
    // pairs the backend with its source reference, so the refusal arrives
    // while the project is read.
    let mut with_script = wasm_project();
    with_script["actionPlans"]["person-plan"]["script"] = json!("scripts/handler.rhai");
    let failure = parse_project_json(&serde_json::to_vec(&with_script).unwrap())
        .map(|_| ())
        .expect_err("a WASM handler cannot declare a Rhai script");
    let diagnostic = first_code(&failure, "config.unknown-key");
    assert!(
        diagnostic.message.contains("`script`"),
        "the refusal does not name the member the author wrote: {}",
        diagnostic.message
    );

    // A non-.wasm module path never reaches the asset lookup.
    let mut bad_path = wasm_project();
    bad_path["actionPlans"]["person-plan"]["source"] = json!("wasm/handler.txt");
    let failure = compile_with_module(bad_path, "wasm/handler.wasm", binary(MINIMAL_ABI_WAT))
        .map(|_| ())
        .expect_err("a non-wasm module path is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-module-source-invalid");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
}

#[test]
fn an_evidence_declaration_stays_refused_for_wasm_handlers_under_the_feature() {
    // A complete Evidence declaration: a declared provider, its reviewed
    // contract in the project assets, and one capability the contract defines.
    let mut project = wasm_project();
    project["evidenceProviders"] = json!({"farmer-registry": {"contracts": "evidence/farmer-contracts.json",
        "subjectResolution": "trusted-provider-exact-selector"
    }});
    project["actions"]["register-person"]["evidence"] = json!([{
        "id": "farmer-status",
        "provider": "farmer-registry",
        "requirement": "urn:example:farmer:status-v1",
        "subjects": {"farmer": {"profile": "farmer-number-v1"}},
        "outputs": ["active"],
        "maximumObservationAgeSeconds": 60
    }]);
    project["actionPlans"]["person-plan"]["capabilities"] = json!(["evidence"]);
    let contract = ModuleAssetSource {
        module: None,
        path: "evidence/farmer-contracts.json".to_owned(),
        bytes: include_bytes!(
            "../../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json"
        )
        .to_vec(),
    };
    let compile = |project: &Value, handler: ModuleAssetSource| {
        let project = parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap();
        compile_project_with_assets(
            &project,
            &[],
            &[handler, contract.clone()],
            CompileProfile::Authoring,
        )
    };

    // The WASM module is valid and the declaration is complete, so the handler
    // backend is the only reason left to refuse, and the refusal is the only
    // diagnostic.
    let failure = compile(
        &project,
        ModuleAssetSource {
            module: None,
            path: "wasm/handler.wasm".to_owned(),
            bytes: binary(MINIMAL_ABI_WAT),
        },
    )
    .map(|_| ())
    .expect_err("Evidence stays out of scope for WASM handlers");
    let diagnostic = first_code(&failure, "breg.action.evidence-ceiling-invalid");
    assert_eq!(diagnostic.path, "actions[register-person].evidence");
    assert!(diagnostic.message.contains("Rhai"));
    assert_eq!(
        failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
            .count(),
        1,
        "{:?}",
        failure.diagnostics()
    );
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.severity == DiagnosticSeverity::Finding
            && diagnostic.code == "breg.package.identity-missing"
            && diagnostic.path == "project.package"
    }));

    // The same declared capability is admitted by an input-bound Rhai plan.
    project["actionPlans"]["person-plan"] = json!({
        "runtime":"rhai", "source":"handlers/register.rhai",
        "entrypoint":"plan", "abi":ACTION_PLAN_ABI_V1,
        "capabilities":["evidence"]
    });
    let registry = compile(
        &project,
        ModuleAssetSource {
            module: None,
            path: "handlers/register.rhai".to_owned(),
            bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
        },
    )
    .expect("a Rhai handler carries the same Evidence declaration");
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-person")
        .expect("the action compiled");
    assert_eq!(action.evidence.len(), 1);
}

#[test]
fn the_per_package_wasm_module_count_is_bounded() {
    let mut project = wasm_project();
    let mut actions = serde_json::Map::new();
    let mut permissions = Vec::new();
    for index in 0..=MAX_PACKAGE_WASM_MODULES {
        // Zero-padded so the compiler's lexicographic action order matches the
        // numeric order: the ceiling is hit by the 17th action.
        let id = format!("register-person-{index:02}");
        actions.insert(id.clone(), json!({
            "execution":{"mode":"immediate"},
            "inputs":[
              {"id":"person-code","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "plan":{
              "type":"scripted","actionPlan":"person-plan","inputs":["person-code","legal-name"],
              "writes":[{"id":"person","target":{"recordType":"person"},"operation":"create","fields":["person-code","legal-name"]}]
            }
        }));
        permissions.push(json!({
            "action": id, "operations":["invoke"],
            "targets":[{"recordType":"person","rowBoundaries":"unrestricted"}],
            "results":["person"]
        }));
    }
    project["actions"] = Value::Object(actions);
    project["accessProfiles"]["registrar"]["permissions"] = json!({ "actions": permissions });
    let failure = compile_with_module(project, "wasm/handler.wasm", binary(MINIMAL_ABI_WAT))
        .map(|_| ())
        .expect_err("a package beyond the module-count ceiling is refused");
    let diagnostic = first_code(&failure, "breg.action.handler-modules-bound");
    assert_eq!(diagnostic.path, "actionPlans[id=person-plan].source");
}

/// The package closure test needs the package module, which the runtime
/// feature owns; the admission tests above stay independent of it.
#[cfg(feature = "runtime")]
mod package_closure {
    use super::*;
    use registry_breg::package::{
        inspect_package_integrity, prepare_package_with_project_assets, PackageBuildRequest,
        PackageError, PackageMigrationPlanInput, PackageSourceFile, PreparedPackage,
    };

    /// Build and prepare the wasm admission project as a package carrying
    /// `bytes` as its single handler module. The compiler admission inside
    /// `prepare_package_with_project_assets` refuses over-ceiling modules, so
    /// an oversized build fails here exactly as a real package build would.
    fn build_wasm_package(bytes: Vec<u8>) -> Result<PreparedPackage, PackageError> {
        let mut project = wasm_project();
        project["package"] = json!({"sourceRevision": "wasm-admission-1"});
        let project_bytes = serde_json::to_vec(&project).unwrap();
        let request = PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "wasm-admission-1".to_owned(),
            schema_fingerprint: sha256(&project_bytes),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: project_bytes,
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: b"journeys: []\n".to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        };
        prepare_package_with_project_assets(
            request,
            vec![PackageSourceFile {
                path: "wasm/handler.wasm".to_owned(),
                bytes,
            }],
        )
    }

    #[test]
    fn a_wasm_handler_module_travels_through_the_package_closure() {
        let bytes = binary(MINIMAL_ABI_WAT);
        let package = build_wasm_package(bytes.clone()).expect("the wasm handler package builds");
        let files = package.file_bytes();
        let module_file = files
            .get("source/project/wasm/handler.wasm")
            .expect("the module bytes are a package source file");
        assert_eq!(module_file, &bytes);
        let manifest = serde_json::to_value(package.manifest()).unwrap();
        let entry = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["path"] == "source/project/wasm/handler.wasm")
            .expect("the module file is in the integrity manifest");
        assert_eq!(entry["sha256"], sha256(&bytes));
        assert_eq!(entry["size"], bytes.len());

        // The candidate-package path rederives the compiled handler from the
        // captured bytes and verifies every artifact byte-for-byte.
        let base = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let published = base.path().join("published");
        package
            .publish_to_directory(&published)
            .expect("the wasm handler package publishes");
        let inspected = inspect_package_integrity(&published)
            .expect("the wasm handler package verifies through rederivation");
        let handler = inspected
            .registry()
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "register-person")
            .expect("the wasm action rederives")
            .handler
            .as_ref()
            .expect("the wasm handler rederives");
        assert_eq!(handler.kind, CompiledPlanFunctionKind::Wasm);
        assert_eq!(handler.module_bytes, bytes);
        assert_eq!(
            handler.module_sha256.as_deref(),
            Some(sha256(&bytes).as_str())
        );
    }

    #[test]
    fn a_module_between_the_default_and_structural_ceilings_packages() {
        // The package closure enforces the same structural ceiling the
        // compiler does: a module past the 2 MiB execution default but under
        // the structural ceiling packages byte-for-byte.
        let bytes = module_padded_to(2 * 1024 * 1024 + 64 * 1024);
        let package =
            build_wasm_package(bytes.clone()).expect("the oversized module package builds");
        assert_eq!(
            package.file_bytes().get("source/project/wasm/handler.wasm"),
            Some(&bytes)
        );
    }

    #[test]
    fn a_module_over_the_structural_ceiling_is_refused_at_package_validation() {
        let error = build_wasm_package(vec![0u8; MAXIMUM_WASM_MODULE_BYTES + 1])
            .expect_err("a module beyond the structural ceiling never packages");
        assert_eq!(error, PackageError::Derivation);
    }
}
