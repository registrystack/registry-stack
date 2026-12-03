// SPDX-License-Identifier: Apache-2.0

//! A direct write that sets a reference field must name a record the same
//! profile can read. The compiler refuses a writable reference field whose
//! target Record type the profile holds no `get` grant on, since every such
//! write would be refused at run time.

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::{parse_project_yaml, CompiledRegistry};
use serde_json::{json, Value};

const UNGRANTED: &str = "breg.access.reference-target-ungranted";
const REFERENCE_EXCLUSIVE: &str = "breg.access-profile.reference-exclusive";
const REFERENCE_UNUSED: &str = "breg.access.reference-grant-unused";

fn compile(project: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let source = parse_project_yaml(&serde_json::to_vec_pretty(project).unwrap())?;
    compile_project(&source, &[], CompileProfile::Authoring)
}

/// `source` references `target`. `linker` writes `source`; `target_grant`
/// is its grant on `target`, if any.
fn project(writable: &[&str], target_grant: Option<Value>) -> Value {
    project_with(&["create", "get", "patch"], writable, target_grant)
}

/// As `project`, with the operations of the linker's grant on `source`.
fn project_with(operations: &[&str], writable: &[&str], target_grant: Option<Value>) -> Value {
    let mut records = vec![json!({
        "recordType":"source","operations":operations,
        "readableFields":["name","target"],"writableFields":writable,
        "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    })];
    if let Some(mut grant) = target_grant {
        grant["recordType"] = json!("target");
        if grant.get("readableFields").is_none() {
            grant["readableFields"] = json!(["name"]);
        }
        records.push(grant);
    }
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1","kind":"BRegProject",
        "project":{"id":"reference-authority","version":"1","defaultLanguage":"en",
                   "canonicalBaseIri":"https://reference.example.test"},
        "datasets":{"records":{}},
        "recordTypes":{
            "target":{"primaryDataset":"records","route":"targets","mutationMode":"mutable",
                "classification":"internal","fields":[
                {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"name","type":"string","maximumLength":64,"required":true,"classification":"internal"}]},
            "source":{"primaryDataset":"records","route":"sources","mutationMode":"mutable",
                "classification":"internal","batch":{"maximumItems":10,"maximumBytes":65536},"fields":[
                {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"internal"},
                {"id":"name","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                {"id":"target","type":"reference","target":"target","classification":"internal"}]}
        },
        "accessProfiles":{"linker":{"principalClaim":"principal","requiredScopes":["records:write"],
            "permissions":{"records":records}}}
    })
}

fn assert_refused_at(project: &Value, path: &str) {
    assert_refused_with(project, UNGRANTED, path);
}

fn assert_refused_with(project: &Value, code: &str, path: &str) {
    let failure = compile(project).expect_err("the project must be refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code && diagnostic.path == path),
        "wanted {code} at {path}: {:?}",
        failure.diagnostics()
    );
}

/// A grant that lets the linker name `target` records and read none.
fn reference_grant(bounds: Value) -> Value {
    json!({"operations":["reference"],"readableFields":[],"rowBoundaries":bounds})
}

const TARGET_GRANT: &str = "recordTypes[id=target].accessProfiles[id=linker].operations";

const AT: &str = "recordTypes[id=source].accessProfiles[id=linker].writableFields[field=target]";

#[test]
fn the_reference_select_policy_requires_the_probe_on_its_own_type() {
    let registry = compile(&project(
        &["jurisdiction", "name", "target"],
        Some(reference_grant(json!("unrestricted"))),
    ))
    .expect("reference-only project compiles");
    let table = registry
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "target")
        .unwrap();
    let policy = table
        .policies
        .iter()
        .find(|policy| policy.access_profile == "linker")
        .unwrap();
    let predicate = policy
        .using_expression
        .as_deref()
        .expect("reference SELECT predicate");
    assert!(
        predicate.contains("current_setting('registry.reference_probe_entity', true) = 'target'"),
        "{predicate}"
    );
}

#[test]
fn a_writable_reference_without_a_get_grant_on_its_target_is_refused() {
    assert_refused_at(&project(&["jurisdiction", "name", "target"], None), AT);
    // A list-only grant cannot read one record back by its identifier.
    assert_refused_at(
        &project(
            &["jurisdiction", "name", "target"],
            Some(json!({"operations":["list"],"rowBoundaries":"unrestricted"})),
        ),
        AT,
    );
}

#[test]
fn a_get_grant_on_the_target_admits_the_writable_reference() {
    for bounds in [
        json!("unrestricted"),
        json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]),
    ] {
        let project = project(
            &["jurisdiction", "name", "target"],
            Some(json!({"operations":["get"],"rowBoundaries":bounds})),
        );
        if let Err(failure) = compile(&project) {
            panic!("{:?}", failure.diagnostics());
        }
    }
}

#[test]
fn a_module_target_grant_keeps_its_own_reason_requirement() {
    use registry_breg::contract::{parse_module_yaml, Operation};

    for (operation, grant) in [
        (
            Operation::Get,
            json!({"operations":["get"],"readableFields":["name"]}),
        ),
        (Operation::Reference, json!({"operations":["reference"]})),
    ] {
        let mut grant = grant;
        grant["principalClaim"] = json!("principal");
        grant["requiredScopes"] = json!(["records:write"]);
        grant["rowBoundaries"] = json!("unrestricted");
        grant["requireAccessReason"] = json!(true);
        let module = parse_module_yaml(
            &serde_json::to_vec(&json!({
                "apiVersion":"id.registrystack.org/formats/breg/module/v1alpha1",
                "kind":"BRegModule","id":"target-authority","version":"1",
                "extendRecordTypes":{"target":{"accessProfiles":{"linker":grant}}}
            }))
            .unwrap(),
        )
        .unwrap();

        for operations in [&["create", "get", "patch", "batch"][..], &["import"]] {
            let project = project_with(operations, &["jurisdiction", "name", "target"], None);
            let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
            let registry = compile_project(
                &source,
                std::slice::from_ref(&module),
                CompileProfile::Authoring,
            )
            .expect("module and project grants compose by Record type");
            assert!(!registry.entities()["source"].access_profiles["linker"].require_access_reason);
            let target = &registry.entities()["target"].access_profiles["linker"];
            assert!(target.require_access_reason);
            assert!(target.operations.contains(&operation));
            if operation == Operation::Reference {
                assert!(target.readable_fields.is_empty());
            }
        }
    }
}

#[test]
fn a_reference_the_grant_does_not_write_needs_no_target_grant() {
    let project = project(&["jurisdiction", "name"], None);
    if let Err(failure) = compile(&project) {
        panic!("{:?}", failure.diagnostics());
    }
}

#[test]
fn every_write_operation_needs_the_target_grant() {
    // Batch items and Import rows are direct writes as Create and Patch are.
    for operations in [
        &["create"][..],
        &["patch", "get"],
        &["batch", "create", "get"],
        &["import"],
    ] {
        assert_refused_at(
            &project_with(operations, &["jurisdiction", "name", "target"], None),
            AT,
        );
    }
}

#[test]
fn another_profiles_grant_on_the_target_does_not_count() {
    // The read is made under the writing profile's own grant, so a grant held
    // by a different profile admits nothing.
    let mut project = project(&["jurisdiction", "name", "target"], None);
    project["accessProfiles"]["reader"] = json!({
        "principalClaim":"principal","requiredScopes":["records:read"],
        "permissions":{"records":[{"recordType":"target","operations":["get"],
            "readableFields":["name"],"rowBoundaries":"unrestricted"}]}
    });
    assert_refused_at(&project, AT);
}

#[test]
fn a_reference_to_the_written_type_needs_a_get_grant_on_it() {
    // A profile holds one grant per Record type, so naming another `source`
    // is read under the same grant that writes it, which must include `get`.
    let with_parent = |operations: &[&str]| {
        let mut project = project_with(operations, &["jurisdiction", "name", "parent"], None);
        project["recordTypes"]["source"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"parent","type":"reference","target":"source","classification":"internal"}));
        project["accessProfiles"]["linker"]["permissions"]["records"][0]["readableFields"] =
            json!(["name", "parent"]);
        project
    };
    assert_refused_at(
        &with_parent(&["create"]),
        "recordTypes[id=source].accessProfiles[id=linker].writableFields[field=parent]",
    );
    if let Err(failure) = compile(&with_parent(&["create", "get"])) {
        panic!("{:?}", failure.diagnostics());
    }
}

#[test]
fn a_reference_grant_on_the_target_admits_the_writable_reference() {
    for bounds in [
        json!("unrestricted"),
        json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]),
    ] {
        let project = project(
            &["jurisdiction", "name", "target"],
            Some(reference_grant(bounds)),
        );
        let compiled = compile(&project).unwrap_or_else(|failure| {
            panic!("{:?}", failure.diagnostics());
        });
        // The grant serves no read, so it widens no read access: naming any
        // active record was possible before writes checked reach at all.
        assert!(
            !compiled.findings().iter().any(|finding| {
                finding.path.starts_with("recordTypes[id=target]")
                    && finding.code.starts_with("breg.access.profile-unrestricted")
            }),
            "{:?}",
            compiled.findings()
        );
    }
}

#[test]
fn a_reference_grant_grants_nothing_else() {
    let unrestricted = json!("unrestricted");
    // Combined with any other operation it would be a read grant by another name.
    for operations in [json!(["reference", "get"]), json!(["reference", "list"])] {
        let mut grant = reference_grant(unrestricted.clone());
        grant["operations"] = operations;
        assert_refused_with(
            &project(&["jurisdiction", "name", "target"], Some(grant)),
            REFERENCE_EXCLUSIVE,
            TARGET_GRANT,
        );
    }
    // It reads no field, through any member that serves or shapes a read.
    for (member, value) in [
        ("readableFields", json!(["name"])),
        ("filterableFields", json!(["name"])),
        ("sortableFields", json!(["name"])),
        ("allowCount", json!(true)),
        ("revisionAccess", json!(true)),
        ("allowDataExport", json!(true)),
    ] {
        let mut grant = reference_grant(unrestricted.clone());
        grant[member] = value;
        assert_refused_with(
            &project(&["jurisdiction", "name", "target"], Some(grant)),
            REFERENCE_EXCLUSIVE,
            TARGET_GRANT,
        );
    }
}

#[test]
fn a_reference_grant_refuses_a_field_ceiling_even_when_no_fields_match() {
    let writable = &["jurisdiction", "name", "target"];
    let mut grant = reference_grant(json!([
        {"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}
    ]));
    let compiled =
        compile(&project(writable, Some(grant.clone()))).expect("a bare reference grant compiles");
    assert!(compiled.entities()["target"].access_profiles["linker"]
        .readable_fields
        .is_empty());

    // Both target fields are internal, so this ceiling would select no fields.
    grant["readableFields"] = json!({"upToClassification":"public"});
    assert_refused_with(
        &project(writable, Some(grant)),
        REFERENCE_EXCLUSIVE,
        TARGET_GRANT,
    );
}

#[test]
fn a_reference_grant_serves_no_read_path() {
    // `target` reaches `item` through `source`. A read path grant would serve
    // GET /v1/records/targets/{id}/items under the profile, so a reference
    // grant cannot carry one.
    let mut project = project(
        &["jurisdiction", "name", "target"],
        Some(reference_grant(json!("unrestricted"))),
    );
    project["recordTypes"]["item"] = json!({"primaryDataset":"records","route":"items",
        "mutationMode":"mutable","classification":"internal","fields":[
        {"id":"label","type":"string","maximumLength":64,"classification":"internal"}]});
    project["recordTypes"]["source"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"item","type":"reference","target":"item","classification":"internal"}));
    project["recordTypes"]["target"]["readPaths"] =
        json!([{"id":"items","through":"source","to":"item","route":"items"}]);
    project["accessProfiles"]["linker"]["permissions"]["records"][1]["readPaths"] =
        json!([{"path":"items","readableFields":["label"]}]);
    assert_refused_with(&project, REFERENCE_EXCLUSIVE, TARGET_GRANT);
}

#[test]
fn a_reference_grant_no_write_of_the_profile_uses_is_refused() {
    // The linker writes no reference to `target`, so the grant admits nothing.
    assert_refused_with(
        &project(
            &["jurisdiction", "name"],
            Some(reference_grant(json!("unrestricted"))),
        ),
        REFERENCE_UNUSED,
        TARGET_GRANT,
    );
}
