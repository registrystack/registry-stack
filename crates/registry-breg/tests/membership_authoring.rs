// SPDX-License-Identifier: Apache-2.0

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::diagnostics::{CompileFailure, DiagnosticSeverity};
use registry_breg::{parse_project_yaml, CompiledRegistry};
use serde_json::{json, Value};

const PROJECT: &[u8] =
    include_bytes!("../../../products/breg/fixtures/organization-membership-access/registry.yaml");
const ROWS: &str = "/accessProfiles/member/permissions/records/0/rowBoundaries";
const DECLARATION: &str = "/recordTypes/membership/membership";

fn project() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(PROJECT)
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn compile(project: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let source = parse_project_yaml(&serde_json::to_vec_pretty(project).unwrap())?;
    compile_project(&source, &[], CompileProfile::Authoring)
}

fn compile_production(project: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let mut project = project.clone();
    project["package"] = json!({"sourceRevision":"membership-authoring-test"});
    let source = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap())?;
    compile_project(&source, &[], CompileProfile::Production)
}

fn assert_production_refusal(project: &Value, code: &str, path: &str) {
    let failure = compile_production(project).expect_err("Production refuses this grant");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code && diagnostic.path == path),
        "wanted {code} at {path}: {failure:?}"
    );
}

fn assert_refusal(project: &Value, code: &str, path: &str) {
    let failure = compile(project).expect_err("project must be refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code && diagnostic.path == path),
        "wanted {code} at {path}: {failure:?}"
    );
}

#[test]
fn a_membership_declaration_compiles_into_the_record_type() {
    let project = project();
    let registry = compile(&project).unwrap();
    let entity = serde_json::to_value(&registry.entities()["membership"]).unwrap();
    assert_eq!(entity["membership"], *project.pointer(DECLARATION).unwrap());
}

#[test]
fn a_membership_declaration_naming_a_missing_field_is_refused_without_panicking() {
    for (field, code) in [
        ("key", "breg.access.membership-key-type"),
        ("principal", "breg.access.membership-principal-type"),
        ("active", "breg.access.membership-active-type"),
    ] {
        let mut project = project();
        project.pointer_mut(DECLARATION).unwrap()[field] = json!("missing");
        assert_refusal(&project, code, "recordTypes[id=membership].membership");
    }
}

#[test]
fn a_record_grant_with_a_membership_entry_compiles_like_the_base_membership_boundary() {
    let registry = compile(&project()).unwrap();
    let entry = &registry.entities()["facility"].membership_boundaries["member"][0];
    assert_eq!(entry.field, "organization");
    assert_eq!(entry.membership_entity, "membership");
    let source = &registry.entities()["membership"];
    assert_eq!(entry.membership_table, source.physical_table);
    assert_eq!(
        entry.membership_key_column,
        source.fields["organization"].physical_name
    );
    assert_eq!(
        entry.principal_column,
        source.fields["principal"].physical_name
    );
    assert_eq!(entry.active_column, source.fields["active"].physical_name);
}

#[test]
fn claim_and_membership_entries_share_one_row_boundaries_list() {
    let mut project = project();
    project
        .pointer_mut(ROWS)
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!({"field": "label", "claim": "facility-label", "operator": "equals"}));
    let registry = compile(&project).unwrap();
    let entity = &registry.entities()["facility"];
    assert_eq!(entity.access_profiles["member"].row_boundaries.len(), 1);
    assert_eq!(entity.membership_boundaries["member"].len(), 1);
}

#[test]
fn a_membership_only_grant_never_serializes_as_unrestricted() {
    let project = project();
    let source = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap()).unwrap();
    let serialized = serde_json::to_value(source).unwrap();
    assert_eq!(serialized.pointer(ROWS), project.pointer(ROWS));
}

#[test]
fn a_row_boundary_set_with_a_membership_entry_expands_like_the_inline_form() {
    let inline = project();
    let mut named = inline.clone();
    named["rowBoundarySets"] = json!({"facility-membership": inline.pointer(ROWS).unwrap()});
    *named.pointer_mut(ROWS).unwrap() = json!({"rowBoundarySet": "facility-membership"});
    let inline = compile(&inline).unwrap();
    let named = compile(&named).unwrap();
    assert_eq!(named.access(), inline.access());
    assert_eq!(named.ddl(), inline.ddl());
}

fn shape_is_refused(entry: Value) {
    let mut project = project();
    *project.pointer_mut(ROWS).unwrap() = json!([entry]);
    let bytes = serde_json::to_vec_pretty(&project).unwrap();
    let failure = parse_project_yaml(&bytes).expect_err("invalid boundary shape is refused");
    let [diagnostic] = failure.diagnostics() else {
        panic!("expected one boundary diagnostic: {failure:?}");
    };
    let document = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&bytes)
        .unwrap()
        .unwrap();
    let position = document.pointer(&format!("{ROWS}/0")).unwrap().span.start;

    assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
    assert_eq!(diagnostic.code, "config.invalid-value");
    assert_eq!(
        diagnostic.path,
        "project.accessProfiles.member.permissions.records[0].rowBoundaries[0]"
    );
    assert_eq!(
        diagnostic.message,
        format!(
            "expected a claim, fixed-value, or membership row boundary (line {}, column {}); \
             next: Write exactly one of claim, value, and membership. Use operator: equals for a fixed value.",
            position.line, position.column
        )
    );
    assert!(diagnostic.related.is_empty());
}

#[test]
fn an_entry_with_both_claim_and_membership_is_refused() {
    shape_is_refused(
        json!({"field": "organization", "claim": "sub", "operator": "equals", "membership": "membership"}),
    );
}

#[test]
fn an_entry_with_neither_is_refused() {
    shape_is_refused(json!({"field": "organization"}));
}

#[test]
fn a_membership_entry_naming_a_type_without_membership_is_refused() {
    let mut project = project();
    project.pointer_mut(ROWS).unwrap()[0]["membership"] = json!("organization");
    assert_refusal(&project, "breg.access.membership-record-type-unknown",
        "recordTypes[id=facility].accessProfiles[id=member].rowBoundaries[membership=organization:field=organization]");
}

#[test]
fn a_membership_entry_in_access_requirements_is_refused() {
    for use_set in [false, true] {
        let mut project = project();
        let entries = json!([{"field":"organization","membership":"membership"}]);
        let rows = if use_set {
            project["rowBoundarySets"] = json!({"member": entries});
            json!({"rowBoundarySet":"member"})
        } else {
            entries
        };
        project["recordTypes"]["facility"]["accessRequirements"] = json!({"rowBoundaries": rows});
        let failure = compile(&project).expect_err("requirements accept claim entries only");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code
                    == "breg.access.membership-access-requirement-unsupported"),
            "{failure:?}"
        );
    }
}

const MEMBER_ROW: &str = "recordTypes[id=facility].accessProfiles[id=member].rowBoundaries";

#[test]
fn import_grants_refuse_membership_entries() {
    let mut project = project();
    project["accessProfiles"]["member"]["permissions"]["records"][0]["operations"] =
        json!(["import"]);
    assert_production_refusal(
        &project,
        "breg.access.membership-import-unsupported",
        MEMBER_ROW,
    );
}

#[test]
fn open_record_writes_require_a_principal_boundary() {
    let mut project = project();
    project["accessProfiles"]["steward"]["requiredScopes"] = json!("unrestricted");
    assert_refusal(
        &project,
        "breg.access.open-write-without-principal-boundary",
        "recordTypes[id=facility].accessProfiles[id=steward].rowBoundaries",
    );
}

#[test]
fn a_scopeless_profile_with_requester_clients_cannot_write_membership_records() {
    let mut project = project();
    project["accessProfiles"]["steward"]["requiredScopes"] = json!("unrestricted");
    project["accessProfiles"]["steward"]["requesterClients"] = json!(["bounded-client"]);
    assert_refusal(
        &project,
        "breg.access.scopeless-membership-source-write",
        "recordTypes[id=membership].accessProfiles[id=steward].rowBoundaries",
    );
}

#[test]
fn open_profiles_with_membership_must_use_sub() {
    let mut project = project();
    project["accessProfiles"]["member"]["requiredScopes"] = json!("unrestricted");
    assert_refusal(
        &project,
        "breg.access.open-membership-principal-not-sub",
        MEMBER_ROW,
    );
}

#[test]
fn production_admits_and_documents_member_bounded_open_writes() {
    let mut project = project();
    project["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    let member = &mut project["accessProfiles"]["member"];
    member["requiredScopes"] = json!("unrestricted");
    member["principalClaim"] = json!("sub");
    member["permissions"]["records"][0]["operations"] = json!([
        "get",
        "list",
        "lookup",
        "create",
        "patch",
        "tombstone",
        "batch"
    ]);
    member["permissions"]["records"][0]["writableFields"] = json!(["organization", "label"]);
    // A write names an organisation the member can read: one it belongs to.
    member["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"recordType":"organization","operations":["get"],"readableFields":["name"],
            "rowBoundaries":[{"field":"id","membership":"membership"}]}),
        );
    project["recordTypes"]["facility"]["tombstone"] = json!(true);
    project["recordTypes"]["facility"]["batch"] = json!({"maximumItems":4,"maximumBytes":8192});
    let registry = compile_production(&project).expect("Production admits the bounded writes");
    assert_eq!(
        registry.entities()["facility"].membership_boundaries["member"].len(),
        1
    );
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    for (record_path, method) in [
        ("/v1/records/facilities", "post"),
        ("/v1/records/facilities/{record_id}", "patch"),
        ("/v1/records/facilities:batch", "post"),
    ] {
        assert_eq!(
            api["paths"][record_path][method]["responses"]["403"]["content"]
                ["application/problem+json"]["examples"]["write.outside-boundary"]["value"]["code"],
            "write.outside-boundary",
            "{method} {record_path}"
        );
    }
}

#[test]
fn membership_entries_are_limited_and_unique_after_set_expansion() {
    let mut project = project();
    let entry = project.pointer(ROWS).unwrap()[0].clone();
    project["rowBoundarySets"] = json!({"many": vec![entry; 9]});
    *project.pointer_mut(ROWS).unwrap() = json!({"rowBoundarySet":"many"});
    assert_refusal(&project, "breg.access.membership-limit", MEMBER_ROW);
    assert_refusal(&project, "breg.access.membership-duplicate",
        "recordTypes[id=facility].accessProfiles[id=member].rowBoundaries[membership=membership:field=organization]");
}

#[path = "support/action_requirements.rs"]
mod action_requirements;
#[allow(dead_code)]
#[path = "support/proposal_hooks_model.rs"]
mod proposal_hooks_model;

fn action_project() -> Value {
    let mut project = action_requirements::project();
    let records = project["recordTypes"].as_object_mut().unwrap();
    let mut membership = self::project()["recordTypes"]["membership"].clone();
    membership["primaryDataset"] = json!("test-dataset");
    membership["fields"][0]["target"] = json!("parent");
    membership["membership"]["profiles"] = json!(["registrar"]);
    membership
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    records.insert("membership".into(), membership);
    project
}

#[test]
fn production_admits_a_membership_bound_immediate_action_target() {
    let mut project = action_project();
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"parent","membership":"membership"}]);
    project["recordTypes"]["child"]["hooks"][0]["handler"] =
        json!({"type":"url","destinationId":"record-events"});
    let registry = compile_production(&project).expect("Production admits the bounded Invoke");
    assert!(registry.actions().actions[0].permissions[0]
        .targets
        .iter()
        .any(|target| target.entity_id == "child" && target.membership_boundaries.len() == 1));
}

#[test]
fn a_hook_cannot_use_an_action_grant_with_membership() {
    let mut project = action_project();
    project["recordTypes"]["child"]["hooks"][0]["principal"] = json!("registrar");
    project["recordTypes"]["child"]["hooks"][0]["handler"] =
        json!({"type":"url","destinationId":"record-events"});
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"parent","membership":"membership"}]);
    assert_refusal(&project, "breg.access.membership-hook-unsupported",
        "accessProfiles[id=registrar].permissions.actions[action=register-child].targets[recordType=child].rowBoundaries");
}

#[test]
fn a_timer_cannot_use_an_action_grant_with_membership() {
    let mut project = action_project();
    project["recordTypes"]["child"]["timers"] = json!([{
        "id":"invoke","at":"label","invoke":"register-child","input":{}
    }]);
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"parent","membership":"membership"}]);
    assert_refusal(&project, "breg.access.membership-timer-unsupported",
        "accessProfiles[id=registrar].permissions.actions[action=register-child].targets[recordType=child].rowBoundaries");
}

#[test]
fn production_admits_membership_on_proposal_start_and_lifecycle_targets() {
    let mut project = proposal_hooks_model::source(json!([]));
    let fixture = self::project();
    for id in ["membership", "organization"] {
        project["recordTypes"][id] = fixture["recordTypes"][id].clone();
        project["recordTypes"][id]["primaryDataset"] = json!("directory");
    }
    project["recordTypes"]["membership"]["membership"]["profiles"] = json!(["clerk"]);
    project["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    project["recordTypes"]["target"]["fields"].as_array_mut().unwrap().push(
        json!({"id":"organization","type":"reference","target":"organization","classification":"internal"}),
    );
    for permission in ["actions", "proposals"] {
        let mut candidate = project.clone();
        candidate["accessProfiles"]["clerk"]["permissions"][permission][0]["targets"][0]
            ["rowBoundaries"] = json!([{"field":"organization","membership":"membership"}]);
        let registry =
            compile_production(&candidate).expect("Production admits the Proposal target");
        let action = &registry.actions().actions[0];
        if permission == "actions" {
            assert!(action.permissions[0]
                .targets
                .iter()
                .all(|target| target.membership_boundaries.len() == 1));
        } else {
            let registry_breg::model::CompiledActionExecution::Proposal { proposal } =
                &action.execution
            else {
                panic!("expected a Proposal");
            };
            assert_eq!(
                proposal.permissions[0].targets[0]
                    .membership_boundaries
                    .len(),
                1
            );
        }
    }
    // A source bounded by itself stays refused; one level over a different
    // leaf is admitted (see steward_authoring.rs).
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"][0]
        ["rowBoundaries"] = json!([{"field":"organization","membership":"target"}]);
    let target = &mut project["recordTypes"]["target"];
    target["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"active","type":"boolean","classification":"internal"}));
    target["membership"] =
        json!({"key":"organization","principal":"name","active":"active","profiles":["clerk"]});
    assert_refusal(
        &project,
        "breg.access.membership-source-recursive",
        "recordTypes[id=target].membership",
    );
}

#[test]
fn an_encrypted_membership_principal_is_refused_at_its_declaration() {
    let mut project = project();
    project["recordTypes"]["membership"]["fields"][1]["encrypted"] = json!(true);
    assert_refusal(
        &project,
        "breg.access.membership-principal-encrypted",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn a_membership_source_with_an_incoming_read_path_is_refused_at_its_declaration() {
    let mut project = project();
    project["recordTypes"]["organization"]["readPaths"] =
        json!([{"id":"links","through":"membership","to":"facility","route":"links"}]);
    assert_refusal(
        &project,
        "breg.access.membership-source-recursive",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn a_membership_source_with_a_row_requirement_is_refused_at_its_declaration() {
    let mut project = project();
    project["recordTypes"]["membership"]["accessRequirements"]["rowBoundaries"] =
        json!([{"field":"principal","claim":"sub","operator":"equals"}]);
    assert_refusal(
        &project,
        "breg.access.membership-source-row-requirement",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn membership_entries_are_incompatible_with_spatial_queries() {
    let mut project = project();
    project["accessProfiles"]["member"]["permissions"]["records"][0]["spatialQueries"] =
        json!({"bbox": {"maximumLongitudeSpanDegrees": 5, "maximumLatitudeSpanDegrees": 5}});
    assert_refusal(
        &project,
        "breg.access.membership-spatial-unsupported",
        MEMBER_ROW,
    );
}

#[test]
fn a_module_defines_membership_and_its_profile_round_trips() {
    use registry_breg::compiler::module_digest;
    use registry_breg::contract::parse_module_yaml;

    let mut project = project();
    let grant = project["accessProfiles"]["member"]["permissions"]["records"][0].clone();
    let mut profile = grant.as_object().unwrap().clone();
    profile.remove("recordType");
    profile.insert(
        "requiredScopes".into(),
        json!(["records:read", "membership:use"]),
    );
    profile.insert("principalClaim".into(), json!("principal"));
    profile.insert("default".into(), json!(true));
    project["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("member");
    let records = project["recordTypes"].as_object_mut().unwrap();
    let mut facility = records.remove("facility").unwrap();
    facility["accessProfiles"] = json!({"member":profile});
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
        "id":"membership-core","version":"1",
        "recordTypes":{"facility":facility,"membership":records.remove("membership").unwrap()}
    });
    let module = parse_module_yaml(&serde_json::to_vec(&module).unwrap()).unwrap();
    let serialized = serde_json::to_value(&module).unwrap();
    assert_eq!(
        serialized.pointer("/recordTypes/facility/accessProfiles/member/rowBoundaries"),
        grant.get("rowBoundaries")
    );
    project["modules"] = json!({"membership-core":{"version":"1","digest":module_digest(&module)}});
    let project = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
    let registry = compile_project(&project, &[module], CompileProfile::Authoring).unwrap();
    assert_eq!(
        registry.entities()["facility"].membership_boundaries["member"].len(),
        1
    );
    assert!(registry.entities()["membership"].membership.is_some());
}

#[test]
fn an_open_membership_target_requires_sub_even_for_immediate_invoke() {
    let mut project = action_project();
    let profile = &mut project["accessProfiles"]["registrar"];
    profile["requiredScopes"] = json!("unrestricted");
    profile["principalClaim"] = json!("email");
    profile["permissions"]["actions"][0]["targets"][1]["rowBoundaries"] =
        json!([{"field":"parent","membership":"membership"}]);
    let failure = compile(&project).unwrap_err();
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.access.open-membership-principal-not-sub"),
        "{failure:?}"
    );
    assert!(
        failure
            .diagnostics()
            .iter()
            .all(|diagnostic| diagnostic.code != "breg.access.membership-read-only"),
        "{failure:?}"
    );
}

#[test]
fn membership_ids_are_checked_without_repeating_invalid_values() {
    let canary = "CANARY SECRET VALUE";
    for path in [
        "/recordTypes/membership/membership/key",
        "/recordTypes/membership/membership/principal",
        "/recordTypes/membership/membership/active",
        "/accessProfiles/member/permissions/records/0/rowBoundaries/0/membership",
        "/accessProfiles/member/permissions/records/0/rowBoundaries/0/field",
    ] {
        let mut project = project();
        *project.pointer_mut(path).unwrap() = json!(canary);
        let report = registry_breg::contract::read_project_yaml(
            "registry.yaml",
            &serde_json::to_vec(&project).unwrap(),
        )
        .unwrap_err();
        assert!(!format!("{report:?}").contains(canary));
    }
}

#[test]
fn membership_requirements_do_not_hide_removed_keys() {
    let mut project = project();
    project["recordTypes"]["facility"]["accessRequirements"] =
        json!({"rowBoundaries":[{"field":"organization","membership":"membership"}]});
    project["accessProfiles"]["member"]["permissions"]["records"][0]["membershipBoundaries"] =
        json!([]);
    let report = registry_breg::contract::read_project_yaml(
        "registry.yaml",
        &serde_json::to_vec(&project).unwrap(),
    )
    .unwrap_err();
    for code in [
        "breg.access.membership-access-requirement-unsupported",
        "config.removed-key",
    ] {
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "{report:?}"
        );
    }
}

#[test]
fn a_membership_source_cannot_bound_its_own_action_target() {
    let mut project = action_project();
    let child = &mut project["recordTypes"]["child"];
    child["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"active", "type":"boolean", "classification":"internal"}));
    child["membership"] =
        json!({"key":"parent","principal":"label","active":"active","profiles":["registrar"]});
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"parent","membership":"child"}]);
    assert_refusal(
        &project,
        "breg.access.membership-source-recursive",
        "recordTypes[id=child].membership",
    );
}

#[test]
fn answer_and_cancel_are_proposal_writes_for_admission() {
    for operation in ["answer", "cancel"] {
        let mut project = proposal_hooks_model::source(json!([]));
        project["recordTypes"]["organization"] =
            self::project()["recordTypes"]["organization"].clone();
        project["recordTypes"]["organization"]["primaryDataset"] = json!("directory");
        let target = &mut project["recordTypes"]["target"];
        target["fields"].as_array_mut().unwrap().extend([
            json!({"id":"organization","type":"reference","target":"organization","classification":"internal"}),
            json!({"id":"active","type":"boolean","classification":"internal"}),
        ]);
        target["membership"] =
            json!({"key":"organization","principal":"name","active":"active","profiles":["clerk"]});
        project["accessProfiles"]["clerk"]["requiredScopes"] = json!("unrestricted");
        project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
            json!(["get", operation]);
        let location = "accessProfiles[id=clerk].permissions.proposals[action=correct-name].targets[recordType=target].rowBoundaries";
        assert_refusal(
            &project,
            "breg.access.open-write-without-principal-boundary",
            location,
        );
        assert_refusal(
            &project,
            "breg.access.scopeless-membership-source-write",
            location,
        );
    }
}

#[test]
fn admission_diagnostics_do_not_render_malformed_target_references() {
    let mut project = action_project();
    let profile = &mut project["accessProfiles"]["registrar"];
    profile["requiredScopes"] = json!("unrestricted");
    profile["permissions"]["actions"][0]["targets"][1]["recordType"] = json!("CANARY SECRET VALUE");
    let failure = compile(&project).unwrap_err();
    assert!(!format!("{failure:?}").contains("CANARY SECRET VALUE"));
}

fn project_with_validity(validity: Value) -> Value {
    let mut project = project();
    let fields = project["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap();
    fields.push(json!({"id": "valid-from", "type": "timestamp", "classification": "internal"}));
    fields.push(json!({"id": "valid-until", "type": "timestamp", "classification": "internal"}));
    project.pointer_mut(DECLARATION).unwrap()["validity"] = validity;
    project
}

#[test]
fn membership_validity_compiles_with_from_until_or_both_and_emits_exclusion_ddl() {
    for (validity, expect_from, expect_until, expect_order) in [
        (
            json!({"from": "valid-from", "until": "valid-until"}),
            true,
            true,
            true,
        ),
        (json!({"from": "valid-from"}), true, false, false),
        (json!({"until": "valid-until"}), false, true, false),
    ] {
        let project = project_with_validity(validity);
        let registry = compile(&project).expect("valid membership validity window compiles");
        assert!(
            registry.ddl().requires_btree_gist,
            "validity window requires btree_gist"
        );
        let boundary = &registry.entities()["facility"].membership_boundaries["member"][0];
        assert_eq!(boundary.valid_from_column.is_some(), expect_from);
        assert_eq!(boundary.valid_until_column.is_some(), expect_until);
        let exclusion = registry
            .ddl()
            .statements
            .iter()
            .find(|s| s.id == "entity.membership.membership.validity-exclusion")
            .expect("validity exclusion constraint emitted");
        assert!(exclusion.sql.contains("EXCLUDE USING gist"));
        assert!(exclusion.sql.contains("tstzrange("));
        assert!(
            !registry
                .ddl()
                .statements
                .iter()
                .any(|s| s.id == "entity.membership.membership.key-index"),
            "unique index is replaced by exclusion constraint"
        );
        assert_eq!(
            registry
                .ddl()
                .statements
                .iter()
                .any(|s| s.id == "entity.membership.membership.validity-order"),
            expect_order
        );
        let probe_sql = registry
            .ddl()
            .statements
            .iter()
            .find(|s| s.id.starts_with("registry_context.membership_"))
            .expect("membership probe function emitted")
            .sql
            .as_str();
        assert_eq!(probe_sql.contains("<= now()"), expect_from);
        assert_eq!(probe_sql.contains("now() <"), expect_until);
    }
}

#[test]
fn membership_validity_refuses_empty_or_duplicate_fields() {
    assert_refusal(
        &project_with_validity(json!({})),
        "breg.access.membership-validity-fields",
        "recordTypes[id=membership].membership",
    );
    assert_refusal(
        &project_with_validity(json!({"from": "valid-from", "until": "valid-from"})),
        "breg.access.membership-validity-fields",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn membership_validity_refuses_wrong_field_types_and_missing_fields() {
    for validity in [
        json!({"from": "missing"}),
        json!({"until": "missing"}),
        json!({"from": "principal"}),
        json!({"until": "active"}),
    ] {
        assert_refusal(
            &project_with_validity(validity),
            "breg.access.membership-validity-type",
            "recordTypes[id=membership].membership",
        );
    }
    // Date is not timestamp.
    let mut with_date = project();
    with_date["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "valid-until", "type": "date", "classification": "internal"}));
    with_date.pointer_mut(DECLARATION).unwrap()["validity"] = json!({"until": "valid-until"});
    assert_refusal(
        &with_date,
        "breg.access.membership-validity-type",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn membership_validity_refuses_encrypted_fields() {
    // At the authoring schema level, timestamps cannot declare encrypted: true, so
    // an encrypted non-timestamp field triggers both membership-validity-encrypted
    // and membership-validity-type. The model-level unit test in membership::tests
    // also exercises membership-validity-encrypted directly on an encrypted timestamp.
    let mut project = project();
    project["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "secret-until",
            "type": "string",
            "maximumLength": 64,
            "encrypted": true,
            "classification": "restricted"
        }));
    project.pointer_mut(DECLARATION).unwrap()["validity"] = json!({"until": "secret-until"});
    assert_refusal(
        &project,
        "breg.access.membership-validity-encrypted",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn membership_profiles_list_is_required_and_non_empty() {
    let mut missing = project();
    missing
        .pointer_mut(DECLARATION)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("profiles");
    let failure = compile(&missing).expect_err("missing membership.profiles must be refused");
    assert!(
        failure.diagnostics().iter().any(|d| {
            d.code == "breg.access.membership-profiles-required"
                && d.path == "recordTypes[id=membership].membership.profiles"
                && d.message.contains("profiles:")
        }),
        "expected breg.access.membership-profiles-required with fix hint: {failure:?}"
    );

    let mut empty = project();
    empty.pointer_mut(DECLARATION).unwrap()["profiles"] = json!([]);
    assert_refusal(
        &empty,
        "breg.access.membership-profiles-required",
        "recordTypes[id=membership].membership.profiles",
    );
}

#[test]
fn membership_profiles_refuses_duplicate_or_unknown_profiles() {
    let mut duplicate = project();
    duplicate.pointer_mut(DECLARATION).unwrap()["profiles"] = json!(["member", "member"]);
    let bytes = serde_json::to_vec_pretty(&duplicate).unwrap();
    let failure = parse_project_yaml(&bytes).expect_err("duplicate profile in membership.profiles");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|d| d.code == "config.duplicate-item"),
        "expected config.duplicate-item: {failure:?}"
    );

    let mut unknown = project();
    unknown.pointer_mut(DECLARATION).unwrap()["profiles"] = json!(["member", "ghost-profile"]);
    assert_refusal(
        &unknown,
        "breg.access-profile.unknown",
        "recordTypes[id=membership].membership.profiles[profile=ghost-profile]",
    );
}

#[test]
fn standalone_module_allows_forward_profile_reference_in_membership_profiles() {
    let module = json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "mandate-mod",
        "version": "1",
        "recordTypes": {
            "organization": {
                "primaryDataset": "org-ds",
                "route": "organizations",
                "mutationMode": "mutable",
                "fields": [{"id": "name", "type": "string", "maximumLength": 80, "classification": "internal"}]
            },
            "mandate": {
                "primaryDataset": "org-ds",
                "route": "mandates",
                "mutationMode": "mutable",
                "membership": {
                    "key": "organization",
                    "principal": "principal",
                    "active": "active",
                    "profiles": ["project-declared-profile"]
                },
                "fields": [
                    {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                    {"id": "principal", "type": "string", "maximumLength": 80, "required": true, "classification": "restricted"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
                ]
            }
        }
    });
    let parsed = registry_breg::contract::parse_module_yaml(&serde_json::to_vec(&module).unwrap())
        .expect("standalone module allows forward reference to project profile");
    let mandate = parsed
        .entities
        .iter()
        .find(|entity| entity.id == "mandate")
        .expect("mandate entity");
    assert!(mandate
        .membership
        .as_ref()
        .unwrap()
        .profiles
        .contains("project-declared-profile"));

    let digest = registry_breg::compiler::module_digest(&parsed);
    let mut with_profile = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "module-forward-profile-test",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://module-forward.example.test"
        },
        "datasets": {"org-ds": {"label": "Organisations"}},
        "modules": {"mandate-mod": {"version": "1", "digest": digest}},
        "accessProfiles": {
            "project-declared-profile": {
                "principalClaim": "sub",
                "actorKind": "human",
                "requiredScopes": ["org:read"],
                "permissions": {
                    "records": [{
                        "recordType": "organization",
                        "operations": ["get", "list"],
                        "rowBoundaries": [{"field": "id", "membership": "mandate"}],
                        "readableFields": ["name"]
                    }]
                }
            }
        }
    });
    let parsed_project =
        parse_project_yaml(&serde_json::to_vec(&with_profile).unwrap()).expect("project parses");
    registry_breg::compiler::compile_project(
        &parsed_project,
        std::slice::from_ref(&parsed),
        CompileProfile::Authoring,
    )
    .expect("compiling the module with a project declaring the profile succeeds");

    with_profile["accessProfiles"] = json!({});
    let parsed_without =
        parse_project_yaml(&serde_json::to_vec(&with_profile).unwrap()).expect("project parses");
    let failure = registry_breg::compiler::compile_project(
        &parsed_without,
        &[parsed],
        CompileProfile::Authoring,
    )
    .expect_err("compiling the module without declaring the profile must fail");
    assert!(
        failure.diagnostics().iter().any(|d| {
            d.code == "breg.access-profile.unknown"
                && d.path == "recordTypes[id=mandate].membership.profiles[profile=project-declared-profile]"
        }),
        "expected breg.access-profile.unknown for unresolved module forward profile: {failure:?}"
    );
}

#[test]
fn proposal_target_refuses_membership_source_that_does_not_list_the_profile() {
    let mut project = project();
    project["actions"] = json!({
        "propose-note": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "operator-erase"}
                }
            },
            "inputs": [
                {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                {"id": "title", "type": "string", "maximumLength": 80, "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "created",
                    "target": {"recordType": "facility"},
                    "operation": "create",
                    "set": {
                        "organization": {"fromInput": "organization"},
                        "label": {"fromInput": "title"}
                    }
                }]
            }
        }
    });
    project["accessProfiles"]["proposer"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["entry:propose"],
        "permissions": {
            "actions": [{
                "action": "propose-note",
                "operations": ["start"],
                "targets": [
                    {
                        "recordType": "organization",
                        "rowBoundaries": [{"field": "id", "membership": "membership"}]
                    },
                    {
                        "recordType": "facility",
                        "rowBoundaries": [{"field": "organization", "membership": "membership"}]
                    }
                ]
            }],
            "proposals": [{
                "action": "propose-note",
                "party": "owner",
                "operations": ["get", "list", "submit", "apply"],
                "targets": [
                    {
                        "recordType": "organization",
                        "rowBoundaries": [{"field": "id", "membership": "membership"}]
                    },
                    {
                        "recordType": "facility",
                        "rowBoundaries": [{"field": "organization", "membership": "membership"}]
                    }
                ]
            }]
        }
    });
    let failure = compile(&project)
        .expect_err("proposal target referencing a source that omits proposer must be refused");
    assert!(
        failure.diagnostics().iter().any(|d| {
            d.code == "breg.access.membership-profile-not-listed"
                && d.path.contains(
                    "accessProfiles[id=proposer].permissions.proposals[action=propose-note]",
                )
        }),
        "expected breg.access.membership-profile-not-listed on proposal target: {failure:?}"
    );
}

#[test]
fn a_reader_only_membership_source_does_not_admit_an_unlisted_editor_profile() {
    let mut project = project();
    project["accessProfiles"]["editor"] = json!({
        "principalClaim": "principal",
        "requiredScopes": ["records:write", "membership:use"],
        "permissions": {
            "records": [{
                "recordType": "facility",
                "rowBoundaries": [{"field": "organization", "membership": "membership"}],
                "operations": ["get", "patch"],
                "readableFields": ["label"],
                "writableFields": ["label"]
            }]
        }
    });
    assert_refusal(
        &project,
        "breg.access.membership-profile-not-listed",
        "recordTypes[id=facility].accessProfiles[id=editor].rowBoundaries[membership=membership:field=organization]",
    );
}

#[test]
fn unlisted_profile_on_action_or_proposal_target_is_refused() {
    let mut project = action_project();
    let child = &mut project["recordTypes"]["child"];
    child["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"active", "type":"boolean", "classification":"internal"}));
    let mut source = project["recordTypes"]["child"].clone();
    source["route"] = json!("grants");
    source["membership"] = json!({
        "key": "parent",
        "principal": "label",
        "active": "active",
        "profiles": ["other-profile"]
    });
    project["recordTypes"]["grant"] = source;
    project["accessProfiles"]["other-profile"] = json!({
        "principalClaim": "sub",
        "requiredScopes": ["records:read"],
        "permissions": {"records": []}
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"parent","membership":"grant"}]);
    assert_refusal(
        &project,
        "breg.access.membership-profile-not-listed",
        "accessProfiles[id=registrar].permissions.actions[action=register-child].targets[recordType=child].rowBoundaries[membership=grant:field=parent]",
    );
}

#[test]
fn explain_access_lists_membership_sources_profiles_and_appointing_actions() {
    let raw = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/organisation-stewardship/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let registry = compile(&raw).expect("stewardship example compiles");
    let explanation =
        serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
    let sources = explanation["membershipSources"]
        .as_array()
        .expect("membershipSources array");
    assert_eq!(sources.len(), 2);
    let membership = sources
        .iter()
        .find(|s| s["recordType"] == "membership")
        .expect("membership source");
    assert_eq!(membership["profiles"], json!(["member"]));
    assert_eq!(membership["appointingActions"], json!(["appoint-member"]));
    let stewardship = sources
        .iter()
        .find(|s| s["recordType"] == "stewardship")
        .expect("stewardship source");
    assert_eq!(stewardship["profiles"], json!(["organisation-steward"]));
    assert_eq!(stewardship["appointingActions"], json!(["name-steward"]));
}
