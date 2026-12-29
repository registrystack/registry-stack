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
    assert!(
        serialized["accessProfiles"]["member"]["permissions"]["records"][0]
            .get("actingFor")
            .is_none()
    );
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

fn service_profile(profile: &mut Value) {
    profile["actorKind"] = json!("service");
    profile["requesterClients"] = json!(["coordinator-permits"]);
    profile["principalClaim"] = json!("sub");
}

fn acting_for_record() -> Value {
    let mut project = project();
    project["accessProfiles"]["steward"]["principalClaim"] = json!("sub");
    let member = &mut project["accessProfiles"]["member"];
    service_profile(member);
    member["permissions"]["records"][0]["actingFor"] = json!({"sourceLabel":"permits-procedure"});
    project
}

fn assert_acting_for_refusal(project: &Value, code: &str) {
    let failure = compile(project).expect_err("the compiler must refuse this actingFor grant");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(
                |diagnostic| diagnostic.severity == DiagnosticSeverity::Error
                    && diagnostic.code == code
            ),
        "wanted {code}: {failure:?}"
    );
}

#[test]
fn acting_for_grant_preserves_the_label_after_expansion_and_changes_the_revision() {
    let mut project = acting_for_record();
    project["rowBoundarySets"] = json!({"by-organization": project.pointer(ROWS).unwrap()});
    *project.pointer_mut(ROWS).unwrap() = json!({"rowBoundarySet":"by-organization"});
    let source = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap()).unwrap();
    let serialized = serde_json::to_value(&source).unwrap();
    let grant = &serialized["accessProfiles"]["member"]["permissions"]["records"][0];
    assert_eq!(grant["actingFor"]["sourceLabel"], "permits-procedure");
    assert_eq!(
        grant["rowBoundaries"],
        project["rowBoundarySets"]["by-organization"]
    );

    let registry = compile_project(&source, &[], CompileProfile::Authoring).unwrap();
    let facility = &registry.entities()["facility"];
    let profile = serde_json::to_value(&facility.access_profiles["member"]).unwrap();
    assert_eq!(profile["actingFor"], grant["actingFor"]);
    assert_eq!(
        facility.membership_boundaries["member"][0].membership_entity,
        "membership"
    );
    project["accessProfiles"]["member"]["permissions"]["records"][0]["actingFor"]["sourceLabel"] =
        json!("renewals-procedure");
    assert_ne!(registry.revision(), compile(&project).unwrap().revision());
}

#[test]
fn acting_for_grant_stays_out_of_the_odrl_export() {
    let registry = compile(&acting_for_record()).unwrap();
    let export = registry_breg::odrl_export::export_odrl(&registry, Some("member")).unwrap();
    let grants = export.coverage["grants"].as_array().unwrap();
    assert!(grants.iter().any(|grant| grant["operation"] == "get"));
    for grant in grants
        .iter()
        .filter(|grant| matches!(grant["operation"].as_str(), Some("get" | "list")))
    {
        assert_eq!(grant["status"], "omitted");
        assert!(grant["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("membership-boundaries")));
    }
}

#[test]
fn acting_for_grant_requires_an_explicit_service_actor() {
    for kind in [None, Some("human"), Some("agent")] {
        let mut project = acting_for_record();
        let member = &mut project["accessProfiles"]["member"];
        if let Some(kind) = kind {
            member["actorKind"] = json!(kind);
        } else {
            member.as_object_mut().unwrap().remove("actorKind");
        }
        assert_acting_for_refusal(&project, "breg.access-profile.acting-for-not-service");
    }
}

#[test]
fn acting_for_grant_requires_named_clients() {
    let mut project = acting_for_record();
    project["accessProfiles"]["member"]
        .as_object_mut()
        .unwrap()
        .remove("requesterClients");
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-clients-required");
}

#[test]
fn acting_for_grant_requires_membership_even_with_a_claim_boundary() {
    let mut project = acting_for_record();
    *project.pointer_mut(ROWS).unwrap() =
        json!([{"field":"label","claim":"facility-label","operator":"equals"}]);
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
}

#[test]
fn acting_for_grant_refuses_an_unbounded_sibling_on_the_same_profile() {
    let mut project = acting_for_record();
    project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"recordType":"organization","operations":["get"],"readableFields":["name"],
               "actingFor":{"sourceLabel":"permits-procedure"},"rowBoundaries":"unrestricted"}),
        );
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
}

#[test]
fn acting_for_grant_refuses_a_sibling_without_targets() {
    let mut project = acting_for_record();
    project["accessProfiles"]["member"]["permissions"]["mandateChecks"] = json!(["membership"]);
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
}

#[test]
fn acting_for_grant_over_a_non_sub_source_is_refused_at_compile() {
    let mut project = acting_for_record();
    project.pointer_mut(DECLARATION).unwrap()["profiles"] = json!(["member", "steward"]);
    project["accessProfiles"]["steward"]["principalClaim"] = json!("principal");
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-principal-claim");
}

#[test]
fn acting_for_grant_whose_profile_the_source_does_not_list_is_refused_at_compile() {
    let mut project = acting_for_record();
    project.pointer_mut(DECLARATION).unwrap()["profiles"] = json!(["steward"]);
    assert_refusal(&project, "breg.access.membership-profile-not-listed",
        "recordTypes[id=facility].accessProfiles[id=member].rowBoundaries[membership=membership:field=organization]");
}

#[test]
fn acting_for_grant_requires_one_key_record_type_across_sources() {
    let mut project = acting_for_record();
    let mut second = project["recordTypes"]["membership"].clone();
    second["route"] = json!("appointments");
    project["recordTypes"]["appointment"] = second;
    project
        .pointer_mut(ROWS)
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!({"field":"organization","membership":"appointment"}));
    compile(&project).expect("two sources keying organization are usable");
    project["recordTypes"]["appointment"]["fields"][0]["target"] = json!("facility");
    project.pointer_mut(ROWS).unwrap()[1]["field"] = json!("id");
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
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
            "expected a claim, fixed-value, membership, or within row boundary (line {}, column {}); \
             next: Write exactly one of claim, value, membership, or within+fields+membership. Use operator: equals for a fixed value.",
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
    member["permissions"]["records"][0]["revisionAccess"] = json!(false);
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

fn acting_for_action() -> Value {
    let mut project = action_project();
    project["recordTypes"]["child"]["hooks"][0]["handler"] =
        json!({"type":"url","destinationId":"record-events"});
    let profile = &mut project["accessProfiles"]["registrar"];
    service_profile(profile);
    let grant = &mut profile["permissions"]["actions"][0];
    grant["actingFor"] = json!({"sourceLabel":"permits-procedure"});
    grant["targets"][0]["rowBoundaries"] = json!([{"field":"id","membership":"membership"}]);
    grant["targets"][1]["rowBoundaries"] = json!([{"field":"parent","membership":"membership"}]);
    project
}

#[test]
fn acting_for_grant_on_an_immediate_action_preserves_the_label() {
    let mut project = acting_for_action();
    let registry = compile_production(&project).unwrap();
    let grant = &registry.actions().actions[0].permissions[0];
    let serialized = serde_json::to_value(grant).unwrap();
    assert_eq!(serialized["actingFor"]["sourceLabel"], "permits-procedure");
    assert!(!grant.targets.is_empty());
    assert!(grant
        .targets
        .iter()
        .all(|target| target.membership_boundaries.len() == 1));
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["actingFor"]
        ["sourceLabel"] = json!("renewals-procedure");
    assert_ne!(
        registry.revision(),
        compile_production(&project).unwrap().revision()
    );
}

#[test]
fn acting_for_grant_refuses_one_unbounded_action_target() {
    let mut project = acting_for_action();
    project["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!("unrestricted");
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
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

fn proposal_project() -> Value {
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
    project
}

fn acting_for_proposal() -> Value {
    let mut project = proposal_project();
    let profile = &mut project["accessProfiles"]["clerk"];
    service_profile(profile);
    let permissions = &mut profile["permissions"];
    permissions.as_object_mut().unwrap().remove("records");
    for kind in ["actions", "proposals"] {
        let grant = &mut permissions[kind][0];
        grant["actingFor"] = json!({"sourceLabel":"permits-procedure"});
        grant["targets"][0]["rowBoundaries"] = json!({"rowBoundarySet":"by-organization"});
    }
    project["rowBoundarySets"] =
        json!({"by-organization":[{"field":"organization","membership":"membership"}]});
    project
}

fn stating_profile_project() -> Value {
    let mut project = acting_for_proposal();
    project["actions"]["rename"] = project["actions"]["correct-name"].clone();
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    permissions["records"] = json!([
        {"recordType":"target","operations":["get"],"readableFields":["name"],
         "rowBoundaries":{"rowBoundarySet":"by-organization"},"actingFor":{"sourceLabel":"directory"}},
        {"recordType":"organization","operations":["get"],"readableFields":["name"],
         "rowBoundaries":[{"field":"id","membership":"membership"}],"actingFor":{"sourceLabel":"directory"}}
    ]);
    for kind in ["actions", "proposals"] {
        let grants = permissions[kind].as_array_mut().unwrap();
        let mut sibling = grants[0].clone();
        sibling["action"] = json!("rename");
        grants.push(sibling);
    }
    permissions["proposals"][0]["actingFor"]["sourceLabel"] = json!("renewals-procedure");
    project
}

const MISSING_ACTING_FOR: &str = "this grant has no actingFor. On a profile that accepts a stated actor every Record, Action and Proposal grant carries actingFor. Add it, or move the grant to a separate profile";

fn assert_stating_profile_refusal(failure: CompileFailure, path: &str, message: &str) {
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|d| d.code == "breg.access-profile.acting-for-unbounded" && d.path == path)
        .unwrap_or_else(|| panic!("expected acting-for-unbounded at {path}: {failure:?}"));
    assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
    assert_eq!(diagnostic.message, message);
}

#[test]
fn a_stating_profile_with_a_grant_without_acting_for_is_refused_at_compile() {
    for (kind, selector) in [
        ("records", "recordType=target"),
        ("actions", "action=correct-name"),
        ("proposals", "action=correct-name"),
    ] {
        let path = format!("project.accessProfiles[id=clerk].permissions.{kind}[{selector}]");
        let mut project = stating_profile_project();
        let grants = &project["accessProfiles"]["clerk"]["permissions"][kind];
        let mut unmarked = grants[0].clone();
        unmarked.as_object_mut().unwrap().remove("actingFor");
        let marked = &grants[1];
        for entries in [
            json!([unmarked, marked]),
            json!([marked, unmarked]),
            // Only the other kinds of grant carry a marker.
            json!([unmarked]),
        ] {
            project["accessProfiles"]["clerk"]["permissions"][kind] = entries;
            assert_stating_profile_refusal(
                compile(&project).unwrap_err(),
                &path,
                MISSING_ACTING_FOR,
            );
        }
    }
}

#[test]
fn stating_profile_diagnostics_do_not_render_malformed_grant_references() {
    let mut project = stating_profile_project();
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    for (kind, key) in [
        ("records", "recordType"),
        ("actions", "action"),
        ("proposals", "action"),
    ] {
        let grant = &mut permissions[kind][0];
        grant.as_object_mut().unwrap().remove("actingFor");
        grant[key] = json!("CANARY SECRET VALUE");
    }
    permissions["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    let failure = compile(&project).unwrap_err();
    assert!(!format!("{failure:?}").contains("CANARY SECRET VALUE"));
}

#[test]
fn a_module_cannot_add_an_unmarked_record_grant_to_a_stating_profile() {
    let mut project = acting_for_record();
    project["modules"] = json!({"directory": {"version": "1"}});
    let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
    let module = registry_breg::contract::parse_module_yaml(
        br#"{
            "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
            "id":"directory","version":"1",
            "extendRecordTypes":{"organization":{"accessProfiles":{"member":{
                "principalClaim":"sub","requiredScopes":["records:read","membership:use"],
                "operations":["get"],"readableFields":["name"],
                "rowBoundaries":[{"field":"id","membership":"membership"}]
            }}}}
        }"#,
    )
    .unwrap();
    assert_stating_profile_refusal(
        compile_project(&source, &[module], CompileProfile::Authoring).unwrap_err(),
        "project.accessProfiles[id=member].permissions.records[recordType=organization]",
        MISSING_ACTING_FOR,
    );
}

#[test]
fn a_proposal_grant_not_bound_to_the_owner_on_a_stating_profile_is_refused_at_compile() {
    for party in [None, Some("subject")] {
        let mut project = acting_for_proposal();
        project["actions"]["correct-name"]["execution"]["proposal"]["subject"] =
            json!({"input":"value"});
        let grant = &mut project["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
        grant["operations"] = json!(["get"]);
        grant.as_object_mut().unwrap().remove("writableAttachments");
        if let Some(party) = party {
            grant["party"] = json!(party);
        } else {
            grant.as_object_mut().unwrap().remove("party");
        }
        assert_stating_profile_refusal(
            compile(&project).unwrap_err(),
            "project.accessProfiles[id=clerk].permissions.proposals[action=correct-name].party",
            "bind this Proposal grant to party: owner. Under a stated actor a grant bound to no party, or to the subject, cannot keep one actor's Proposal from another",
        );
    }
}

/// A clerk whose Start grant takes `Registry-Acting-For` and whose owner
/// Proposal grant on the same Action has no membership boundary.
fn party_start_with_unbounded_owner_entry() -> Value {
    let mut project = proposal_project();
    project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"][0]
        ["rowBoundaries"] = json!([{"field":"organization","membership":"membership"}]);
    project
}

const OWNER_ENTRY_PATH: &str =
    "project.accessProfiles[id=clerk].permissions.proposals[action=correct-name].targets";

#[test]
fn a_party_start_whose_owner_entry_cannot_use_the_party_is_refused_at_compile() {
    let project = party_start_with_unbounded_owner_entry();
    let failure = compile(&project).expect_err("the owner could not reach a party Proposal");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|d| d.code == "breg.access.proposal-owner-party-unusable")
        .unwrap_or_else(|| panic!("expected proposal-owner-party-unusable: {failure:?}"));
    assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
    assert_eq!(diagnostic.path, OWNER_ENTRY_PATH);
    assert!(
        diagnostic.message.contains("same membership"),
        "{diagnostic:?}"
    );
}

#[test]
fn a_party_start_compiles_when_the_owner_entry_uses_the_same_boundary_or_is_elsewhere() {
    let mut bounded = party_start_with_unbounded_owner_entry();
    bounded["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"][0]
        ["rowBoundaries"] = json!([{"field":"organization","membership":"membership"}]);
    compile(&bounded).expect("a matching owner entry compiles");

    // The contract cannot show an owner entry on another profile; Start
    // decides that case at runtime.
    let mut elsewhere = party_start_with_unbounded_owner_entry();
    elsewhere["accessProfiles"]["clerk"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    compile(&elsewhere).expect("a grant bound to no party is not the owner's entry");
}

#[test]
fn grants_of_one_stating_profile_may_name_different_source_labels() {
    let registry = compile_production(&stating_profile_project()).unwrap();
    let record = &registry.entities()["target"].access_profiles["clerk"];
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-name")
        .unwrap();
    let registry_breg::model::CompiledActionExecution::Proposal { proposal } = &action.execution
    else {
        panic!("expected a Proposal");
    };
    let start = &action.permissions[0];
    let lifecycle = &proposal.permissions[0];
    for (marker, label) in [
        (&record.acting_for, "directory"),
        (&start.acting_for, "permits-procedure"),
        (&lifecycle.acting_for, "renewals-procedure"),
    ] {
        assert_eq!(marker.as_ref().unwrap().source_label, label);
    }
    assert_eq!(
        lifecycle.party,
        Some(registry_breg::model::ProposalParty::Owner)
    );
}

#[test]
fn acting_for_source_label_rejects_blank_and_overlong_values_on_each_grant_kind() {
    let overlong_ascii = "a".repeat(257);
    let overlong_multibyte = format!("{}a", "é".repeat(128));
    assert_eq!(overlong_ascii.len(), 257);
    assert_eq!(overlong_multibyte.len(), 257);
    assert_eq!(overlong_multibyte.chars().count(), 129);

    let cases = [
        ("empty", ""),
        ("spaces", "   "),
        ("257 ascii bytes", overlong_ascii.as_str()),
        ("257 multibyte bytes", overlong_multibyte.as_str()),
    ];
    for (kind, selector) in [
        ("records", "recordType=target"),
        ("actions", "action=correct-name"),
        ("proposals", "action=correct-name"),
    ] {
        let expected_path = format!(
            "project.accessProfiles[id=clerk].permissions.{kind}[{selector}].actingFor.sourceLabel"
        );
        for (case_name, label) in cases {
            let mut project = stating_profile_project();
            project["accessProfiles"]["clerk"]["permissions"][kind][0]["actingFor"]
                ["sourceLabel"] = json!(label);
            let failure =
                compile(&project).expect_err(&format!("expected refusal for {kind} ({case_name})"));
            let diagnostic = failure
                .diagnostics()
                .iter()
                .find(|d| {
                    d.code == "breg.acting-for.source-label-invalid" && d.path == expected_path
                })
                .unwrap_or_else(|| {
                    panic!(
                        "expected breg.acting-for.source-label-invalid at {expected_path} for {kind} ({case_name}): {failure:?}"
                    )
                });
            assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
            assert_eq!(
                diagnostic.message,
                "a statement source label must be nonblank and at most 256 UTF-8 bytes"
            );
        }
    }
}

#[test]
fn acting_for_source_label_accepts_256_utf8_bytes_and_preserves_authored_text() {
    let max_ascii = "a".repeat(256);
    let max_multibyte = "é".repeat(128);
    assert_eq!(max_ascii.len(), 256);
    assert_eq!(max_multibyte.len(), 256);
    assert_eq!(max_multibyte.chars().count(), 128);

    for (case_name, label) in [
        ("256 ascii bytes", max_ascii.as_str()),
        ("256 multibyte bytes", max_multibyte.as_str()),
        ("exact authored newline", " permits\nprocedure "),
    ] {
        let mut project = stating_profile_project();
        for kind in ["records", "actions", "proposals"] {
            project["accessProfiles"]["clerk"]["permissions"][kind][0]["actingFor"]
                ["sourceLabel"] = json!(label);
        }
        let registry = compile_production(&project)
            .unwrap_or_else(|failure| panic!("expected {case_name} to compile: {failure:?}"));
        let record = &registry.entities()["target"].access_profiles["clerk"];
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "correct-name")
            .unwrap();
        let registry_breg::model::CompiledActionExecution::Proposal { proposal } =
            &action.execution
        else {
            panic!("expected a Proposal");
        };
        let start = &action.permissions[0];
        let lifecycle = &proposal.permissions[0];
        for marker in [&record.acting_for, &start.acting_for, &lifecycle.acting_for] {
            assert_eq!(
                marker.as_ref().unwrap().source_label,
                label,
                "exact authored value must be preserved for {case_name}"
            );
        }
    }
}

#[test]
fn acting_for_source_label_refuses_forbidden_display_character_at_decode() {
    for kind in ["records", "actions", "proposals"] {
        let mut project = stating_profile_project();
        project["accessProfiles"]["clerk"]["permissions"][kind][0]["actingFor"]["sourceLabel"] =
            json!("permits\u{202e}procedure");
        let failure = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap())
            .expect_err("forbidden display character must be refused at decode");
        let expected_path =
            format!("project.accessProfiles.clerk.permissions.{kind}[0].actingFor.sourceLabel");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|d| d.code == "config.invalid-value" && d.path == expected_path)
            .unwrap_or_else(|| {
                panic!("expected config.invalid-value at {expected_path} for {kind}: {failure:?}")
            });
        assert_eq!(diagnostic.severity, DiagnosticSeverity::Error);
    }
}

#[cfg(feature = "schema")]
#[test]
fn acting_for_source_label_schema_uses_display_text() {
    let documents = registry_breg::schema::documents().unwrap();
    let schema: Value =
        serde_json::from_str(&documents[registry_breg::schema::REGISTRY_PROJECT_SCHEMA_FILE])
            .unwrap();
    assert_eq!(
        schema["$defs"]["ActingForSource"]["properties"]["sourceLabel"]["$ref"],
        "#/$defs/DisplayText"
    );
}

#[cfg(feature = "schema")]
#[test]
fn authoring_schema_validates_acting_for_grants_and_mandate_checks() {
    let documents = registry_breg::schema::documents().expect("authoring schemas generate");
    let schema: Value =
        serde_json::from_str(&documents[registry_breg::schema::REGISTRY_PROJECT_SCHEMA_FILE])
            .expect("the project schema is JSON");
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .expect("the project schema compiles as 2020-12");

    let mut valid = stating_profile_project();
    assert!(
        validator.is_valid(&valid),
        "stating_profile_project() Record, Action, and Proposal actingFor grants must validate"
    );

    valid["accessProfiles"]["checker"] = json!({
        "actorKind": "service",
        "principalClaim": "sub",
        "requiredScopes": ["mandate:check"],
        "permissions": {"mandateChecks": ["membership"]}
    });
    assert!(
        validator.is_valid(&valid),
        "mandateChecks list of LocalId values must validate"
    );

    for kind in ["records", "actions", "proposals"] {
        for (case_name, malformed) in [
            ("missing sourceLabel", json!({})),
            (
                "unknown key",
                json!({"sourceLabel": "permits-procedure", "extra": true}),
            ),
            ("non-string sourceLabel", json!({"sourceLabel": 1})),
            ("null actingFor", json!(null)),
            ("non-object actingFor", json!("permits-procedure")),
            (
                "forbidden display character",
                json!({"sourceLabel": "permits\u{202e}procedure"}),
            ),
        ] {
            let mut invalid = stating_profile_project();
            invalid["accessProfiles"]["clerk"]["permissions"][kind][0]["actingFor"] = malformed;
            assert!(
                !validator.is_valid(&invalid),
                "expected {kind} grant to fail schema for {case_name}"
            );
        }
    }

    for (case_name, malformed) in [
        ("non-array", json!("membership")),
        ("null", json!(null)),
        ("non-LocalId", json!(["NotLocalId"])),
        ("duplicate", json!(["membership", "membership"])),
        ("non-string item", json!([1])),
    ] {
        let mut invalid = valid.clone();
        invalid["accessProfiles"]["checker"]["permissions"]["mandateChecks"] = malformed;
        assert!(
            !validator.is_valid(&invalid),
            "expected mandateChecks to fail schema for {case_name}"
        );
    }
}

#[test]
fn an_unmarked_service_profile_can_still_hold_a_proposal_grant_without_a_party() {
    let mut project = stating_profile_project();
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    for kind in ["records", "actions", "proposals"] {
        for grant in permissions[kind].as_array_mut().unwrap() {
            grant.as_object_mut().unwrap().remove("actingFor");
        }
    }
    permissions["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    compile_production(&project)
        .expect("an ordinary service need not bind the Proposal to its owner");
}

#[test]
fn acting_for_grants_on_proposal_start_and_lifecycle_preserve_the_label() {
    let project = acting_for_proposal();
    let registry = compile_production(&project).unwrap();
    let action = &registry.actions().actions[0];
    let registry_breg::model::CompiledActionExecution::Proposal { proposal } = &action.execution
    else {
        panic!("expected a Proposal");
    };
    for (kind, grant) in [
        (
            "actions",
            serde_json::to_value(&action.permissions[0]).unwrap(),
        ),
        (
            "proposals",
            serde_json::to_value(&proposal.permissions[0]).unwrap(),
        ),
    ] {
        assert_eq!(grant["actingFor"]["sourceLabel"], "permits-procedure");
        assert_eq!(
            grant["targets"][0]["membershipBoundaries"][0]["membershipRecordType"],
            "membership"
        );
        let mut changed = project.clone();
        changed["accessProfiles"]["clerk"]["permissions"][kind][0]["actingFor"]["sourceLabel"] =
            json!("renewals-procedure");
        assert_ne!(
            registry.revision(),
            compile_production(&changed).unwrap().revision()
        );
    }
}

#[test]
fn acting_for_grant_refuses_actions_and_proposals_without_targets() {
    for kind in ["actions", "proposals"] {
        let mut project = acting_for_proposal();
        project["accessProfiles"]["clerk"]["permissions"][kind][0]
            .as_object_mut()
            .unwrap()
            .remove("targets");
        assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
    }
}

#[test]
fn acting_for_grant_refuses_an_unbounded_proposal_target() {
    let mut project = acting_for_proposal();
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"][0]
        ["rowBoundaries"] = json!("unrestricted");
    assert_acting_for_refusal(&project, "breg.access-profile.acting-for-unbounded");
}

#[test]
fn production_admits_membership_on_proposal_start_and_lifecycle_targets() {
    let mut project = proposal_project();
    for permission in ["actions", "proposals"] {
        let mut candidate = project.clone();
        // A Start grant that takes a party needs an owner entry that can use it.
        let bounded: &[&str] = if permission == "actions" {
            &["actions", "proposals"]
        } else {
            &["proposals"]
        };
        for kind in bounded {
            candidate["accessProfiles"]["clerk"]["permissions"][kind][0]["targets"][0]
                ["rowBoundaries"] = json!([{"field":"organization","membership":"membership"}]);
        }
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

fn membership_patch_project(mode: &str, rows: &Value) -> Value {
    let mut project = project_with_validity(json!({"from":"valid-from","until":"valid-until"}));
    let source = &mut project["recordTypes"]["membership"];
    source.as_object_mut().unwrap().remove("accessRequirements");
    let mut stewardship = source.clone();
    stewardship["route"] = json!("stewardships");
    project["recordTypes"]["stewardship"] = stewardship;

    let member = &mut project["accessProfiles"]["member"];
    member["principalClaim"] = json!("sub");
    member["requiredScopes"] = json!("unrestricted");
    member["requesterClients"] = json!(["bounded-client"]);
    let targets = json!([{"recordType":"membership","rowBoundaries":rows}]);
    let mut execution = json!({"mode":mode});
    if mode == "proposal" {
        execution["proposal"] = json!({
            "review":{"type":"none"}, "application":{"mode":"manual"},
            "retention":{"mode":"operator-erase"}
        });
        member["permissions"]["actions"] = json!([{
            "action":"change-membership","operations":["start"],"targets":targets
        }]);
        member["permissions"]["proposals"] = json!([{
            "action":"change-membership","operations":["get","submit","apply"],
            "party":"owner","targets":targets
        }]);
    } else {
        member["permissions"]["actions"] = json!([{
            "action":"change-membership","operations":["invoke"],"results":["membership"],
            "targets":targets
        }]);
    }
    project["actions"] = json!({"change-membership":{
        "execution":execution,
        "inputs":[{"id":"membership","type":"reference","target":"membership",
                   "required":true,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
            "id":"membership","target":{"fromInput":"membership"},"operation":"patch",
            "set":{"active":{"value":false}}
        }]}
    }});
    project
}

const PATCH_TARGET: &str = "accessProfiles[id=member].permissions.actions[action=change-membership].targets[recordType=membership]";
const PROPOSAL_TARGET: &str = "accessProfiles[id=member].permissions.proposals[action=change-membership].targets[recordType=membership]";
const SCOPELESS_WRITE: &str = "breg.access.scopeless-membership-source-write";

fn patch_errors(project: &Value) -> Vec<String> {
    match compile_production(project) {
        Ok(_) => Vec::new(),
        Err(failure) => failure
            .diagnostics()
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .map(|d| format!("{} at {}", d.code, d.path))
            .collect(),
    }
}

fn target_errors(mode: &str, code: &str) -> Vec<String> {
    let mut errors = vec![format!("{code} at {PATCH_TARGET}.rowBoundaries")];
    if mode == "proposal" {
        errors.push(format!("{code} at {PROPOSAL_TARGET}.rowBoundaries"));
    }
    errors
}

#[test]
fn a_scopeless_profile_may_run_a_revoke_only_action() {
    let mut failures = Vec::new();
    for mode in ["immediate", "proposal"] {
        let stewardship = json!([{"field":"organization","membership":"stewardship"}]);
        for rows in [
            json!([{"field":"principal","claim":"sub","operator":"equals"}]),
            stewardship.clone(),
        ] {
            let mut project = membership_patch_project(mode, &rows);
            let errors = patch_errors(&project);
            if !errors.is_empty() {
                failures.push((mode, rows, errors));
            }
            project["accessProfiles"]["member"]["requiredScopes"] = json!(["membership:manage"]);
            compile_production(&project).expect("a scoped profile may revoke membership");
        }
        // A stewardship boundary alone cannot authorize reactivation without scopes.
        let mut project = membership_patch_project(mode, &stewardship);
        project["actions"]["change-membership"]["plan"]["effects"][0]["set"]["active"]["value"] =
            json!(true);
        assert_eq!(patch_errors(&project), target_errors(mode, SCOPELESS_WRITE));
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn a_scopeless_revoke_only_target_left_unrestricted_is_refused() {
    for rows in [
        json!("unrestricted"),
        json!([{"field":"principal","claim":"team","operator":"equals"}]),
    ] {
        for mode in ["immediate", "proposal"] {
            let mut project = membership_patch_project(mode, &rows);
            let expected = target_errors(mode, SCOPELESS_WRITE);
            assert_eq!(patch_errors(&project), expected, "{mode} {rows}");
            project["accessProfiles"]["member"]
                .as_object_mut()
                .unwrap()
                .remove("requesterClients");
            let mut open = target_errors(mode, "breg.access.open-write-without-principal-boundary");
            open.extend(expected);
            assert_eq!(patch_errors(&project), open, "open {mode} {rows}");
        }
    }
}

#[test]
fn a_plan_clearing_a_validity_field_grants_authority() {
    // The member reads facilities through this source and writes it through a
    // claim on the row. Both source-write checks must see the cleared field.
    let rows = json!([{"field":"principal","claim":"sub","operator":"equals"}]);
    let mut failures = Vec::new();
    for field in ["valid-until", "valid-from"] {
        let mut project = membership_patch_project("immediate", &rows);
        let effect = &mut project["actions"]["change-membership"]["plan"]["effects"][0];
        effect.as_object_mut().unwrap().remove("set");
        effect["clear"] = json!([field]);
        for scopes in [json!(["membership:manage"]), json!("unrestricted")] {
            project["accessProfiles"]["member"]["requiredScopes"] = scopes.clone();
            let mut expected = vec![
                format!("breg.access.membership-source-key-write at {PATCH_TARGET}"),
                format!("breg.access.membership-source-write at {PATCH_TARGET}"),
            ];
            if scopes == "unrestricted" {
                expected.extend(target_errors("immediate", SCOPELESS_WRITE));
            }
            let actual = patch_errors(&project);
            if actual != expected {
                failures.push((field, scopes, actual, expected));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "field, scopes, actual, expected: {failures:#?}"
    );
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
