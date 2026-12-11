// SPDX-License-Identifier: Apache-2.0

#[path = "support/action_requirements.rs"]
mod action_requirements;
#[path = "support/membership_fixture.rs"]
mod membership_fixture;

use membership_fixture::{compile, source};
use serde_json::json;

#[test]
fn membership_boundaries_compile_for_distinct_registry_models() {
    for root in ["facility", "document"] {
        let registry = compile(&source(root))
            .expect("same membership primitive compiles for distinct registries");
        let profile = &registry.entities()[root].access_profiles["member"];
        assert_eq!(profile.membership_boundaries.len(), 1);
        assert_eq!(
            registry.entities()[root].membership_boundaries["member"].len(),
            1
        );
        let sql = registry
            .ddl()
            .statements
            .iter()
            .map(|statement| statement.sql.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(sql.contains(
            "LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog"
        ));
        assert!(!sql.contains("SECURITY DEFINER"));
        assert!(sql.contains("FORCE ROW LEVEL SECURITY"));
        let explained =
            serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
        assert!(explained.to_string().contains("membershipBoundaries"));
        assert!(explained.to_string().contains("membershipRecordType"));
        assert!(!explained.to_string().contains("membershipEntity"));
        let compiled =
            serde_json::to_value(&registry.entities()[root].membership_boundaries["member"][0])
                .unwrap();
        assert_eq!(compiled["membershipRecordType"], "membership");
        assert!(compiled.get("membershipEntity").is_none());
        assert!(!registry
            .findings()
            .iter()
            .any(|finding| finding.code == "breg.access.profile-unrestricted-collection"));
    }
}

#[test]
fn membership_reference_uses_one_positioned_spelling() {
    let source = source("facility");
    let bytes = serde_json::to_vec(&source).unwrap();
    let decoded = registry_breg::contract::read_project_yaml("registry.yaml", &bytes).unwrap();
    let wire = serde_json::to_value(&decoded.value).unwrap();
    assert_eq!(
        wire.pointer("/accessProfiles/member/permissions/records/0/rowBoundaries/0/membership"),
        Some(&json!("membership"))
    );
}

#[test]
fn membership_boundaries_is_refused_with_its_replacement_named() {
    let mut source = source("facility");
    source["accessProfiles"]["member"]["permissions"]["records"][0]["membershipBoundaries"] =
        json!([]);
    let report = registry_breg::contract::read_project_yaml(
        "registry.yaml",
        &serde_json::to_vec_pretty(&source).unwrap(),
    )
    .expect_err("removed member is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.removed-key")
        .unwrap();
    assert_eq!(
        diagnostic.path,
        "/accessProfiles/member/permissions/records/0/membershipBoundaries"
    );
    assert!(diagnostic
        .suggested_action
        .contains("membership: {key, principal, active, profiles}"));
    assert!(diagnostic
        .suggested_action
        .contains("rowBoundaries entry {field, membership}"));
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
}

#[test]
fn membership_boundaries_refuse_unenforced_authority_paths() {
    for (path, value, code) in [
        (
            "/accessProfiles/member/permissions/records/0/operations",
            json!(["get", "import"]),
            "breg.access.membership-import-unsupported",
        ),
        (
            "/accessProfiles/member/requiredScopes",
            json!(["records:read"]),
            "breg.access.requirements-scope-missing",
        ),
        (
            "/accessProfiles/member/permissions/records/0/rowBoundaries/0/field",
            json!("label"),
            "breg.access.membership-key-type",
        ),
        (
            "/recordTypes/membership/membership/principal",
            json!("active"),
            "breg.access.membership-principal-type",
        ),
        (
            "/recordTypes/membership/membership/active",
            json!("principal"),
            "breg.access.membership-active-type",
        ),
        (
            "/accessProfiles/member/permissions/records/0/recordType",
            json!("membership"),
            "breg.access.membership-source-recursive",
        ),
        (
            "/recordTypes/membership/accessRequirements",
            json!({"rowBoundaries":[{"field":"principal","claim":"principal","operator":"equals"}]}),
            "breg.access.membership-source-row-requirement",
        ),
    ] {
        let mut value_source = source("facility");
        // Some optional fields are absent from the baseline document.
        let (parent, name) = path.rsplit_once('/').unwrap();
        value_source.pointer_mut(parent).unwrap()[name] = value;
        let failure = compile(&value_source)
            .expect_err("unsupported membership authority must fail at compilation");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "wanted {code}: {failure:?}"
        );
    }
    let mut value = source("facility");
    value["recordTypes"]["organization"]["readPaths"] =
        json!([{"id":"facilities","through":"membership","to":"facility","route":"facilities"}]);
    value["accessProfiles"]["steward"]["permissions"]["records"][0]["readPaths"] =
        json!([{"path":"facilities","readableFields":["label"]}]);
    let failure =
        compile(&value).expect_err("read paths cannot ignore protected target membership");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.access.membership-read-path-target"));

    let mut action = action_requirements::project();
    action["accessProfiles"]["registrar"]["permissions"]["actions"][0]["membershipBoundaries"] =
        source("facility")["accessProfiles"]["member"]["permissions"]["records"][0]
            ["rowBoundaries"]
            .clone();
    let failure = registry_breg::parse_project_yaml(&serde_json::to_vec(&action).unwrap())
        .expect_err("an action grant must not silently ignore entity membership rules");
    let refusals: Vec<_> = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect();
    assert_eq!(
        refusals,
        [(
            "config.unknown-key",
            "project.accessProfiles.registrar.permissions.actions[0].membershipBoundaries"
        )]
    );
}

#[test]
fn module_membership_boundaries_is_refused_with_its_replacement_named() {
    for collection in ["recordTypes", "extendRecordTypes"] {
        let module = json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1",
            "kind":"BRegModule","id":"membership-core","version":"1",
            collection: {"facility":{"accessProfiles":{"member":{"membershipBoundaries":[]}}}}
        });
        let bytes = serde_json::to_vec_pretty(&module).unwrap();
        let report = registry_breg::contract::read_module_yaml("module.yaml", &bytes).unwrap_err();
        let code = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.removed-key")
            .unwrap();
        assert_eq!(
            code.path,
            format!("/{collection}/facility/accessProfiles/member/membershipBoundaries")
        );
        assert!(code
            .suggested_action
            .contains("membership: {key, principal, active, profiles}"));
        assert!(code
            .suggested_action
            .contains("rowBoundaries entry {field, membership}"));
    }
}

#[test]
fn a_project_record_profile_refuses_membership_boundaries_with_its_replacement_named() {
    let mut source = source("facility");
    source["recordTypes"]["facility"]["accessProfiles"] =
        json!({"member":{"membershipBoundaries":[]}});
    let report = registry_breg::contract::read_project_yaml(
        "registry.yaml",
        &serde_json::to_vec_pretty(&source).unwrap(),
    )
    .unwrap_err();
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.removed-key")
        .unwrap();
    assert_eq!(
        diagnostic.path,
        "/recordTypes/facility/accessProfiles/member/membershipBoundaries"
    );
    assert!(diagnostic
        .suggested_action
        .contains("membership: {key, principal, active, profiles}"));
    assert!(diagnostic
        .suggested_action
        .contains("rowBoundaries entry {field, membership}"));
}

#[test]
fn an_extension_cannot_declare_membership() {
    let module = json!({
        "apiVersion":"id.registrystack.org/formats/breg/module/v1",
        "kind":"BRegModule","id":"membership-core","version":"1",
        "extendRecordTypes":{"facility":{"membership":{"key":"organization","principal":"principal","active":"active","profiles":["member"]}}}
    });
    let report = registry_breg::contract::read_module_yaml(
        "module.yaml",
        &serde_json::to_vec_pretty(&module).unwrap(),
    )
    .unwrap_err();
    assert!(report.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.unknown-key"
            && diagnostic.path == "/extendRecordTypes/facility/membership"
    }));
}
