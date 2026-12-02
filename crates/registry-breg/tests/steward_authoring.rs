// SPDX-License-Identifier: Apache-2.0

//! Authoring rules for an organisation steward: a person who may manage the
//! members of the organisations a live stewardship record names, and nothing
//! else. The steward reads their organisation by its own identifier, reads and
//! changes its members through two bounded Actions, and can never write a
//! stewardship.

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::{parse_project_yaml, CompiledRegistry};
use serde_json::{json, Value};

const PROJECT: &[u8] =
    include_bytes!("../../../products/breg/fixtures/organization-membership-access/registry.yaml");
const STEWARD: &str = "organisation-steward";

fn compile(project: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let source = parse_project_yaml(&serde_json::to_vec_pretty(project).unwrap())?;
    compile_project(&source, &[], CompileProfile::Authoring)
}

fn compile_production(project: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let mut project = project.clone();
    project["package"] = json!({"sourceRevision":"steward-authoring-test"});
    let source = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap())?;
    compile_project(&source, &[], CompileProfile::Production)
}

fn assert_compiles(project: &Value) {
    if let Err(failure) = compile(project) {
        panic!(
            "the steward project must compile: {:?}",
            failure.diagnostics()
        );
    }
}

fn assert_refused(project: &Value, code: &str) {
    let failure = compile(project).expect_err("the project must be refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code),
        "wanted {code}: {:?}",
        failure.diagnostics()
    );
}

/// The membership fixture with a separate `stewardship` source: a leaf that
/// only a registrar writes, keyed like `membership` by organisation.
fn base() -> Value {
    let mut project: Value = serde_json::from_slice(PROJECT).unwrap();
    // One live appointment per person and organisation. Removal deactivates
    // the row, so re-appointing creates a new one.
    project["recordTypes"]["membership"]["constraints"] = json!([{
        "type":"unique","fields":["organization","principal"],
        "when":[{"type":"field-equals","field":"active","value":true},{"type":"active-lifecycle"}]
    }]);
    let mut stewardship = project["recordTypes"]["membership"].clone();
    stewardship["route"] = json!("stewardships");
    stewardship["indexes"][0]["id"] = json!("stewardship-principal-key");
    project["recordTypes"]["stewardship"] = stewardship;
    project["recordTypes"]["membership"]["tombstone"] = json!(true);
    project["accessProfiles"][STEWARD] = json!({
        "principalClaim":"principal",
        "requiredScopes":["records:read","membership:use"],
        "permissions":{"records":[]}
    });
    project
}

fn stewards(project: &mut Value) -> &mut Vec<Value> {
    project["accessProfiles"][STEWARD]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
}

/// The steward reads their organisation by its own canonical identifier.
fn with_organisation_read(mut project: Value) -> Value {
    stewards(&mut project).push(json!({
        "recordType":"organization",
        "rowBoundaries":[{"field":"id","membership":"stewardship"}],
        "operations":["get","list"],
        "readableFields":["name"]
    }));
    project
}

/// The steward reads the members of the organisations they steward: one
/// level of membership over `membership`, through the separate leaf.
fn with_member_read(mut project: Value) -> Value {
    stewards(&mut project).push(json!({
        "recordType":"membership",
        "rowBoundaries":[{"field":"organization","membership":"stewardship"}],
        "operations":["get","list"],
        "readableFields":["organization","principal","active"]
    }));
    project
}

/// The two bounded Actions, granted on targets the steward's stewardship
/// bounds. The steward holds no direct write on `membership`.
fn with_actions(mut project: Value) -> Value {
    project["actions"] = json!({
        "appoint-member": {
            "execution":{"mode":"immediate"},
            "inputs":[
                {"id":"organization","type":"reference","target":"organization","required":true,
                 "classification":"internal"},
                {"id":"principal","type":"string","maximumLength":80,"required":true,
                 "classification":"restricted"}
            ],
            "plan":{"type":"fixed","effects":[{
                "id":"membership","target":{"recordType":"membership"},"operation":"create",
                "set":{"organization":{"fromInput":"organization"},
                       "principal":{"fromInput":"principal"},"active":{"value":true}}
            }]}
        },
        "remove-member": {
            "execution":{"mode":"immediate","concurrency":"current-revision"},
            "inputs":[{"id":"membership","type":"reference","target":"membership","required":true,
                       "classification":"internal"}],
            "commitGuards":{"targets":[{"input":"membership","field":"active","equals":true,
                                           "reason":"membership-inactive"}]},
            "plan":{"type":"fixed","effects":[{
                "id":"membership","target":{"fromInput":"membership"},"operation":"patch",
            "set":{"active":{"value":false}}
            }]}
        }
    });
    let bounded = json!([{"field":"organization","membership":"stewardship"}]);
    let own = json!([{"field":"id","membership":"stewardship"}]);
    project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
        {"action":"appoint-member","operations":["invoke"],"results":["membership"],
         "targets":[{"recordType":"membership","rowBoundaries":bounded.clone()},
                    {"recordType":"organization","rowBoundaries":own}]},
        {"action":"remove-member","operations":["invoke"],"results":["membership"],
         "targets":[{"recordType":"membership","rowBoundaries":bounded}]}
    ]);
    project
}

fn steward_project() -> Value {
    with_actions(with_member_read(with_organisation_read(base())))
}

// The canonical identifier as a membership boundary field.

#[test]
fn a_membership_boundary_may_name_the_protected_record_types_own_identifier() {
    assert_compiles(&with_organisation_read(base()));
}

#[test]
fn the_identifier_field_is_refused_when_the_key_references_another_record_type() {
    let mut project = base();
    stewards(&mut project).push(json!({
        "recordType":"facility",
        "rowBoundaries":[{"field":"id","membership":"stewardship"}],
        "operations":["get"],
        "readableFields":["label"]
    }));
    assert_refused(&project, "breg.access.membership-key-type");
}

#[test]
fn the_identifier_field_bounds_reads_and_referenced_targets_only() {
    // A write bounded by the row's own identifier is refused: a create has
    // no identifier to probe, and the steward needs only reads and the
    // reference their Actions check.
    let mut project = with_organisation_read(base());
    let grant = &mut stewards(&mut project)[0];
    grant["operations"] = json!(["get", "patch"]);
    grant["writableFields"] = json!(["name"]);
    assert_refused(&project, "breg.access.membership-key-type");

    let mut project = steward_project();
    project["actions"]["rename-organisation"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[{"id":"organization","type":"reference","target":"organization","required":true,
                   "classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
            "id":"organization","target":{"fromInput":"organization"},"operation":"patch",
            "set":{"name":{"value":"renamed"}}
        }]}
    });
    project["accessProfiles"][STEWARD]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"rename-organisation","operations":["invoke"],"results":["organization"],
            "targets":[{"recordType":"organization",
                        "rowBoundaries":[{"field":"id","membership":"stewardship"}]}]}));
    assert_refused(&project, "breg.access.membership-key-type");
}

// One level of membership over a different leaf.

#[test]
fn one_level_of_membership_over_a_different_leaf_compiles() {
    assert_compiles(&with_member_read(base()));
}

#[test]
fn a_membership_source_bounded_by_itself_stays_refused() {
    let mut project = base();
    stewards(&mut project).push(json!({
        "recordType":"membership",
        "rowBoundaries":[{"field":"organization","membership":"membership"}],
        "operations":["get"],
        "readableFields":["organization"]
    }));
    assert_refused(&project, "breg.access.membership-source-recursive");
}

#[test]
fn a_chain_of_two_membership_levels_stays_refused() {
    // `membership` over `stewardship` is one level. Bounding `stewardship`
    // over `membership` as well makes a chain, which stays refused.
    let mut project = with_member_read(base());
    stewards(&mut project).push(json!({
        "recordType":"stewardship",
        "rowBoundaries":[{"field":"organization","membership":"membership"}],
        "operations":["get"],
        "readableFields":["organization"]
    }));
    assert_refused(&project, "breg.access.membership-source-recursive");
}

#[test]
fn a_leaf_source_with_an_incoming_read_path_stays_refused() {
    let mut project = with_member_read(base());
    project["recordTypes"]["organization"]["readPaths"] =
        json!([{"id":"stewards","through":"stewardship","to":"facility","route":"stewards"}]);
    assert_refused(&project, "breg.access.membership-source-recursive");
}

// The steward's two Actions.

#[test]
fn the_steward_project_compiles_for_production() {
    if let Err(failure) = compile_production(&steward_project()) {
        panic!(
            "Production must admit the steward's bounded Actions: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn a_steward_profile_without_scopes_cannot_change_members() {
    let mut project = steward_project();
    project["accessProfiles"][STEWARD]["requiredScopes"] = json!("unrestricted");
    project["accessProfiles"][STEWARD]["requesterClients"] = json!(["bounded-client"]);
    assert_refused(&project, "breg.access.scopeless-membership-source-write");
}

#[test]
fn a_chain_through_an_action_target_stays_refused() {
    // Bounding a `stewardship` Action target by `membership` makes the leaf
    // that `membership` relies on depend on `membership` in turn.
    let mut project = with_member_read(base());
    project["actions"] = json!({"confirm-stewardship": {
        "execution":{"mode":"immediate"},
        "inputs":[{"id":"stewardship","type":"reference","target":"stewardship","required":true,
                   "classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
            "id":"stewardship","target":{"fromInput":"stewardship"},"operation":"patch",
            "set":{"active":{"value":true}}
        }]}
    }});
    project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
        {"action":"confirm-stewardship","operations":["invoke"],"results":["stewardship"],
         "targets":[{"recordType":"stewardship",
                     "rowBoundaries":[{"field":"organization","membership":"membership"}]}]}
    ]);
    assert_refused(&project, "breg.access.membership-source-recursive");
}

#[test]
fn a_membership_source_over_a_source_that_is_not_a_leaf_stays_refused() {
    // `membership` is one level over `stewardship`. A third source bounded
    // by `membership` would be a second level.
    let mut project = with_member_read(base());
    let mut delegation = project["recordTypes"]["membership"].clone();
    delegation["route"] = json!("delegations");
    delegation["indexes"][0]["id"] = json!("delegation-principal-key");
    project["recordTypes"]["delegation"] = delegation;
    stewards(&mut project).push(json!({
        "recordType":"delegation",
        "rowBoundaries":[{"field":"organization","membership":"membership"}],
        "operations":["get"],
        "readableFields":["organization"]
    }));
    assert_refused(&project, "breg.access.membership-source-recursive");
}

// The maintained example.

#[test]
fn the_organisation_stewardship_example_and_its_journey_validate_for_production() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/organisation-stewardship");
    let read = |path: &str| std::fs::read(directory.join(path)).expect("example file");
    let source = parse_project_yaml(&read("registry.yaml")).expect("the example parses");
    let registry = compile_project(&source, &[], CompileProfile::Production)
        .unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()));
    // remove-member runs at the current revision, so its journey step sends
    // no preconditions, exactly as the Action's HTTP descriptor says.
    let suite =
        registry_breg::fixtures::validate_fixture_journeys(&read("tests/journeys.yaml"), &registry)
            .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(suite.journey_ids(), ["organisation-steward"]);
}
