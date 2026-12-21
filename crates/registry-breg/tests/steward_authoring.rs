// SPDX-License-Identifier: Apache-2.0

//! Authoring rules for an organisation steward: a person who may manage the
//! members of the organisations a live stewardship record names, and nothing
//! else. The steward reads their organisation by its own identifier, reads and
//! changes its members through two bounded Actions, and can never write a
//! stewardship.

#![cfg(all(feature = "runtime", feature = "tooling"))]

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::{parse_project_yaml, CompiledRegistry};
use serde_json::{json, Value};

const PROJECT: &[u8] =
    include_bytes!("../../../products/breg/fixtures/organization-membership-access/registry.yaml");
const STEWARD: &str = "organisation-steward";

fn membership_project() -> Value {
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

fn assert_refused_at(project: &Value, code: &str, path: &str) {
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

/// The membership fixture with a separate `stewardship` source: a leaf that
/// only a registrar writes, keyed like `membership` by organisation.
fn base() -> Value {
    let mut project = membership_project();
    let mut stewardship = project["recordTypes"]["membership"].clone();
    stewardship["route"] = json!("stewardships");
    stewardship["indexes"][0]["id"] = json!("stewardship-principal-key");
    stewardship["membership"]["profiles"] = json!([STEWARD]);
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
            "commitGuards":{"targets":[{"input":"membership","when":{"field":"active","equals":true},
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

#[test]
fn acting_for_worked_examples_validate_for_production_and_enforce_documented_limits() {
    let examples_root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/examples");
    for (example, journey_id) in [
        ("guardian-for-child", "guardian-manages-child-enrolment"),
        ("household-head", "household-head-manages-applications"),
        ("service-agent", "tax-agent-limited-to-tax-service"),
        (
            "delegated-access",
            "read-only-and-acting-delegates-of-same-party",
        ),
        ("single-record-delegation", "delegate-one-case-instance"),
    ] {
        let dir = examples_root.join(example);
        let yaml = std::fs::read(dir.join("registry.yaml")).expect("example registry.yaml");
        let source = parse_project_yaml(&yaml).expect("example parses");
        let registry = compile_project(&source, &[], CompileProfile::Production)
            .unwrap_or_else(|failure| panic!("{example}: {:?}", failure.diagnostics()));
        assert!(
            registry
                .ddl()
                .statements
                .iter()
                .any(|statement| statement.sql.contains("USING gist")),
            "{example} declares validity windows and emits a btree_gist exclusion constraint"
        );
        let journeys = std::fs::read(dir.join("tests/journeys.yaml")).expect("journeys.yaml");
        let suite = registry_breg::fixtures::validate_fixture_journeys(&journeys, &registry)
            .unwrap_or_else(|error| panic!("{example}: {error}"));
        assert_eq!(suite.journey_ids(), [journey_id]);
    }

    let codes_of = |value: &Value| -> std::collections::BTreeSet<String> {
        let bytes = serde_json::to_vec(value).unwrap();
        let parsed = registry_breg::parse_project_json(&bytes).unwrap();
        compile_project(&parsed, &[], CompileProfile::Authoring)
            .expect_err("limit case must be refused")
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect()
    };

    let load_json = |example: &str| -> Value {
        let bytes = std::fs::read(examples_root.join(example).join("registry.yaml")).unwrap();
        registry_platform_yaml::Reader::new("registry.yaml")
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value()
    };

    // Limit 1 (guardian-for-child): mutating the example to allow guardian to patch
    // the child's own person record via an id boundary is refused by the compiler.
    let mut guardian = load_json("guardian-for-child");
    guardian["accessProfiles"]["guardian"]["permissions"]["records"][0]["operations"] =
        json!(["get", "list", "patch"]);
    guardian["accessProfiles"]["guardian"]["permissions"]["records"][0]["writableFields"] =
        json!(["full-name"]);
    let codes = codes_of(&guardian);
    assert!(
        codes.contains("breg.access.membership-key-type"),
        "expected membership-key-type: {codes:?}"
    );

    // Limit 2 (household-head): mutating the example to let household-head directly
    // patch household-headship under a claim boundary is refused by the compiler.
    let mut household = load_json("household-head");
    household["accessProfiles"]["household-head"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "household-headship",
            "rowBoundaries": [{"field": "principal", "claim": "sub", "operator": "equals"}],
            "operations": ["get", "patch"],
            "readableFields": ["valid-until"],
            "writableFields": ["valid-until"]
        }));
    let codes = codes_of(&household);
    assert!(
        codes.contains("breg.access.membership-source-write"),
        "expected breg.access.membership-source-write: {codes:?}"
    );

    // Limit 3 (service-agent): mutating the example so licensing-agent references
    // tax-mandate (unlisted profile) is refused by the compiler.
    let mut agent = load_json("service-agent");
    agent["accessProfiles"]["licensing-agent"]["permissions"]["records"][1]["rowBoundaries"][0]
        ["membership"] = json!("tax-mandate");
    let codes = codes_of(&agent);
    assert!(
        codes.contains("breg.access.membership-profile-not-listed"),
        "expected profile-not-listed: {codes:?}"
    );

    // Limit 4 (delegated-access): mutating the example so acting-delegate references
    // read-only-mandate is refused by the compiler.
    let mut delegated = load_json("delegated-access");
    delegated["accessProfiles"]["acting-delegate"]["permissions"]["records"][1]["rowBoundaries"]
        [0]["membership"] = json!("read-only-mandate");
    let codes = codes_of(&delegated);
    assert!(
        codes.contains("breg.access.membership-profile-not-listed"),
        "expected profile-not-listed: {codes:?}"
    );

    // Limit 5 (single-record-delegation): mutating the example to add an Action
    // that writes the delegated case itself under an id boundary is refused.
    let mut single = load_json("single-record-delegation");
    single["actions"]["rename-case"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [
            {"id": "case", "type": "reference", "target": "case", "required": true, "classification": "internal"},
            {"id": "summary", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 240, "classification": "internal"}
        ],
        "plan": {
            "type": "fixed",
            "effects": [{
                "id": "updated",
                "target": {"fromInput": "case"},
                "operation": "patch",
                "set": {"summary": {"fromInput": "summary"}}
            }]
        }
    });
    single["accessProfiles"]["case-delegate"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action": "rename-case",
            "operations": ["invoke"],
            "targets": [{"recordType": "case", "rowBoundaries": [{"field": "id", "membership": "case-delegation"}]}],
            "results": ["updated"]
        }));
    let codes = codes_of(&single);
    assert!(
        codes.contains("breg.access.membership-key-type"),
        "expected membership-key-type on Action writing id-bounded case: {codes:?}"
    );
}

// Chains through targets. Each removes one arm of the leaf check.

/// A third membership source, keyed like the other two.
fn with_delegation(mut project: Value) -> Value {
    let mut delegation = project["recordTypes"]["membership"].clone();
    delegation["route"] = json!("delegations");
    delegation["indexes"][0]["id"] = json!("delegation-principal-key");
    project["recordTypes"]["delegation"] = delegation;
    project
}

fn stewardship_action(mode: &str) -> Value {
    let execution = if mode == "proposal" {
        json!({"mode":"proposal","proposal":{"review":{"type":"none"},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}})
    } else {
        json!({"mode":"immediate"})
    };
    json!({
        "execution": execution,
        "inputs":[{"id":"stewardship","type":"reference","target":"stewardship","required":true,
                   "classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
            "id":"stewardship","target":{"fromInput":"stewardship"},"operation":"patch",
            "set":{"active":{"value":false}}
        }]}
    })
}

#[test]
fn a_two_level_chain_through_an_action_target_is_refused() {
    // membership is bounded over stewardship by a Record grant, and
    // stewardship is an Action target bounded over delegation: two levels.
    let mut project = with_delegation(with_member_read(base()));
    project["actions"] = json!({"end-stewardship": stewardship_action("immediate")});
    project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
        {"action":"end-stewardship","operations":["invoke"],"results":["stewardship"],
         "targets":[{"recordType":"stewardship",
                     "rowBoundaries":[{"field":"organization","membership":"delegation"}]}]}
    ]);
    assert_refused_at(
        &project,
        "breg.access.membership-source-recursive",
        "recordTypes[id=membership].membership",
    );
}

#[test]
fn a_two_level_chain_through_a_proposal_target_is_refused() {
    let mut project = with_delegation(with_member_read(base()));
    project["actions"] = json!({"end-stewardship": stewardship_action("proposal")});
    let bounded = json!([{"field":"organization","membership":"delegation"}]);
    project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
        {"action":"end-stewardship","operations":["start"],
         "targets":[{"recordType":"stewardship","rowBoundaries":"unrestricted"}]}
    ]);
    project["accessProfiles"][STEWARD]["permissions"]["proposals"] = json!([
        {"action":"end-stewardship","operations":["get","submit","apply"],"party":"owner",
         "targets":[{"recordType":"stewardship","rowBoundaries":bounded}]}
    ]);
    assert_refused_at(
        &project,
        "breg.access.membership-source-recursive",
        "recordTypes[id=membership].membership",
    );
}

// The identifier boundary on every kind of write.

fn with_organisation_write(mut project: Value, action: Value, proposal: bool) -> Value {
    project["actions"] = json!({"change-organisation": action});
    let own = json!([{"field":"id","membership":"stewardship"}]);
    if proposal {
        project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
            {"action":"change-organisation","operations":["start"],
             "targets":[{"recordType":"organization","rowBoundaries":"unrestricted"}]}
        ]);
        project["accessProfiles"][STEWARD]["permissions"]["proposals"] = json!([
            {"action":"change-organisation","operations":["get","submit","apply"],
             "party":"owner","targets":[{"recordType":"organization","rowBoundaries":own}]}
        ]);
    } else {
        project["accessProfiles"][STEWARD]["permissions"]["actions"] = json!([
            {"action":"change-organisation","operations":["invoke"],"results":["organization"],
             "targets":[{"recordType":"organization","rowBoundaries":own}]}
        ]);
    }
    project
}

fn rename(mode: &str) -> Value {
    let mut action = stewardship_action(mode);
    action["inputs"][0] = json!({"id":"organization","type":"reference","target":"organization",
        "required":true,"classification":"internal"});
    action["plan"] = json!({"type":"fixed","effects":[{
        "id":"organization","target":{"fromInput":"organization"},"operation":"patch",
        "set":{"name":{"value":"renamed"}}
    }]});
    action
}

#[test]
fn the_identifier_field_cannot_bound_any_kind_of_write() {
    let path = "accessProfiles[id=organisation-steward].permissions.actions[action=change-organisation].targets[recordType=organization].rowBoundaries[membership=stewardship:field=id]";
    // A create target.
    let mut create = rename("immediate");
    create["inputs"] = json!([]);
    create["plan"] = json!({"type":"fixed","effects":[{
        "id":"organization","target":{"recordType":"organization"},"operation":"create",
        "set":{"name":{"value":"new"}}
    }]});
    assert_refused_at(
        &with_organisation_write(base(), create, false),
        "breg.access.membership-key-type",
        path,
    );
    // A Proposal target.
    assert_refused_at(
        &with_organisation_write(base(), rename("proposal"), true),
        "breg.access.membership-key-type",
        "accessProfiles[id=organisation-steward].permissions.proposals[action=change-organisation].targets[recordType=organization].rowBoundaries[membership=stewardship:field=id]",
    );
    // A function plan's write ceiling.
    let mut function = rename("immediate");
    function["plan"] = json!({"type":"scripted","actionPlan":"rename","inputs":["organization"],
        "writes":[{"id":"organization","target":{"fromInput":"organization"},
                   "operation":"patch","fields":["name"]}]});
    let mut project = with_organisation_write(base(), function, false);
    project["actionPlans"] = json!({"rename": {"runtime":"rhai","source":"scripts/rename.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    let failure = compile_with_script(&project, "organization").expect_err("refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.access.membership-key-type" && diagnostic.path == path
        }),
        "{:?}",
        failure.diagnostics()
    );
    // Batch and Import Record grants.
    for operation in ["batch", "import"] {
        let mut project = base();
        stewards(&mut project).push(json!({
            "recordType":"organization","rowBoundaries":[{"field":"id","membership":"stewardship"}],
            "operations":["get", operation],"readableFields":["name"],"writableFields":["name"]
        }));
        assert_refused(&project, "breg.access.membership-key-type");
    }
}

/// Compile with the script the function plan names. It returns one empty
/// effect for `effect`; the checks under test never run it.
fn compile_with_script(project: &Value, effect: &str) -> Result<CompiledRegistry, CompileFailure> {
    use registry_breg::compiler::compile_project_with_assets;
    use registry_breg::contract::ModuleAssetSource;
    let source = parse_project_yaml(&serde_json::to_vec_pretty(project).unwrap())?;
    compile_project_with_assets(
        &source,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "scripts/rename.rhai".to_owned(),
            bytes: format!(r#"fn handle(ctx) {{ #{{effects:[#{{id:"{effect}"}}]}} }}"#)
                .into_bytes(),
        }],
        CompileProfile::Authoring,
    )
}

// A profile bounded through a source cannot write what that source's probe
// reads, except to remove authority.

const PROTECTED: &str = "breg.access.membership-source-write";

/// `member` reads facilities through `membership`, and gains a grant on its
/// own membership rows by its principal claim.
fn member_with_membership_grant(grant: Value) -> Value {
    let mut project = base();
    project["recordTypes"]["membership"]["tombstone"] = json!(true);
    let mut grant = grant;
    grant["recordType"] = json!("membership");
    grant["rowBoundaries"] = json!([{"field":"principal","claim":"principal","operator":"equals"}]);
    grant["readableFields"] = json!(["organization", "principal", "active"]);
    project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(grant);
    project
}

fn member_with_membership_action(effects: Value, mode: &str) -> Value {
    let mut project = base();
    let mut action = stewardship_action(mode);
    action["inputs"][0] = json!({"id":"membership","type":"reference","target":"membership",
        "required":true,"classification":"internal"});
    action["plan"] = json!({"type":"fixed","effects":effects});
    project["actions"] = json!({"change-membership": action});
    let own = json!([{"field":"principal","claim":"principal","operator":"equals"}]);
    project["accessProfiles"]["member"]["permissions"]["actions"] = json!([
        {"action":"change-membership","operations":["invoke"],"results":["membership"],
         "targets":[{"recordType":"membership","rowBoundaries":own}]}
    ]);
    project
}

fn patch_membership(set: Value) -> Value {
    json!([{"id":"membership","target":{"fromInput":"membership"},"operation":"patch","set":set}])
}

#[test]
fn a_member_cannot_write_the_fields_their_membership_probe_reads() {
    let record = "recordTypes[id=membership].accessProfiles[id=member]";
    for field in ["active", "organization", "principal"] {
        assert_refused_at(
            &member_with_membership_grant(
                json!({"operations":["get","patch"],"writableFields":[field]}),
            ),
            PROTECTED,
            &format!("{record}.writableFields"),
        );
    }
    for operation in ["create", "batch", "import"] {
        assert_refused(
            &member_with_membership_grant(json!({
                "operations":["get", operation],
                "writableFields":["organization","principal","active"]
            })),
            PROTECTED,
        );
    }
    let action = "accessProfiles[id=member].permissions.actions[action=change-membership].targets[recordType=membership]";
    for set in [
        json!({"active":{"value":true}}),
        json!({"active":{"fromInput":"membership"}}),
        json!({"principal":{"value":"someone-else"}}),
    ] {
        assert_refused_at(
            &member_with_membership_action(patch_membership(set), "immediate"),
            PROTECTED,
            action,
        );
    }
    let create = json!([{"id":"membership","target":{"recordType":"membership"},"operation":"create",
        "set":{"organization":{"fromInput":"membership"},"principal":{"value":"x"},"active":{"value":true}}}]);
    assert_refused(
        &member_with_membership_action(create, "immediate"),
        PROTECTED,
    );
}

#[test]
fn a_function_ceiling_over_a_probe_field_is_refused() {
    let mut project = member_with_membership_action(
        patch_membership(json!({"active":{"value":false}})),
        "immediate",
    );
    project["actions"]["change-membership"]["plan"] = json!({"type":"scripted",
        "actionPlan":"rename","inputs":["membership"],
        "writes":[{"id":"membership","target":{"fromInput":"membership"},
                   "operation":"patch","fields":["active"]}]});
    project["actionPlans"] = json!({"rename": {"runtime":"rhai","source":"scripts/rename.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    let failure = compile_with_script(&project, "membership").expect_err("refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == PROTECTED),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn a_proposal_that_reactivates_the_callers_source_is_refused() {
    let mut project = member_with_membership_action(
        patch_membership(json!({"active":{"value":true}})),
        "proposal",
    );
    let own = json!([{"field":"principal","claim":"principal","operator":"equals"}]);
    project["accessProfiles"]["member"]["permissions"]["actions"] = json!([
        {"action":"change-membership","operations":["start"],
         "targets":[{"recordType":"membership","rowBoundaries":own.clone()}]}
    ]);
    project["accessProfiles"]["member"]["permissions"]["proposals"] = json!([
        {"action":"change-membership","operations":["get","submit","apply"],"party":"owner",
         "targets":[{"recordType":"membership","rowBoundaries":own}]}
    ]);
    assert_refused(&project, PROTECTED);
}

#[test]
fn a_steward_cannot_hold_a_write_on_stewardship() {
    let mut project = steward_project();
    stewards(&mut project).push(json!({
        "recordType":"stewardship","rowBoundaries":"unrestricted",
        "operations":["get","patch"],"readableFields":["active"],"writableFields":["active"]
    }));
    assert_refused_at(
        &project,
        PROTECTED,
        "recordTypes[id=stewardship].accessProfiles[id=organisation-steward].writableFields",
    );
}

#[test]
fn writes_that_only_remove_authority_stay_admitted() {
    // Leaving: a fixed deactivation, a tombstone, or a field the probe
    // does not read.
    assert_compiles(&member_with_membership_action(
        patch_membership(json!({"active":{"value":false}})),
        "immediate",
    ));
    assert_compiles(&member_with_membership_grant(
        json!({"operations":["get","tombstone"]}),
    ));
    assert_compiles(&member_with_membership_grant(
        json!({"operations":["get","patch"],"writableFields":["private-note"]}),
    ));
    // The steward's own Actions write membership, a different source from
    // the one that bounds them.
    assert_compiles(&steward_project());
}

// Consent and membership together.

#[test]
fn a_membership_source_requiring_consent_read_through_itself_is_refused() {
    use registry_breg::compiler::module_digest;
    use registry_breg::contract::parse_module_yaml;
    let project =
        include_str!("../../../products/breg/fixtures/consent-person-registry/registry.yaml");
    let modules = [
        include_str!(
            "../../../products/breg/fixtures/consent-person-registry/modules/consent-person/module.yaml"
        ),
        include_str!(
            "../../../products/breg/fixtures/consent-person-registry/modules/consent-person-registry-core/module.yaml"
        ),
    ];
    // A read-only recipient reads the decision through the link's
    // membership, and its grant on the link requires that decision's
    // consent: each probe needs the other.
    let profile = "  person-consent-self:\n";
    assert_eq!(project.matches(profile).count(), 1);
    let cyclic = project.replacen(
        profile,
        &format!(
            "  link-reader:
    principalClaim: registry_principal
    actorKind: service
    requesterClients: [food-agency-portal]
    requiredScopes: ['consent:link:read']
    requiredPurposes: [food-assistance]
    permissions:
      records:
      - recordType: person-consent-decision
        rowBoundaries:
        - {{field: subject, membership: person-consent-link}}
        operations: [get]
        readableFields: [subject]
      - recordType: person-consent-link
        rowBoundaries:
        - {{field: principal, claim: registry_principal, operator: equals}}
        operations: [get]
        readableFields: [subject]
        requireConsent:
        - {{record: person-consent-decision, on: subject}}
{profile}"
        ),
        1,
    );
    let mut source = parse_project_yaml(cyclic.as_bytes()).expect("the edit parses");
    let modules = modules
        .iter()
        .map(|module| parse_module_yaml(module.as_bytes()).expect("module parses"))
        .collect::<Vec<_>>();
    for lock in &mut source.modules {
        let module = modules.iter().find(|module| module.id == lock.id).unwrap();
        lock.digest = Some(module_digest(module));
    }
    let failure = compile_project(&source, &modules, CompileProfile::Authoring)
        .expect_err("a consent and membership cycle must be refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.access.membership-source-recursive"
                && diagnostic.path == "recordTypes[id=person-consent-link].membership"
        }),
        "{:?}",
        failure.diagnostics()
    );
}

// Who a membership source names, and for which key, is authority. A grant
// bounded by claims on the source row cannot set its key or principal; an
// Action whose reference target is bounded can.

const KEY_WRITE: &str = "breg.access.membership-source-key-write";
const CLERK: &str = "membership-clerk";

/// A clerk whose membership grant is bounded by a claim on the row itself.
fn with_clerk(grant: Value) -> Value {
    let mut project = base();
    project["recordTypes"]["membership"]["tombstone"] = json!(true);
    project["recordTypes"]["membership"]["batch"] = json!({"maximumItems":4,"maximumBytes":8192});
    let mut grant = grant;
    grant["recordType"] = json!("membership");
    grant["readableFields"] = json!(["organization", "principal", "active", "private-note"]);
    if grant.get("rowBoundaries").is_none() {
        grant["rowBoundaries"] =
            json!([{"field":"private-note","claim":"team","operator":"equals"}]);
    }
    // The clerk administers memberships, so it reads every organisation a
    // membership may name.
    project["accessProfiles"][CLERK] = json!({
        "principalClaim":"principal","requiredScopes":["records:manage","membership:use"],
        "permissions":{"records":[grant,
            {"recordType":"organization","operations":["get"],"readableFields":["name"],
             "rowBoundaries":"unrestricted"}]}
    });
    project
}

#[test]
fn a_claim_bounded_grant_cannot_set_a_sources_key_or_principal() {
    let at =
        |member: &str| format!("recordTypes[id=membership].accessProfiles[id={CLERK}].{member}");
    let all = json!(["organization", "principal", "active", "private-note"]);
    assert_refused_at(
        &with_clerk(json!({"operations":["get","create"],"writableFields":all})),
        KEY_WRITE,
        &at("operations"),
    );
    for operation in ["batch", "import"] {
        assert_refused(
            &with_clerk(json!({"operations":["get", operation],"writableFields":all})),
            KEY_WRITE,
        );
    }
    for field in ["organization", "principal"] {
        assert_refused_at(
            &with_clerk(json!({"operations":["get","patch"],"writableFields":[field]})),
            KEY_WRITE,
            &at("writableFields"),
        );
    }
}

#[test]
fn unrestricted_membership_bounded_and_non_key_writes_stay_admitted() {
    for grant in [
        json!({"operations":["get","patch"],"writableFields":["private-note"]}),
        json!({"operations":["get","tombstone"]}),
        json!({"operations":["get","create","patch"],"rowBoundaries":"unrestricted",
               "writableFields":["organization","principal","active"]}),
    ] {
        assert_compiles(&with_clerk(grant));
    }
    // The steward writes membership rows bounded by stewardship, so each key
    // it writes is checked against the steward's own stewardship.
    let mut project = steward_project();
    let grant = stewards(&mut project)
        .iter_mut()
        .find(|grant| grant["recordType"] == "membership")
        .unwrap();
    grant["operations"] = json!(["get", "list", "create"]);
    grant["writableFields"] = json!(["organization", "principal", "active"]);
    assert_compiles(&project);
}

fn clerk_action(effect: Value, mode: &str) -> Value {
    let mut project = with_clerk(json!({"operations":["get"]}));
    let mut action = stewardship_action(mode);
    action["inputs"] = json!([
        {"id":"organization","type":"reference","target":"organization","required":true,
         "classification":"internal"},
        {"id":"membership","type":"reference","target":"membership","required":false,
         "classification":"internal"},
        {"id":"principal","type":"string","maximumLength":80,"required":true,
         "classification":"restricted"}
    ]);
    action["plan"] = json!({"type":"fixed","effects":[effect]});
    project["actions"] = json!({"change-membership": action});
    let claim = json!([{"field":"private-note","claim":"team","operator":"equals"}]);
    let targets = json!([
        {"recordType":"membership","rowBoundaries":claim},
        {"recordType":"organization","rowBoundaries":[{"field":"name","claim":"team","operator":"equals"}]}
    ]);
    if mode == "proposal" {
        project["accessProfiles"][CLERK]["permissions"]["actions"] = json!([
            {"action":"change-membership","operations":["start"],"targets":targets.clone()}
        ]);
        project["accessProfiles"][CLERK]["permissions"]["proposals"] = json!([
            {"action":"change-membership","operations":["get","submit","apply"],
             "party":"owner","targets":targets}
        ]);
    } else {
        project["accessProfiles"][CLERK]["permissions"]["actions"] = json!([
            {"action":"change-membership","operations":["invoke"],"results":["membership"],
             "targets":targets}
        ]);
    }
    project
}

#[test]
fn an_action_sets_a_key_only_through_a_bounded_reference() {
    let path = "accessProfiles[id=membership-clerk].permissions.actions[action=change-membership].targets[recordType=membership]";
    // Admitted: a created row's key comes from a reference input whose
    // target grant is bounded, and its principal is set with it.
    assert_compiles(&clerk_action(
        json!({"id":"membership","target":{"recordType":"membership"},"operation":"create",
               "set":{"organization":{"fromInput":"organization"},"principal":{"fromInput":"principal"},
                      "active":{"value":true}}}),
        "immediate",
    ));
    // Refused: a principal moved on an existing row. A fixed plan sets a
    // key only from a reference input, whose target grant is checked.
    let moved = json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
                       "set":{"principal":{"fromInput":"principal"}}});
    assert_refused_at(&clerk_action(moved.clone(), "immediate"), KEY_WRITE, path);
    assert_refused_at(
        &clerk_action(moved, "proposal"),
        KEY_WRITE,
        "accessProfiles[id=membership-clerk].permissions.proposals[action=change-membership].targets[recordType=membership]",
    );
}

#[test]
fn a_function_ceiling_cannot_set_a_key_on_a_claim_bounded_target() {
    let mut project = clerk_action(
        json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
               "set":{"active":{"value":false}}}),
        "immediate",
    );
    project["actions"]["change-membership"]["inputs"][1]["required"] = json!(true);
    project["actions"]["change-membership"]["plan"] = json!({"type":"scripted",
        "actionPlan":"rename","inputs":["membership","organization"],
        "writes":[{"id":"membership","target":{"fromInput":"membership"},
                   "operation":"patch","fields":["organization"]}]});
    project["actionPlans"] = json!({"rename": {"runtime":"rhai","source":"scripts/rename.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    let failure = compile_with_script(&project, "membership").expect_err("refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == KEY_WRITE),
        "{:?}",
        failure.diagnostics()
    );
}

// The rules see every profile a grant can come from, and every grant kind.

/// The fixture with `member` declared only by a module: its bounded
/// facility grant, and `source_grant` on its own `membership` rows.
fn module_member(source_grant: Value) -> (Value, registry_breg::contract::RegistryModule) {
    use registry_breg::compiler::module_digest;
    use registry_breg::contract::parse_module_yaml;
    let mut project = membership_project();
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
    facility["accessProfiles"] = json!({"member": profile});
    let mut membership = records.remove("membership").unwrap();
    let mut own = source_grant.as_object().unwrap().clone();
    own.insert(
        "requiredScopes".into(),
        json!(["records:read", "membership:use"]),
    );
    own.insert("principalClaim".into(), json!("principal"));
    own.insert(
        "readableFields".into(),
        json!(["organization", "principal", "active"]),
    );
    membership["accessProfiles"] = json!({"member": own});
    let module = parse_module_yaml(
        &serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
            "id":"membership-core","version":"1",
            "recordTypes":{"facility":facility,"membership":membership}
        }))
        .unwrap(),
    )
    .unwrap();
    project["modules"] = json!({"membership-core":{"version":"1","digest":module_digest(&module)}});
    (project, module)
}

#[test]
fn a_module_declared_profile_cannot_write_its_own_source() {
    for (grant, member) in [
        (
            json!({"operations":["get","patch"],"writableFields":["active"],
                   "rowBoundaries":[{"field":"principal","claim":"principal","operator":"equals"}]}),
            "writableFields",
        ),
        (
            json!({"operations":["get","create"],"rowBoundaries":"unrestricted",
                   "writableFields":["organization","principal","active"]}),
            "operations",
        ),
    ] {
        let (project, module) = module_member(grant);
        let source = parse_project_yaml(&serde_json::to_vec_pretty(&project).unwrap()).unwrap();
        let failure = compile_project(&source, &[module], CompileProfile::Authoring)
            .expect_err("a module profile bounded through its source cannot write it");
        let path = format!("recordTypes[id=membership].accessProfiles[id=member].{member}");
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| { diagnostic.code == PROTECTED && diagnostic.path == path }),
            "wanted {PROTECTED} at {path}: {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn a_bounded_member_cannot_apply_a_proposal_that_reactivates_its_source() {
    // Another profile starts and submits the Proposal. The bounded member
    // holds only the lifecycle grant that applies it.
    let mut project = membership_project();
    project["actions"] = json!({"reactivate": {
        "execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}},
        "inputs":[{"id":"membership","type":"reference","target":"membership","required":true,
                   "classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"membership","target":{"fromInput":"membership"},
            "operation":"patch","set":{"active":{"value":true}}}]}
    }});
    let own = json!([{"field":"principal","claim":"principal","operator":"equals"}]);
    project["accessProfiles"]["applicant"] = json!({
        "principalClaim":"principal",
        "requiredScopes":["membership:apply","membership:use"],
        "permissions":{
            "actions":[{"action":"reactivate","operations":["start"],
                "targets":[{"recordType":"membership","rowBoundaries":own.clone()}]}],
            "proposals":[{"action":"reactivate","operations":["get","submit"],"party":"owner",
                "targets":[{"recordType":"membership","rowBoundaries":own.clone()}]}]
        }
    });
    project["accessProfiles"]["member"]["permissions"]["proposals"] = json!([
        {"action":"reactivate","operations":["get","apply"],
         "targets":[{"recordType":"membership","rowBoundaries":own}]}
    ]);
    assert_refused_at(
        &project,
        PROTECTED,
        "accessProfiles[id=member].permissions.proposals[action=reactivate].targets[recordType=membership]",
    );
}

#[test]
fn a_separate_self_service_profile_cannot_reactivate_a_membership() {
    let mut project = membership_project();
    project["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("steward");
    project["accessProfiles"]["self-service"] = json!({
        "principalClaim":"principal",
        "requiredScopes":["membership:self","membership:use"],
        "permissions":{"records":[{"recordType":"membership",
            "operations":["get","patch"],
            "readableFields":["organization","principal","active"],
            "writableFields":["active"],
            "rowBoundaries":[{"field":"principal","claim":"principal","operator":"equals"}]}]}
    });
    assert_refused_at(
        &project,
        KEY_WRITE,
        "recordTypes[id=membership].accessProfiles[id=self-service].writableFields",
    );
    // Leaving through a fixed deactivation stays possible.
    let mut leave = clerk_action(
        json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
               "set":{"active":{"value":false}}}),
        "immediate",
    );
    leave["actions"]["change-membership"]["inputs"][1]["required"] = json!(true);
    assert_compiles(&leave);
    let reactivate = clerk_action(
        json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
               "set":{"active":{"value":true}}}),
        "immediate",
    );
    assert_refused(&reactivate, KEY_WRITE);
}

/// `membership` gains a second reference, `unit`, and a `unit-lead` source
/// keyed by it, so a grant on `membership` can carry a membership entry on a
/// field other than the source's key.
fn with_unit_lead() -> Value {
    let mut project = base();
    project["recordTypes"]["unit"] = json!({
        "primaryDataset":"test-dataset","route":"units","mutationMode":"mutable",
        "classification":"internal",
        "fields":[{"id":"name","type":"string","maximumLength":80,"classification":"internal"}]
    });
    project["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"unit","type":"reference","target":"unit","classification":"internal"}));
    let mut lead = project["recordTypes"]["membership"].clone();
    lead["route"] = json!("unit-leads");
    lead["indexes"][0]["id"] = json!("unit-lead-principal-key");
    lead["indexes"][0]["fields"] = json!(["principal", "unit", "active"]);
    lead["membership"] =
        json!({"key":"unit","principal":"principal","active":"active","profiles":["member"]});
    lead["fields"]
        .as_array_mut()
        .unwrap()
        .retain(|field| field["id"] != "organization");
    lead["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|field| field["id"] == "unit")
        .for_each(|field| field["required"] = json!(true));
    project["recordTypes"]["unit-lead"] = lead;
    project
}

#[test]
fn a_membership_entry_off_the_key_does_not_check_the_key() {
    let grant = json!({"recordType":"membership",
        "rowBoundaries":[{"field":"unit","membership":"unit-lead"}],
        "operations":["get","create"],
        "readableFields":["organization","principal","active","unit"],
        "writableFields":["organization","principal","active","unit"]});
    // A separate unit-lead clerk names any organisation it likes.
    let mut project = with_unit_lead();
    project["recordTypes"]["unit-lead"]["membership"]["profiles"] = json!(["unit-lead-clerk"]);
    project["accessProfiles"]["unit-lead-clerk"] = json!({
        "principalClaim":"principal","requiredScopes":["records:manage","membership:use"],
        "permissions":{"records":[grant.clone()]}
    });
    assert_refused_at(
        &project,
        KEY_WRITE,
        "recordTypes[id=membership].accessProfiles[id=unit-lead-clerk].operations",
    );
    // And a member bounded through `membership` cannot grant itself one.
    let mut project = with_unit_lead();
    project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(grant);
    assert_refused_at(
        &project,
        PROTECTED,
        "recordTypes[id=membership].accessProfiles[id=member].operations",
    );
}

#[test]
fn a_function_create_ceiling_and_a_function_proposal_are_refused() {
    // A function ceiling that creates rows of the caller's own source.
    let mut project = member_with_membership_action(
        patch_membership(json!({"active":{"value":false}})),
        "immediate",
    );
    project["actions"]["change-membership"]["plan"] = json!({"type":"scripted",
        "actionPlan":"rename","inputs":["membership"],
        "writes":[{"id":"membership","target":{"recordType":"membership"},
                   "operation":"create","fields":["organization","principal","active"]}]});
    project["actionPlans"] = json!({"rename": {"runtime":"rhai","source":"scripts/rename.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    let failure = compile_with_script(&project, "membership").expect_err("refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| diagnostic.code == PROTECTED
            && diagnostic.path
                == "accessProfiles[id=member].permissions.actions[action=change-membership].targets[recordType=membership]"),
        "{:?}",
        failure.diagnostics()
    );
    // A Proposal whose function plan may reactivate a claim-bounded target.
    let mut project = clerk_action(
        json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
               "set":{"active":{"value":false}}}),
        "proposal",
    );
    project["actions"]["change-membership"]["inputs"][1]["required"] = json!(true);
    project["actions"]["change-membership"]["plan"] = json!({"type":"scripted",
        "actionPlan":"rename","inputs":["membership"],
        "writes":[{"id":"membership","target":{"fromInput":"membership"},
                   "operation":"patch","fields":["active"]}]});
    project["actionPlans"] = json!({"rename": {"runtime":"rhai","source":"scripts/rename.rhai",
        "entrypoint":"handle","abi":"registry.action-plan/v1"}});
    let failure = compile_with_script(&project, "membership").expect_err("refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| diagnostic.code == KEY_WRITE
            && diagnostic.path
                == "accessProfiles[id=membership-clerk].permissions.proposals[action=change-membership].targets[recordType=membership]"),
        "{:?}",
        failure.diagnostics()
    );
}

#[test]
fn validity_window_fields_are_protected_like_principal_on_bounded_grants() {
    let with_validity = |mut project: Value| {
        let fields = project["recordTypes"]["membership"]["fields"]
            .as_array_mut()
            .unwrap();
        fields.push(json!({"id":"valid-from","type":"timestamp","classification":"internal"}));
        fields.push(json!({"id":"valid-until","type":"timestamp","classification":"internal"}));
        project["recordTypes"]["membership"]["membership"]["validity"] =
            json!({"from":"valid-from","until":"valid-until"});
        project
    };

    // Claim-bounded clerk cannot patch valid-from or valid-until.
    for field in ["valid-from", "valid-until"] {
        let mut project = with_validity(with_clerk(json!({
            "operations": ["get", "patch"],
            "writableFields": [field]
        })));
        project["accessProfiles"][CLERK]["permissions"]["records"][0]["readableFields"]
            .as_array_mut()
            .unwrap()
            .push(json!(field));
        assert_refused_at(
            &project,
            KEY_WRITE,
            &format!("recordTypes[id=membership].accessProfiles[id={CLERK}].writableFields"),
        );
    }

    // Action create with key from bounded reference input CAN set valid-from and valid-until.
    let mut create_project = with_validity(clerk_action(
        json!({"id":"membership","target":{"recordType":"membership"},"operation":"create",
               "set":{"organization":{"fromInput":"organization"},
                      "principal":{"fromInput":"principal"},
                      "valid-from":{"fromInput":"valid-from"},
                      "valid-until":{"fromInput":"valid-until"},
                      "active":{"value":true}}}),
        "immediate",
    ));
    create_project["actions"]["change-membership"]["inputs"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"id":"valid-from","type":"timestamp","required":false,"classification":"internal"}),
            json!({"id":"valid-until","type":"timestamp","required":false,"classification":"internal"}),
        ]);
    assert_compiles(&create_project);

    // Action patch of valid-from or valid-until on an existing row is refused for bounded grants.
    for field in ["valid-from", "valid-until"] {
        let mut patch_project = with_validity(clerk_action(
            json!({"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
                   "set":{field:{"fromInput":field}}}),
            "immediate",
        ));
        patch_project["actions"]["change-membership"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"id":field,"type":"timestamp","required":false,"classification":"internal"}),
            );
        assert_refused_at(
            &patch_project,
            KEY_WRITE,
            "accessProfiles[id=membership-clerk].permissions.actions[action=change-membership].targets[recordType=membership]",
        );
    }

    // A profile bounded by the source cannot patch valid-from or valid-until on that source.
    for field in ["valid-from", "valid-until"] {
        let mut member_project = with_validity(member_with_membership_action(
            json!([{"id":"membership","target":{"fromInput":"membership"},"operation":"patch",
                   "set":{field:{"fromInput":field}}}]),
            "immediate",
        ));
        member_project["actions"]["change-membership"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"id":field,"type":"timestamp","required":false,"classification":"internal"}),
            );
        assert_refused_at(
            &member_project,
            PROTECTED,
            "accessProfiles[id=member].permissions.actions[action=change-membership].targets[recordType=membership]",
        );
    }
}
