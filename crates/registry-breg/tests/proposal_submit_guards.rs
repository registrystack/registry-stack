// SPDX-License-Identifier: Apache-2.0

//! Attested filing is a closed compile-time contract between one Proposal
//! Action's submit guard and the grants allowed to Submit it.

use registry_breg::contract::read_project_yaml;
use registry_breg::immediate_actions::migration_review_revision;
use registry_breg::model::CompiledActionExecution;
#[cfg(feature = "runtime")]
use registry_breg::package::{
    change_set_to_applicable_migration_plan, compiled_registry_change_set,
    CompiledRegistryChangeClass, CompiledRegistryChangeCode, CompiledRegistryChangeTargetKind,
    PackageError,
};
use registry_breg::{compile_project, parse_project_json, CompileFailure, CompileProfile};
use serde_json::{json, Value};

fn project() -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"attested-filing",
            "version":"1",
            "defaultLanguage":"en",
            "canonicalBaseIri":"https://attested-filing.example.test"
        },
        "datasets":{"applications":{}},
        "recordTypes":{
            "application":{
                "route":"applications",
                "primaryDataset":"applications",
                "mutationMode":"mutable",
                "classification":"internal",
                "batch":{"maximumItems":3,"maximumBytes":8192},
                "mutationPolicy":{"patch":"proposal-required"},
                "fields":[
                    {"id":"applicant","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":256,"required":true,"classification":"internal"}
                ]
            }
        },
        "actions":{
            "file-application":{
                "execution":{"mode":"proposal","proposal":{
                    "review":{"type":"none"},
                    "application":{"mode":"manual"},
                    "retention":{"mode":"retain"},
                    "subject":{"input":"applicant"},
                    "submitGuards":{"identity":[{
                        "id":"applicant-identity",
                        "label":"Applicant identity"
                    }]}
                }},
                "inputs":[
                    {"id":"application","type":"reference","target":"application","required":true,"classification":"internal"},
                    {"id":"applicant","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":256,"required":true,"classification":"internal"}
                ],
                "plan":{"type":"fixed","effects":[{
                    "id":"filed",
                    "target":{"fromInput":"application"},
                    "operation":"patch",
                    "set":{"statement":{"fromInput":"statement"}}
                }]}
            }
        },
        "accessProfiles":{
            "portal":{
                "principalClaim":"registry_principal",
                "requesterClients":["portal-connector"],
                "requiredScopes":"unrestricted",
                "actorKind":"service",
                "permissions":{
                    "actions":[{
                        "action":"file-application",
                        "operations":["start"],
                        "targets":[{"recordType":"application","rowBoundaries":"unrestricted"}]
                    }],
                    "proposals":[{
                        "action":"file-application",
                        "party":"owner",
                        "submitsFor":"anyone",
                        "attests":[{
                            "guard":"applicant-identity",
                            "sourceLabel":"Portal sign-in"
                        }],
                        "operations":["get","submit"],
                        "targets":[{"recordType":"application","rowBoundaries":"unrestricted"}]
                    }]
                }
            }
        }
    })
}

fn compile(value: &Value) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(value).expect("project serializes"))?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn refused(value: &Value, code: &str) -> registry_breg::Diagnostic {
    let failure = compile(value).unwrap_err();
    failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .cloned()
        .unwrap_or_else(|| panic!("expected {code}: {:?}", failure.diagnostics()))
}

fn compiled_action(
    registry: &registry_breg::CompiledRegistry,
) -> &registry_breg::model::CompiledAction {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "file-application")
        .expect("action compiled")
}

fn proposal_policy(
    registry: &registry_breg::CompiledRegistry,
) -> &registry_breg::model::CompiledProposalPolicy {
    let CompiledActionExecution::Proposal { proposal } = &compiled_action(registry).execution
    else {
        panic!("proposal execution")
    };
    proposal
}

fn revision(registry: &registry_breg::CompiledRegistry) -> &str {
    compiled_action(registry).definition_revision.as_str()
}

#[cfg(feature = "runtime")]
fn assert_no_action_change(
    previous: &registry_breg::CompiledRegistry,
    candidate: &registry_breg::CompiledRegistry,
) {
    let change_set = compiled_registry_change_set(previous, candidate, "previous");
    assert!(
        !change_set
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
        "display-only change must not emit ActionChanged: {:?}",
        change_set.changes
    );
    assert!(
        change_set.changes.is_empty(),
        "display-only change must emit no migration changes: {:?}",
        change_set.changes
    );
    change_set_to_applicable_migration_plan(&change_set)
        .expect("display-only change applies without migration review");
}

#[test]
fn a_bounded_service_attestation_compiles_into_the_guard_and_grant() {
    let registry = compile(&project()).expect("guarded filing compiles");
    let proposal = proposal_policy(&registry);
    let guards = proposal
        .submit_guards
        .as_ref()
        .expect("submit guards compiled");
    assert_eq!(guards.identity[0].id, "applicant-identity");
    assert_eq!(guards.identity[0].label, "Applicant identity");
    assert_eq!(
        proposal.permissions[0].attests[0].guard,
        "applicant-identity"
    );
    assert_eq!(
        proposal.permissions[0].attests[0].source_label,
        "Portal sign-in"
    );
}

#[test]
fn the_guard_changes_only_guarded_action_identity_and_package_shape() {
    let guarded = compile(&project()).expect("guarded filing compiles");
    let mut unguarded_source = project();
    unguarded_source["actions"]["file-application"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("submitGuards");
    unguarded_source["accessProfiles"]["portal"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("attests");
    let unguarded = compile(&unguarded_source).expect("unguarded filing compiles");

    assert_ne!(revision(&guarded), revision(&unguarded));
    let policy = serde_json::to_value(proposal_policy(&unguarded)).unwrap();
    assert!(policy.get("submitGuards").is_none(), "{policy}");
    assert!(
        policy["permissions"][0].get("attests").is_none(),
        "{policy}"
    );
}

#[test]
fn rewording_a_guard_label_leaves_the_action_revision_unchanged() {
    let original = compile(&project()).expect("guarded filing compiles");
    let mut reworded_source = project();
    reworded_source["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"][0]["label"] = json!("Identity of the applicant");
    let reworded = compile(&reworded_source).expect("reworded filing compiles");
    assert_eq!(
        proposal_policy(&reworded)
            .submit_guards
            .as_ref()
            .unwrap()
            .identity[0]
            .label,
        "Identity of the applicant"
    );
    assert_eq!(revision(&original), revision(&reworded));
    assert_eq!(
        migration_review_revision(compiled_action(&original)),
        migration_review_revision(compiled_action(&reworded)),
    );
    #[cfg(feature = "runtime")]
    assert_no_action_change(&original, &reworded);

    let mut renamed_source = project();
    renamed_source["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"][0]["id"] = json!("filer-identity");
    renamed_source["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["guard"] = json!("filer-identity");
    let renamed = compile(&renamed_source).expect("renamed guard compiles");
    assert_ne!(revision(&original), revision(&renamed));
    assert_ne!(
        migration_review_revision(compiled_action(&original)),
        migration_review_revision(compiled_action(&renamed)),
    );
    #[cfg(feature = "runtime")]
    {
        let change_set = compiled_registry_change_set(&original, &renamed, "previous");
        assert_eq!(
            change_set.changes.len(),
            1,
            "expected only ActionChanged, got {:?}",
            change_set.changes
        );
        let change = &change_set.changes[0];
        assert_eq!(change.code, CompiledRegistryChangeCode::ActionChanged);
        assert_eq!(
            change.class,
            CompiledRegistryChangeClass::AccessOrDisclosureChange
        );
        assert_eq!(change.target.kind, CompiledRegistryChangeTargetKind::Action);
        assert_eq!(change.target.record_type_id, None);
        assert_eq!(change.target.member_id.as_deref(), Some("file-application"));
        assert_eq!(
            change_set_to_applicable_migration_plan(&change_set).err(),
            Some(PackageError::MigrationPlan),
            "changing a guard id and matching attestation must require migration review"
        );
    }
}

#[test]
fn rewording_an_attestation_source_label_leaves_revisions_and_migration_unchanged() {
    let original = compile(&project()).expect("guarded filing compiles");
    let mut reworded_source = project();
    reworded_source["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["sourceLabel"] = json!("Institutional portal sign-in");
    let reworded = compile(&reworded_source).expect("reworded attestation compiles");

    assert_eq!(
        proposal_policy(&reworded).permissions[0].attests[0].source_label,
        "Institutional portal sign-in"
    );
    assert_eq!(
        proposal_policy(&reworded).permissions[0].attests[0].guard,
        "applicant-identity"
    );
    assert_ne!(original.revision(), reworded.revision());
    assert_eq!(revision(&original), revision(&reworded));
    assert_eq!(
        migration_review_revision(compiled_action(&original)),
        migration_review_revision(compiled_action(&reworded)),
    );
    #[cfg(feature = "runtime")]
    assert_no_action_change(&original, &reworded);
}

#[test]
fn an_identity_guard_requires_one_direct_subject_input() {
    let mut absent = project();
    absent["actions"]["file-application"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    refused(&absent, "breg.proposal.submit-guard-subject-invalid");

    let mut record_field = project();
    record_field["actions"]["file-application"]["execution"]["proposal"]["subject"] =
        json!({"input":"application","field":"applicant"});
    refused(&record_field, "breg.proposal.submit-guard-subject-invalid");

    let mut empty = project();
    empty["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]["identity"] =
        json!([]);
    refused(&empty, "breg.proposal.submit-guards-bounds");
}

#[test]
fn every_submit_grant_attests_each_declared_guard_once() {
    let mut missing = project();
    missing["accessProfiles"]["portal"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("attests");
    refused(&missing, "breg.proposal.submit-attestation-missing");

    let mut unknown = project();
    unknown["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]["guard"] =
        json!("other-identity");
    refused(&unknown, "breg.proposal.attestation-guard-unknown");

    let mut duplicate_reference = project();
    let attestation = duplicate_reference["accessProfiles"]["portal"]["permissions"]["proposals"]
        [0]["attests"][0]
        .clone();
    duplicate_reference["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"]
        .as_array_mut()
        .unwrap()
        .push(attestation);
    refused(&duplicate_reference, "breg.proposal.attestation-duplicate");

    let mut duplicate_declaration = project();
    let guard = duplicate_declaration["actions"]["file-application"]["execution"]["proposal"]
        ["submitGuards"]["identity"][0]
        .clone();
    duplicate_declaration["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"]
        .as_array_mut()
        .unwrap()
        .push(guard);
    refused(
        &duplicate_declaration,
        "breg.proposal.submit-guard-duplicate",
    );

    let mut explicitly_empty = project();
    explicitly_empty["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"] =
        json!([]);
    refused(&explicitly_empty, "config.invalid-value");
}

#[test]
fn peer_guard_ids_and_labels_follow_authored_identifier_conventions() {
    let mut lookalike_ids = project();
    lookalike_ids["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"] = json!([
        {"id":"applicant-identity","label":"Primary identity"},
        {"id":"applicant_identity","label":"Other identity"}
    ]);
    let bytes = serde_json::to_vec(&lookalike_ids).unwrap();
    let report = read_project_yaml("registry.json", &bytes).unwrap_err();
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.proposal-submit-guard.id-collision")
        .expect("lookalike guard ids are refused");
    assert_eq!(
        diagnostic.path,
        "/actions/file-application/execution/proposal/submitGuards/identity/1/id"
    );
    assert_eq!(diagnostic.related.len(), 1);
    assert_eq!(
        diagnostic.related[0].path,
        "/actions/file-application/execution/proposal/submitGuards/identity/0/id"
    );
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    assert!(diagnostic.related[0].line.is_some());

    let mut equivalent_labels = project();
    equivalent_labels["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"] = json!([
        {"id":"primary-identity","label":"Café"},
        {"id":"secondary-identity","label":"CA\u{200b}FÉ"}
    ]);
    let bytes = serde_json::to_vec(&equivalent_labels).unwrap();
    let decoded = read_project_yaml("registry.json", &bytes).unwrap();
    let warnings = decoded.document.warnings();
    let warning = warnings
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.proposal-submit-guard.duplicate-label")
        .expect("equivalent guard labels warn");
    assert_eq!(
        warning.path,
        "/actions/file-application/execution/proposal/submitGuards/identity/1/label"
    );
    assert_eq!(warning.related.len(), 1);
    assert_eq!(
        warning.related[0].path,
        "/actions/file-application/execution/proposal/submitGuards/identity/0/label"
    );
    assert!(warning.source.as_ref().unwrap().line.is_some());
    assert!(warning.related[0].line.is_some());
}

#[test]
fn guard_and_attestation_counts_share_the_compiled_bound() {
    let mut over_limit = project();
    let guards = (0..=registry_breg::contract::MAXIMUM_SUBMIT_IDENTITY_GUARDS)
        .map(|index| {
            json!({
                "id":format!("identity-{index}"),
                "label":format!("Identity {index}")
            })
        })
        .collect::<Vec<_>>();
    let attestations = (0..=registry_breg::contract::MAXIMUM_SUBMIT_IDENTITY_GUARDS)
        .map(|index| {
            json!({
                "guard":format!("identity-{index}"),
                "sourceLabel":"Portal sign-in"
            })
        })
        .collect::<Vec<_>>();
    over_limit["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"] = json!(guards);
    over_limit["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"] =
        json!(attestations);
    refused(&over_limit, "breg.proposal.submit-guards-bounds");
    refused(&over_limit, "breg.proposal.attestation-bounds");
}

#[test]
fn only_bounded_human_or_service_profiles_without_task_grants_attest() {
    let mut human = project();
    human["accessProfiles"]["portal"]["actorKind"] = json!("human");
    compile(&human).expect("a bounded human profile may attest");

    let mut implicit_kind = project();
    implicit_kind["accessProfiles"]["portal"]
        .as_object_mut()
        .unwrap()
        .remove("actorKind");
    refused(&implicit_kind, "breg.proposal.attestation-grant-invalid");

    let mut agent = project();
    agent["accessProfiles"]["portal"]["actorKind"] = json!("agent");
    refused(&agent, "breg.proposal.attestation-grant-invalid");

    let mut task_grant = project();
    task_grant["accessProfiles"]["portal"]["actorKind"] = json!("agent");
    task_grant["accessProfiles"]["portal"]["requiredPurposes"] = json!(["casework"]);
    task_grant["accessProfiles"]["portal"]["taskGrant"] =
        json!({"sourceIssuer":"https://casework.example"});
    refused(&task_grant, "breg.proposal.attestation-grant-invalid");

    let mut open = project();
    open["accessProfiles"]["portal"]
        .as_object_mut()
        .unwrap()
        .remove("requesterClients");
    for grant_kind in ["actions", "proposals"] {
        open["accessProfiles"]["portal"]["permissions"][grant_kind][0]["targets"][0]
            ["rowBoundaries"] = json!([{
            "field":"applicant",
            "claim":"registry_principal",
            "operator":"equals"
        }]);
    }
    refused(&open, "breg.proposal.attestation-grant-invalid");

    let mut without_submit = project();
    without_submit["accessProfiles"]["portal"]["permissions"]["proposals"][0]["operations"] =
        json!(["get"]);
    without_submit["accessProfiles"]["portal"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("submitsFor");
    refused(&without_submit, "breg.proposal.attestation-grant-invalid");
}

#[test]
fn guard_and_source_labels_are_display_text_with_frozen_bounds() {
    let mut blank_guard = project();
    blank_guard["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"][0]["label"] = json!("  ");
    refused(&blank_guard, "breg.proposal.submit-guard-label-invalid");

    let mut blank_source = project();
    blank_source["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["sourceLabel"] = json!("\t");
    refused(&blank_source, "breg.proposal.attestation-label-invalid");

    let mut long_source = project();
    long_source["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["sourceLabel"] =
        json!("a".repeat(registry_breg::contract::MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES + 1));
    refused(&long_source, "breg.proposal.attestation-label-invalid");
}

#[test]
fn the_guard_and_attestation_shapes_are_closed() {
    let mut guard_member = project();
    guard_member["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"][0]["kind"] = json!("identity");
    refused(&guard_member, "config.unknown-key");

    let mut attestation_member = project();
    attestation_member["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["basis"] = json!("attested");
    refused(&attestation_member, "config.unknown-key");
}

#[cfg(feature = "schema")]
#[test]
fn the_authoring_schema_exposes_the_closed_bounded_shapes() {
    let schemas = registry_breg::schema::documents().unwrap();
    let schema: Value = serde_json::from_str(&schemas["registry-project.schema.json"]).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let source = project();
    assert!(validator.is_valid(&source));

    let mut empty = source.clone();
    empty["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]["identity"] =
        json!([]);
    assert!(!validator.is_valid(&empty));

    let mut too_many = source.clone();
    let guard = too_many["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]
        ["identity"][0]
        .clone();
    too_many["actions"]["file-application"]["execution"]["proposal"]["submitGuards"]["identity"] =
        json!(vec![
            guard;
            registry_breg::contract::MAXIMUM_SUBMIT_IDENTITY_GUARDS
                + 1
        ]);
    assert!(!validator.is_valid(&too_many));

    let mut open_attestation = source;
    open_attestation["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"][0]
        ["basis"] = json!("attested");
    assert!(!validator.is_valid(&open_attestation));

    let mut empty_attestations = project();
    empty_attestations["accessProfiles"]["portal"]["permissions"]["proposals"][0]["attests"] =
        json!([]);
    assert!(!validator.is_valid(&empty_attestations));
}
