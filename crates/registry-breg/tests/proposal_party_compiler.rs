// SPDX-License-Identifier: Apache-2.0

//! A Proposal grant is bound to a party: the owner who filed it or the
//! subject it is about. The Action names where the subject comes from.

use registry_breg::contract::parse_module_json;
use registry_breg::model::{CompiledActionExecution, ProposalOperation, ProposalParty};
use registry_breg::{compile_project, parse_project_json, CompileFailure, CompileProfile};
use serde_json::{json, Value};

fn targets() -> Value {
    json!([{"recordType":"licence","rowBoundaries":"unrestricted"}])
}

/// A licence register. `desk` files for citizens; `citizen` files for
/// itself and follows Proposals filed about it.
fn project() -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1","kind":"BRegProject",
        "project":{"id":"party-rule","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://party-rule.example.test"},
        "datasets":{"licences": {}},
        "recordTypes":{
            "licence": {"route":"licences","primaryDataset":"licences","mutationMode":"mutable","classification":"internal",
                "batch":{"maximumItems":3,"maximumBytes":8192},"mutationPolicy":{"patch":"proposal-required"},
                "fields":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"},
                    {"id":"grade","type":"int64","required":false,"classification":"internal"}]}},
        "actions":{
            "apply-for-licence": {"execution":{"mode":"proposal","proposal":{
                    "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"},
                    "subject":{"input":"holder"}}},
                "inputs":[
                    {"id":"licence","type":"reference","target":"licence","required":true,"classification":"internal"},
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"},
                    {"id":"grade","type":"int64","required":false,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"stated","target":{"fromInput":"licence"},"operation":"patch",
                    "set":{"statement":{"fromInput":"statement"}}}]}}},
        "accessProfiles":{
            "desk": {"principalClaim":"registry_principal","requiredScopes":["licence:desk"],"actorKind":"human",
                "permissions":{
                    "actions":[{"action":"apply-for-licence","operations":["start"],"targets":targets()}],
                    "proposals":[{"action":"apply-for-licence","party":"owner","submitsFor":"anyone",
                        "operations":["get","list","edit","submit","cancel"],
                        "readableInputs":["licence","holder","statement","grade"],"targets":targets()}]}},
            "citizen": {"principalClaim":"registry_principal","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{
                    "actions":[{"action":"apply-for-licence","operations":["start"],"targets":targets()}],
                    "proposals":[
                        {"action":"apply-for-licence","party":"owner",
                            "operations":["get","list","edit","submit","cancel"],
                            "readableInputs":["licence","holder","statement","grade"],"targets":targets()},
                        {"action":"apply-for-licence","party":"subject",
                            "operations":["get","list","cancel"],
                            "readableInputs":["holder","statement"],"targets":targets()}]}}}
    })
}

fn citizen_entries(project: &mut Value) -> &mut Value {
    &mut project["accessProfiles"]["citizen"]["permissions"]["proposals"]
}

fn compile(value: &Value) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(value).expect("project serializes"))?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn refused(value: &Value, code: &str) -> registry_breg::Diagnostic {
    let failure = match compile(value) {
        Ok(_) => panic!("project compiled; expected {code}"),
        Err(failure) => failure,
    };
    failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .cloned()
        .unwrap_or_else(|| panic!("expected {code}: {:?}", failure.diagnostics()))
}

fn proposal_policy(
    registry: &registry_breg::CompiledRegistry,
) -> &registry_breg::model::CompiledProposalPolicy {
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "apply-for-licence")
        .expect("action compiled");
    match &action.execution {
        CompiledActionExecution::Proposal { proposal } => proposal,
        CompiledActionExecution::Immediate => panic!("proposal execution"),
    }
}

fn revision(registry: &registry_breg::CompiledRegistry) -> String {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "apply-for-licence")
        .expect("action compiled")
        .definition_revision
        .clone()
}

#[test]
fn owner_and_subject_entries_compile_for_one_profile() {
    let registry = compile(&project()).expect("party grants compile");
    let policy = proposal_policy(&registry);
    let citizen = policy
        .permissions
        .iter()
        .filter(|grant| grant.profile_id == "citizen")
        .map(|grant| grant.party)
        .collect::<Vec<_>>();
    assert_eq!(
        citizen,
        [Some(ProposalParty::Owner), Some(ProposalParty::Subject)]
    );
    let desk = policy
        .permissions
        .iter()
        .find(|grant| grant.profile_id == "desk")
        .expect("desk grant");
    assert!(desk.submits_for_anyone);
    assert!(!policy.permissions[1].submits_for_anyone);
    let subject = policy.subject.as_ref().expect("subject compiled");
    assert_eq!(subject.input, "holder");
    assert_eq!(subject.field, None);
}

#[test]
fn the_removed_ownership_key_names_party_owner() {
    let mut project = project();
    let entry = &mut project["accessProfiles"]["desk"]["permissions"]["proposals"][0];
    entry.as_object_mut().unwrap().remove("party");
    entry["ownership"] = json!("caller");
    let report = registry_breg::contract::read_project_yaml(
        "registry.yaml",
        &serde_json::to_vec(&project).unwrap(),
    )
    .unwrap_err();
    let removed = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.removed-key")
        .unwrap_or_else(|| panic!("{report:?}"));
    let rendered = format!("{removed:?}");
    assert!(rendered.contains("party: owner"), "{rendered}");
}

#[test]
fn declaring_a_subject_changes_the_action_revision() {
    let with_subject = revision(&compile(&project()).expect("compiles"));
    let mut without = project();
    without["actions"]["apply-for-licence"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    for profile in ["desk", "citizen"] {
        let entries = without["accessProfiles"][profile]["permissions"]["proposals"]
            .as_array_mut()
            .unwrap();
        entries.retain(|entry| entry["party"] != "subject");
        for entry in entries {
            entry.as_object_mut().unwrap().remove("submitsFor");
        }
    }
    let without = revision(&compile(&without).expect("compiles without subject"));
    assert_ne!(with_subject, without);
}

#[test]
fn the_field_form_compiles_against_a_reference_input() {
    let mut project = project();
    project["actions"]["apply-for-licence"]["execution"]["proposal"]["subject"] =
        json!({"input":"licence","field":"holder"});
    let registry = compile(&project).expect("field form compiles");
    let subject = proposal_policy(&registry).subject.clone().expect("subject");
    assert_eq!(subject.input, "licence");
    assert_eq!(subject.field.as_deref(), Some("holder"));
}

#[test]
fn a_subject_entry_needs_a_declared_subject() {
    let mut project = project();
    project["actions"]["apply-for-licence"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    project["accessProfiles"]["desk"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("submitsFor");
    let diagnostic = refused(&project, "breg.proposal.subject-undeclared");
    assert!(diagnostic.path.contains("citizen"), "{diagnostic:?}");
}

#[test]
fn the_subject_input_must_be_declared_required_and_typed() {
    let subject = |value: Value| {
        let mut project = project();
        project["actions"]["apply-for-licence"]["execution"]["proposal"]["subject"] = value;
        project
    };
    refused(
        &subject(json!({"input":"nobody"})),
        "breg.proposal.subject-input-unknown",
    );
    refused(
        &subject(json!({"input":"grade"})),
        "breg.proposal.subject-input-type",
    );
    refused(
        &subject(json!({"input":"statement"})),
        "breg.proposal.subject-input-optional",
    );
    // A reference input names a record, not a person, without a field.
    refused(
        &subject(json!({"input":"licence"})),
        "breg.proposal.subject-input-type",
    );
    // The field form reads through a reference input only.
    refused(
        &subject(json!({"input":"holder","field":"holder"})),
        "breg.proposal.subject-input-type",
    );
}

#[test]
fn the_subject_field_must_be_a_plaintext_string_of_the_referenced_type() {
    let field = |name: &str| {
        let mut project = project();
        project["actions"]["apply-for-licence"]["execution"]["proposal"]["subject"] =
            json!({"input":"licence","field":name});
        project
    };
    refused(&field("grade"), "breg.proposal.subject-field-type");
    refused(&field("missing"), "breg.proposal.subject-field-type");
}

#[test]
fn a_subject_entry_holds_only_the_follower_operations() {
    for operation in [
        "edit",
        "submit",
        "revise",
        "rebase",
        "apply",
        "retry",
        "get-review-context",
    ] {
        let mut project = project();
        citizen_entries(&mut project)[1]["operations"] = json!(["get", operation]);
        let diagnostic = refused(&project, "breg.proposal.subject-operation-forbidden");
        assert!(diagnostic.message.contains(operation), "{diagnostic:?}");
    }
    let mut project = project();
    citizen_entries(&mut project)[1]["operations"] = json!([
        "get",
        "list",
        "get-review-status",
        "answer",
        "add",
        "cancel"
    ]);
    compile(&project).expect("every follower operation compiles");
}

#[test]
fn a_profile_holds_one_entry_per_party_and_no_unbound_entry_beside_them() {
    let mut duplicate = project();
    let owner = citizen_entries(&mut duplicate)[0].clone();
    citizen_entries(&mut duplicate)
        .as_array_mut()
        .unwrap()
        .push(owner);
    let diagnostic = refused(&duplicate, "breg.proposal.permission-invalid");
    assert!(diagnostic.message.contains("owner"), "{diagnostic:?}");

    let mut mixed = project();
    citizen_entries(&mut mixed)[0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    let diagnostic = refused(&mixed, "breg.proposal.permission-invalid");
    assert!(diagnostic.message.contains("party"), "{diagnostic:?}");
}

#[test]
fn submits_for_needs_submit_and_a_declared_subject() {
    let mut without_submit = project();
    without_submit["accessProfiles"]["desk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "cancel"]);
    refused(&without_submit, "breg.proposal.submits-for-invalid");

    let mut without_subject = project();
    without_subject["actions"]["apply-for-licence"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    citizen_entries(&mut without_subject)
        .as_array_mut()
        .unwrap()
        .truncate(1);
    refused(&without_subject, "breg.proposal.submits-for-invalid");
}

#[test]
fn a_subject_entry_is_for_people() {
    for kind in ["service", "agent"] {
        let mut project = project();
        project["accessProfiles"]["citizen"]["actorKind"] = json!(kind);
        citizen_entries(&mut project)
            .as_array_mut()
            .unwrap()
            .remove(0);
        project["accessProfiles"]["citizen"]["permissions"]["actions"] = json!([]);
        let diagnostic = refused(&project, "breg.proposal.permission-invalid");
        assert!(diagnostic.message.contains("subject"), "{diagnostic:?}");
    }
}

#[test]
fn an_open_profile_with_a_subject_entry_uses_sub() {
    let mut project = project();
    // A follower that writes nothing, so only the principal rule applies.
    project["accessProfiles"]["citizen"]["requiredScopes"] = json!("unrestricted");
    project["accessProfiles"]["citizen"]["permissions"]["actions"] = json!([]);
    citizen_entries(&mut project)
        .as_array_mut()
        .unwrap()
        .remove(0);
    citizen_entries(&mut project)[0]["operations"] = json!(["get", "list"]);
    refused(&project, "breg.access.open-subject-principal-not-sub");
    project["accessProfiles"]["citizen"]["principalClaim"] = json!("sub");
    compile(&project).expect("an open subject profile on sub compiles");
}

#[test]
fn review_progress_is_open_to_either_party() {
    let mut project = project();
    project["reviewAuthorities"] =
        json!({"licensing": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    project["actions"]["apply-for-licence"]["execution"]["proposal"]["review"] = json!({"type":"required","authority":"licensing","source":"licence-applications","policy":{"id":"licence-review"}});
    for index in [0, 1] {
        let entry = &mut citizen_entries(&mut project)[index];
        entry["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("get-review-status"));
        entry["readableReviewProgress"] = json!(true);
    }
    let registry = compile(&project).expect("either party may read review progress");
    assert!(proposal_policy(&registry)
        .permissions
        .iter()
        .filter(|grant| grant.profile_id == "citizen")
        .all(|grant| grant.readable_review_progress
            && grant
                .operations
                .contains(&ProposalOperation::GetReviewStatus)));
}

#[test]
fn a_compiled_grant_from_an_earlier_package_keeps_its_meaning() {
    let registry = compile(&project()).expect("compiles");
    let mut owner = serde_json::to_value(&proposal_policy(&registry).permissions[0]).unwrap();
    assert_eq!(owner["party"], "owner");
    owner.as_object_mut().unwrap().remove("party");
    let mut staff = owner.clone();
    owner["ownership"] = json!("caller");
    staff["ownership"] = Value::Null;
    let owner: registry_breg::model::CompiledProposalPermission =
        serde_json::from_value(owner).expect("a stored owner grant loads");
    let staff: registry_breg::model::CompiledProposalPermission =
        serde_json::from_value(staff).expect("a stored unbound grant loads");
    assert_eq!(owner.party, Some(ProposalParty::Owner));
    assert_eq!(staff.party, None);
    assert_eq!(
        serde_json::to_value(&owner).unwrap()["party"],
        "owner",
        "a loaded grant serializes under its current name"
    );
}

/// The field-form project with a `district` on each licence and an `editor`
/// profile whose record grant may Patch `holder` under `rows`.
fn field_subject_with_editor(rows: Value) -> Value {
    let mut project = project();
    project["recordTypes"]["licence"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"district","type":"string","maximumLength":32,"required":false,"classification":"internal"}));
    project["actions"]["apply-for-licence"]["execution"]["proposal"]["subject"] =
        json!({"input":"licence","field":"holder"});
    project["accessProfiles"]["editor"] = json!({"principalClaim":"registry_principal","requiredScopes":["licence:edit"],
        "actorKind":"human","permissions":{"records":[{"recordType":"licence","operations":["get","patch"],
            "readableFields":["holder","district"],"writableFields":["holder"],"rowBoundaries":rows}]}});
    project
}

#[test]
fn a_bounded_writer_cannot_choose_who_a_subject_field_names() {
    let diagnostic = refused(
        &field_subject_with_editor(
            json!([{"field":"district","claim":"district","operator":"equals"}]),
        ),
        "breg.proposal.subject-field-write",
    );
    assert!(
        diagnostic.path.contains("editor") && diagnostic.path.contains("licence"),
        "{diagnostic:?}"
    );
    // An unrestricted writer is trusted to decide who a Record is about.
    compile(&field_subject_with_editor(json!("unrestricted")))
        .expect("an unrestricted writer of the subject field compiles");
    // A writer bounded to rows that name themselves can only name themselves.
    compile(&field_subject_with_editor(json!([
        {"field":"holder","claim":"registry_principal","operator":"equals"}
    ])))
    .expect("a writer bounded on the subject field by its own principal compiles");
}

#[test]
fn module_writers_can_be_bounded_by_their_own_principal_claim() {
    for collection in ["recordTypes", "extendRecordTypes"] {
        let rows = json!([{"field":"holder","claim":"module_principal","operator":"equals"}]);
        let mut project = field_subject_with_editor(rows.clone());
        project["accessProfiles"]
            .as_object_mut()
            .unwrap()
            .remove("editor");
        project["modules"] = json!({"core":{"version":"1"}});

        let mut record = if collection == "recordTypes" {
            project["recordTypes"]
                .as_object_mut()
                .unwrap()
                .remove("licence")
                .unwrap()
        } else {
            json!({})
        };
        record["accessProfiles"] = json!({"module-editor": {
            "principalClaim":"module_principal", "requiredScopes":["licence:edit"],
            "actorKind":"human", "operations":["get","patch"],
            "readableFields":["holder"], "writableFields":["holder"], "rowBoundaries":rows
        }});
        let mut module = json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1alpha1",
            "kind":"BRegModule", "id":"core", "version":"1"
        });
        module[collection] = json!({"licence":record});

        let project = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
        let module = parse_module_json(&serde_json::to_vec(&module).unwrap()).unwrap();
        let compiled = compile_project(&project, &[module], CompileProfile::Authoring)
            .unwrap_or_else(|failure| {
                panic!("a principal-bound module grant in {collection} compiles: {failure:?}")
            });
        assert_eq!(
            compiled.entities()["licence"].access_profiles["module-editor"].principal_claim,
            "module_principal"
        );
    }
}

#[test]
fn a_bounded_immediate_action_cannot_set_a_subject_field() {
    let mut project = field_subject_with_editor(json!("unrestricted"));
    // Immediate writes need a Record type without reviewed change control.
    project["recordTypes"]["licence"]
        .as_object_mut()
        .unwrap()
        .remove("mutationPolicy");
    project["actions"]["reassign-licence"] = json!({"execution":{"mode":"immediate"},
        "inputs":[
            {"id":"licence","type":"reference","target":"licence","required":true,"classification":"internal"},
            {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"reassigned","target":{"fromInput":"licence"},"operation":"patch",
            "set":{"holder":{"fromInput":"holder"}}}]}});
    project["accessProfiles"]["editor"]["permissions"]["actions"] = json!([{"action":"reassign-licence",
        "operations":["invoke"],"results":[],
        "targets":[{"recordType":"licence","rowBoundaries":[{"field":"district","claim":"district","operator":"equals"}]}]}]);
    let diagnostic = refused(&project, "breg.proposal.subject-field-write");
    assert!(
        diagnostic.path.contains("reassign-licence"),
        "{diagnostic:?}"
    );
    project["accessProfiles"]["editor"]["permissions"]["actions"][0]["targets"][0]
        ["rowBoundaries"] = json!("unrestricted");
    compile(&project).expect("an unrestricted Action grant may set the subject field");
}

#[test]
fn the_input_form_puts_no_rule_on_record_writers() {
    let mut project = field_subject_with_editor(
        json!([{"field":"district","claim":"district","operator":"equals"}]),
    );
    project["actions"]["apply-for-licence"]["execution"]["proposal"]["subject"] =
        json!({"input":"holder"});
    compile(&project).expect("only a designating field is authority-bearing");
}

/// A Proposal Action that patches `holder` from an input, started and
/// submitted by the citizen under targets bounded by district.
fn self_reassign(review: Value, application: Value) -> Value {
    let district = json!([{"field":"district","claim":"district","operator":"equals"}]);
    let mut project = field_subject_with_editor(json!("unrestricted"));
    project["actions"]["self-reassign"] = json!({"execution":{"mode":"proposal","proposal":{
            "review":review,"application":application,"retention":{"mode":"retain"}}},
        "inputs":[
            {"id":"licence","type":"reference","target":"licence","required":true,"classification":"internal"},
            {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"reassigned","target":{"fromInput":"licence"},"operation":"patch",
            "set":{"holder":{"fromInput":"holder"}}}]}});
    project["accessProfiles"]["citizen"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"self-reassign","operations":["start"],
            "targets":[{"recordType":"licence","rowBoundaries":district.clone()}]}));
    project["accessProfiles"]["citizen"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"action":"self-reassign","party":"owner","operations":["get","edit","submit"],
            "readableInputs":["licence","holder"],
            "targets":[{"recordType":"licence","rowBoundaries":district}]}),
        );
    project
}

#[test]
fn a_proposal_applied_with_no_one_in_the_loop_cannot_set_a_subject_field() {
    let diagnostic = refused(
        &self_reassign(json!({"type":"none"}), json!({"mode":"automatic"})),
        "breg.proposal.subject-field-write",
    );
    assert!(diagnostic.path.contains("self-reassign"), "{diagnostic:?}");
    // A person applies it, or a reviewer decides it.
    compile(&self_reassign(
        json!({"type":"none"}),
        json!({"mode":"manual"}),
    ))
    .expect("a manually applied Proposal may set the subject field");
    let mut reviewed = self_reassign(
        json!({"type":"required","authority":"licensing","source":"licence-applications","policy":{"id":"licence-review"}}),
        json!({"mode":"automatic"}),
    );
    reviewed["reviewAuthorities"] =
        json!({"licensing": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    compile(&reviewed).expect("a reviewed Proposal may set the subject field");
}
