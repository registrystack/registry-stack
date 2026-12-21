// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};

use super::*;
use crate::contract::ModuleAssetSource;
use crate::package::compiled_registry_change_set;
use crate::{compile_project_with_assets, parse_project_json, CompileProfile};

pub(crate) const ACTION: &str = "rename-item";

pub(crate) fn source() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1", "kind": "BRegProject",
        "project": {"id": "open-work", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://authoring.example.test"},
        "datasets": {"test-dataset": {}},
        "recordTypes": {
            "item": {"primaryDataset": "test-dataset", "route": "items", "mutationMode": "mutable",
                "mutationPolicy": {"patch": "proposal-required"},
                "fields": [
                    {"id": "label", "type": "string", "minimumLength": 3, "maximumLength": 40,
                        "required": true, "classification": "internal"},
                    {"id": "category", "type": "reference", "target": "category",
                        "classification": "internal"}
                ]},
            "category": {"primaryDataset": "test-dataset", "route": "categories",
                "mutationMode": "mutable",
                "fields": [{"id": "name", "type": "string", "maximumLength": 40,
                    "required": true, "classification": "internal"}]}
        },
        "reviewAuthorities": {
            "casework": {"protocol": "id.registrystack.org/protocols/review/v1"},
            "secondary-casework": {"protocol": "id.registrystack.org/protocols/review/v1"}
        },
        "actions": {ACTION: {
            "execution": {"mode": "proposal", "proposal": {
                "review": {"type": "required", "authority": "casework",
                    "source": "registry-proposals", "policy": {"id": "rename-review"}},
                "application": {"mode": "automatic", "maximumAttempts": 3},
                "retention": {"mode": "retain"},
                "reviewContext": {"id": "rename-context",
                    "fields": {"newLabel": {"type": "input", "input": "label"}}},
                "subject": {"input": "label"}
            }},
            "inputs": [
                {"id": "item", "apiName": "itemId", "type": "reference", "target": "item",
                    "required": true, "classification": "internal"},
                {"id": "label", "apiName": "newLabel", "type": "string", "minimumLength": 3,
                    "maximumLength": 40, "required": true, "classification": "internal"}
            ],
            "plan": {"type": "fixed", "effects": [{"id": "renamed",
                "target": {"fromInput": "item"}, "operation": "patch",
                "set": {"label": {"fromInput": "label"}}}]}
        }},
        "accessProfiles": {"operator": {"default": true, "principalClaim": "principal",
            "actorKind": "human", "requiredScopes": ["item.rename"],
            "permissions": {
                "actions": [{"action": ACTION, "operations": ["start"],
                    "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}],
                    "results": ["renamed"]}],
                "proposals": [{"action": ACTION,
                    "operations": ["get", "edit", "submit", "cancel", "apply"],
                    "readableInputs": ["item", "label"],
                    "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]}]
            }}}
    })
}

fn evidence_contract_asset() -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: "evidence/contracts.json".into(),
        bytes: include_bytes!(
            "../../../../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json"
        )
        .to_vec(),
    }
}

pub(crate) fn with_commit_evidence(mut value: Value) -> Value {
    value["evidenceProviders"] = json!({"provider": {"contracts": "evidence/contracts.json",
        "subjectResolution": "trusted-provider-exact-selector"}});
    value["actions"][ACTION]["commitGuards"] = json!({"evidence": [{
        "id": "commit-status",
        "provider": "provider",
        "requirement": "urn:example:farmer:status-v1",
        "subjects": {"farmer": {
            "profile": "farmer-number-v1",
            "selectors": {"farmer-number": {"type": "input", "input": "label"}},
        }},
        "when": {"output": "active", "equals": true},
        "maximumObservationAgeSeconds": 60,
    }]});
    value
}

pub(crate) fn compile(value: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap();
    compile_project_with_assets(
        &project,
        &[],
        &[evidence_contract_asset()],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn statement(mode: OpenWorkMode) -> OpenWorkStatement {
    OpenWorkStatement {
        action: ACTION.to_owned(),
        mode,
        revisions: None,
    }
}

fn classify_with(
    before: &Value,
    after: &Value,
    statements: &[OpenWorkStatement],
) -> BTreeMap<String, OpenWorkDecision> {
    let before = compile(before);
    let after = compile(after);
    let changes = compiled_registry_change_set(&before, &after, "prior-package").changes;
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", &before);
    classify_open_work(&baseline, &after, &changes, statements)
}

fn decision(before: &Value, after: &Value, statements: &[OpenWorkStatement]) -> OpenWorkDecision {
    let decisions = classify_with(before, after, statements);
    assert!(
        decisions.keys().all(|id| id == ACTION),
        "only the Action is classified: {decisions:?}"
    );
    decisions
        .get(ACTION)
        .cloned()
        .unwrap_or_else(|| panic!("the Action is classified: {decisions:?}"))
}

fn mutate(mutation: impl FnOnce(&mut Value)) -> Value {
    let mut value = source();
    mutation(&mut value);
    value
}

/// A change that needs a statement refuses without one, and passes with
/// either mode.
fn assert_needs_statement(before: &Value, after: &Value, expected: &OpenWorkChange, case: &str) {
    match decision(before, after, &[]) {
        OpenWorkDecision::Refused(OpenWorkRefusal::StatementRequired { changes }) => {
            assert!(changes.contains(expected), "{case}: {changes:?}");
        }
        other => panic!("{case}: {other:?}"),
    }
    assert_eq!(
        decision(
            before,
            after,
            &[statement(OpenWorkMode::ChooseContinueOrResubmit)]
        ),
        decision(before, after, &[]),
        "{case}: the draft placeholder states nothing"
    );
    assert_eq!(
        decision(before, after, &[statement(OpenWorkMode::Continue)]),
        OpenWorkDecision::Continue,
        "{case}"
    );
    assert_eq!(
        decision(before, after, &[statement(OpenWorkMode::Resubmit)]),
        OpenWorkDecision::Resubmit { revisions: None },
        "{case}"
    );
}

#[test]
fn every_change_code_has_one_bucket() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../../products/breg/generated/tools/migration-descriptor.v1alpha1.schema.json"
    ))
    .unwrap();
    let codes = schema["$defs"]["CompiledRegistryChangeCode"]["enum"]
        .as_array()
        .expect("the descriptor schema lists every change code");
    let mut buckets = BTreeMap::<String, Vec<String>>::new();
    for code in codes {
        let parsed: CompiledRegistryChangeCode = serde_json::from_value(code.clone()).unwrap();
        buckets
            .entry(format!("{:?}", open_work_code_bucket(parsed)))
            .or_default()
            .push(code.as_str().unwrap().to_owned());
    }
    assert_eq!(
        buckets.values().map(Vec::len).sum::<usize>(),
        codes.len(),
        "each code lands in exactly one bucket"
    );
    assert_eq!(buckets["ActionParts"], ["action-changed"]);
    assert_eq!(buckets["RecordTypeRemoved"], ["entity-removed"]);
    assert!(buckets["Carries"].contains(&"action-added".to_owned()));
    assert!(buckets["Carries"].contains(&"action-removed".to_owned()));
    assert!(buckets["Carries"].contains(&"access-profile-changed".to_owned()));
}

#[test]
fn plan_input_message_and_display_changes_need_no_statement() {
    let base = source();
    let cases: Vec<(&str, Value)> = vec![
        (
            "a Plan change",
            mutate(|s| {
                s["actions"][ACTION]["plan"]["effects"][0]["id"] = json!("relabelled");
                s["accessProfiles"]["operator"]["permissions"]["actions"][0]["results"] =
                    json!(["relabelled"]);
            }),
        ),
        (
            "an input change",
            mutate(|s| s["actions"][ACTION]["inputs"][1]["apiName"] = json!("replacementLabel")),
        ),
    ];
    for (case, after) in cases {
        assert_eq!(
            decision(&base, &after, &[]),
            OpenWorkDecision::NoStatementNeeded,
            "{case}"
        );
    }
    // A display change is no Action change at all.
    let display = mutate(|s| s["actions"][ACTION]["label"] = json!("Rename an item"));
    assert!(classify_with(&base, &display, &[]).is_empty());
}

/// Grants, retention, hooks, submit guards, review context and attachment
/// slots are read from the current package, so open Proposals carry across
/// them with no statement. The subject, promotions, consent issuer and every
/// member the classification does not name need one.
#[test]
fn carried_and_stated_proposal_members_follow_the_rule() {
    let base = source();
    let carried: Vec<(&str, Value)> = vec![
        (
            "a Proposal grant change",
            mutate(|s| {
                s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["operations"] =
                    json!(["get", "edit", "submit", "cancel"]);
            }),
        ),
        (
            "a retention change",
            mutate(|s| {
                s["actions"][ACTION]["execution"]["proposal"]["retention"]["mode"] =
                    json!("operator-erase");
            }),
        ),
        (
            "a review context change",
            mutate(|s| {
                s["actions"][ACTION]["execution"]["proposal"]["reviewContext"]["id"] =
                    json!("rename-review-context");
            }),
        ),
    ];
    for (case, after) in carried {
        assert_eq!(
            decision(&base, &after, &[]),
            OpenWorkDecision::NoStatementNeeded,
            "{case}"
        );
    }
    let subject = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["subject"] =
            json!({"input": "item", "field": "label"});
    });
    assert_needs_statement(
        &base,
        &subject,
        &OpenWorkChange::Other("execution.proposal.subject".to_owned()),
        "a subject change",
    );
}

#[test]
fn promotion_changes_need_a_statement() {
    let with_slots = |promoted: bool, effect: &str| {
        mutate(|s| {
            s["recordTypes"]["item"]["attachments"] = json!([{
                "id": "evidence", "maximumBytes": 64, "contentTypes": ["text/plain"],
                "classification": "internal", "writeOnce": true}]);
            let action = &mut s["actions"][ACTION];
            action["execution"]["proposal"]["attachments"] = json!([{
                "id": "document", "required": false, "maximumBytes": 64,
                "contentTypes": ["text/plain"], "classification": "internal"}]);
            let planned = &mut action["plan"]["effects"][0];
            planned["id"] = json!(effect);
            if promoted {
                planned["attachments"] = json!({"evidence": {"fromAttachment": "document"}});
            }
            s["accessProfiles"]["operator"]["permissions"]["actions"][0]["results"] =
                json!([effect]);
        })
    };
    let promoting = with_slots(true, "renamed");
    let plain = with_slots(false, "renamed");
    for (case, before, after) in [
        ("a removed promotion", &promoting, &plain),
        ("an added promotion", &plain, &promoting),
        (
            "a renamed promoting effect",
            &promoting,
            &with_slots(true, "relabelled"),
        ),
    ] {
        assert_needs_statement(
            before,
            after,
            &OpenWorkChange::Other("execution.proposal.promotions".to_owned()),
            case,
        );
    }
}

#[test]
fn commit_guard_changes_need_a_statement() {
    let base = source();
    let guarded = mutate(|s| {
        s["actions"][ACTION]["commitGuards"] = json!({"targets": [{
            "input": "item", "when": {"field": "label", "equals": "draft"},
            "reason": "item-not-draft", "label": "Only draft items can be renamed."
        }]});
    });
    assert_needs_statement(
        &base,
        &guarded,
        &OpenWorkChange::CommitGuards,
        "a commit guard",
    );
    let relabelled = {
        let mut value = guarded.clone();
        value["actions"][ACTION]["commitGuards"]["targets"][0]["label"] =
            json!("Draft items only.");
        value
    };
    assert!(
        classify_with(&guarded, &relabelled, &[]).is_empty(),
        "a guard label is display"
    );
}

#[test]
fn commit_evidence_rule_changes_need_a_statement() {
    let base = with_commit_evidence(source());
    let changed = {
        let mut value = base.clone();
        value["actions"][ACTION]["commitGuards"]["evidence"][0]["when"]["equals"] = json!(false);
        value
    };
    assert_needs_statement(
        &base,
        &changed,
        &OpenWorkChange::CommitEvidence,
        "an evidence rule",
    );
}

#[test]
fn review_pin_changes_need_a_statement() {
    let base = source();
    let pinned = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["review"]["policy"] = json!({
            "id": "rename-review",
            "version": "1",
            "digest": format!("sha256:{}", "1".repeat(64))
        });
    });
    assert_needs_statement(&base, &pinned, &OpenWorkChange::Review, "a review pin");
}

#[test]
fn an_application_policy_change_within_a_mode_needs_a_statement() {
    let attempts = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["application"]["maximumAttempts"] = json!(5);
    });
    assert_needs_statement(
        &source(),
        &attempts,
        &OpenWorkChange::Application,
        "the automatic attempts",
    );
}

/// A submission was accepted for one way of applying, so activation blocks
/// every open one across a switch and `continue` cannot be stated.
#[test]
fn switching_between_manual_and_automatic_application_refuses_continue() {
    let automatic = source();
    let manual = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["application"] = json!({"mode": "manual"});
    });
    for (before, after) in [(&automatic, &manual), (&manual, &automatic)] {
        let OpenWorkDecision::Refused(refusal) =
            decision(before, after, &[statement(OpenWorkMode::Continue)])
        else {
            panic!("`continue` across an application switch is refused");
        };
        assert_eq!(refusal.code(), "breg.migration.open-work-continue-refused");
        let message = refusal.message(ACTION);
        assert!(
            message.contains("switches between manual and automatic application"),
            "{message}"
        );
        let OpenWorkDecision::Refused(refusal) = decision(before, after, &[]) else {
            panic!("an application switch needs a statement");
        };
        assert_eq!(
            refusal.code(),
            "breg.migration.open-work-statement-required"
        );
        let message = refusal.message(ACTION);
        assert!(!message.contains("`openWork: continue`"), "{message}");
        assert_eq!(
            decision(before, after, &[statement(OpenWorkMode::Resubmit)]),
            OpenWorkDecision::Resubmit { revisions: None }
        );
    }
}

#[test]
fn identifier_allocation_switch_requires_every_submission_to_start_again() {
    let submit = source();
    let apply = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["allocateIdentifiers"] = json!("apply");
    });
    for (before, after) in [(&submit, &apply), (&apply, &submit)] {
        for statements in [vec![], vec![statement(OpenWorkMode::Continue)]] {
            let OpenWorkDecision::Refused(refusal) = decision(before, after, &statements) else {
                panic!("a timing switch requires resubmission");
            };
            let message = refusal.message(ACTION);
            assert!(message.contains("allocateIdentifiers"), "{message}");
            assert!(message.contains("resubmit"), "{message}");
            assert!(!message.contains("`openWork: continue`"), "{message}");
        }

        let mut selective = statement(OpenWorkMode::Resubmit);
        selective.revisions = Some(vec![format!("sha256:{}", "a".repeat(64))]);
        let OpenWorkDecision::Refused(refusal) = decision(before, after, &[selective]) else {
            panic!("a revision filter must not let earlier submissions continue");
        };
        let message = refusal.message(ACTION);
        assert!(message.contains("revisions"), "{message}");
        assert_eq!(
            decision(before, after, &[statement(OpenWorkMode::Resubmit)]),
            OpenWorkDecision::Resubmit { revisions: None }
        );
    }
}

#[test]
fn losing_the_previous_review_authority_cannot_allow_an_allocation_switch_to_continue() {
    let candidate = mutate(|s| {
        s["reviewAuthorities"]
            .as_object_mut()
            .unwrap()
            .remove("casework");
        let proposal = &mut s["actions"][ACTION]["execution"]["proposal"];
        proposal["review"]["authority"] = json!("secondary-casework");
        proposal["allocateIdentifiers"] = json!("apply");
    });
    assert!(matches!(
        decision(&source(), &candidate, &[statement(OpenWorkMode::Continue)]),
        OpenWorkDecision::Refused(OpenWorkRefusal::ContinueRefused { .. })
    ));
    assert!(matches!(
        decision(&source(), &candidate, &[statement(OpenWorkMode::Resubmit)]),
        OpenWorkDecision::BlockReviewAuthorityAbsent { .. }
    ));
}

/// `source` with the Action declared in the project, or in `module`. A
/// Proposal grant names only the project's own Actions, so neither has one.
fn compile_declared_in(module: Option<&str>) -> CompiledRegistry {
    let mut project = source();
    project["accessProfiles"]["operator"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("proposals");
    let modules = module
        .map(|id| {
            let actions = project.as_object_mut().unwrap().remove("actions").unwrap();
            let module = json!({
                "apiVersion": "id.registrystack.org/formats/breg/module/v1",
                "kind": "BRegModule", "id": id, "version": "1", "actions": actions,
            });
            crate::parse_module_json(&serde_json::to_vec(&module).unwrap()).unwrap()
        })
        .into_iter()
        .collect::<Vec<_>>();
    compile_project_with_assets(
        &parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap(),
        &modules,
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

/// Where an Action is declared is no part of its revision, so its open
/// submissions stand under the same revision and there is nothing to state.
#[test]
fn moving_an_action_to_another_module_needs_no_statement() {
    let project = compile_declared_in(None);
    let module = compile_declared_in(Some("items-module"));
    let other = compile_declared_in(Some("other-module"));
    for (before, after) in [(&project, &module), (&module, &project), (&module, &other)] {
        let revision = |registry| {
            compiled_action(registry, ACTION)
                .unwrap()
                .definition_revision
                .clone()
        };
        assert_eq!(revision(before), revision(after));
        let changes = compiled_registry_change_set(before, after, "prior-package").changes;
        assert!(
            changes
                .iter()
                .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
            "the move is an Action change: {changes:?}"
        );
        let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", before);
        assert_eq!(
            classify_open_work(&baseline, after, &changes, &[]).get(ACTION),
            Some(&OpenWorkDecision::NoStatementNeeded)
        );
        for mode in [OpenWorkMode::Continue, OpenWorkMode::Resubmit] {
            assert_eq!(
                classify_open_work(&baseline, after, &changes, &[statement(mode)]).get(ACTION),
                Some(&OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused))
            );
        }
    }
}

fn without_action(mut value: Value) -> Value {
    value["actions"] = json!({});
    value["accessProfiles"]["operator"]["permissions"] = json!({
        "records": [{"recordType": "item", "operations": ["get"],
            "rowBoundaries": "unrestricted", "readableFields": ["label"]}]
    });
    value
}

fn as_immediate() -> Value {
    mutate(|s| {
        s["actions"][ACTION]["execution"] = json!({"mode": "immediate"});
        s["recordTypes"]["item"]
            .as_object_mut()
            .unwrap()
            .remove("mutationPolicy");
        s["accessProfiles"]["operator"]["permissions"]["actions"][0]["operations"] =
            json!(["invoke"]);
        s["accessProfiles"]["operator"]["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("proposals");
    })
}

/// Activation refuses to remove an Action, or take it out of Proposal mode,
/// while any draft or submitted Proposal is open on it, so a statement has
/// nothing to decide, also when the review authority goes with the Action.
#[test]
fn an_action_the_successor_no_longer_runs_as_a_proposal_takes_no_statement() {
    let base = source();
    let without_authority = {
        let mut value = without_action(source());
        value["reviewAuthorities"]
            .as_object_mut()
            .unwrap()
            .remove("casework");
        value
    };
    for (case, after) in [
        ("removed", without_action(source())),
        ("removed with its review authority", without_authority),
        ("immediate", as_immediate()),
    ] {
        assert_eq!(classify_with(&base, &after, &[]), BTreeMap::new(), "{case}");
        for mode in [OpenWorkMode::Continue, OpenWorkMode::Resubmit] {
            assert_eq!(
                decision(&base, &after, &[statement(mode)]),
                OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused),
                "{case}"
            );
        }
    }
}

#[test]
fn a_removed_record_type_named_by_an_input_target_needs_resubmit() {
    let with_category_input = mutate(|s| {
        s["actions"][ACTION]["inputs"].as_array_mut().unwrap().push(
            json!({"id": "category", "apiName": "categoryId", "type": "reference",
                "target": "category", "classification": "internal"}),
        );
        s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["readableInputs"] =
            json!(["item", "label", "category"]);
        let category = json!({"recordType": "category", "rowBoundaries": "unrestricted"});
        for grant in ["actions", "proposals"] {
            s["accessProfiles"]["operator"]["permissions"][grant][0]["targets"]
                .as_array_mut()
                .unwrap()
                .push(category.clone());
        }
    });
    let without_category = mutate(|s| {
        s["recordTypes"].as_object_mut().unwrap().remove("category");
        s["recordTypes"]["item"]["fields"]
            .as_array_mut()
            .unwrap()
            .pop();
    });
    let removed = OpenWorkChange::TargetRecordTypeRemoved("category".to_owned());
    match decision(&with_category_input, &without_category, &[]) {
        OpenWorkDecision::Refused(OpenWorkRefusal::StatementRequired { changes }) => {
            assert!(changes.contains(&removed), "{changes:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        decision(
            &with_category_input,
            &without_category,
            &[statement(OpenWorkMode::Continue)]
        ),
        OpenWorkDecision::Refused(OpenWorkRefusal::ContinueRefused { change: removed })
    );
    assert_eq!(
        decision(
            &with_category_input,
            &without_category,
            &[statement(OpenWorkMode::Resubmit)]
        ),
        OpenWorkDecision::Resubmit { revisions: None }
    );
}

#[test]
fn an_absent_review_authority_blocks_whatever_the_statement_says() {
    let base = source();
    let moved = mutate(|s| {
        s["reviewAuthorities"]
            .as_object_mut()
            .unwrap()
            .remove("casework");
        s["actions"][ACTION]["execution"]["proposal"]["review"]["authority"] =
            json!("secondary-casework");
    });
    let blocked = OpenWorkDecision::BlockReviewAuthorityAbsent {
        authority: "casework".to_owned(),
    };
    for statements in [
        vec![],
        vec![statement(OpenWorkMode::Continue)],
        vec![statement(OpenWorkMode::Resubmit)],
    ] {
        assert_eq!(decision(&base, &moved, &statements), blocked);
    }
}

#[test]
fn a_statement_for_an_action_without_such_a_change_is_unused() {
    let base = source();
    let display = mutate(|s| s["actions"][ACTION]["label"] = json!("Rename an item"));
    for after in [base.clone(), display] {
        assert_eq!(
            decision(&base, &after, &[statement(OpenWorkMode::Continue)]),
            OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused)
        );
    }
    let unknown = OpenWorkStatement {
        action: "no-such-action".to_owned(),
        ..statement(OpenWorkMode::Resubmit)
    };
    assert_eq!(
        classify_with(&base, &base, &[unknown]).get("no-such-action"),
        Some(&OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused))
    );
}

#[test]
fn refusals_name_the_action_the_change_and_both_ways_forward() {
    let refusal = OpenWorkRefusal::StatementRequired {
        changes: vec![OpenWorkChange::Review],
    };
    assert_eq!(
        refusal.code(),
        "breg.migration.open-work-statement-required"
    );
    let message = refusal.message(ACTION);
    assert!(message.contains("`rename-item`"), "{message}");
    assert!(message.contains("review requirement"), "{message}");
    assert!(message.contains(OPEN_WORK_REMEDY), "{message}");
}

pub(crate) fn compiled_action<'a>(
    registry: &'a CompiledRegistry,
    id: &str,
) -> Option<&'a CompiledAction> {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == id)
}

/// The per-Action function the activation classifier calls agrees with
/// the change-list classification: an unchanged Action and a Plan or input
/// change need no statement, a commit guard change does, and an Action that
/// leaves Proposal mode has none to make.
/// Plan-time Evidence is part of the Plan, which open Proposals carry across
/// with no statement. The compiler refuses it on a Proposal Action today, so
/// the change is made on the compiled Action.
#[test]
fn a_plan_evidence_change_needs_no_statement() {
    let base = compile(&source());
    let before = compiled_action(&base, ACTION).expect("the Action compiles");
    let guarded = compile(&with_commit_evidence(source()));
    let capability = compiled_action(&guarded, ACTION)
        .expect("the Action compiles")
        .commit_evidence[0]
        .capability
        .clone();
    let mut after = before.clone();
    after.evidence = vec![capability];
    assert!(open_work_changes(before, &after).is_empty());
    assert_eq!(
        decide_open_work(&open_work_changes(before, &after), None),
        OpenWorkDecision::NoStatementNeeded
    );
}

#[test]
fn open_work_changes_compares_one_action_pair() {
    let base = compile(&source());
    let before = compiled_action(&base, ACTION).expect("the Action compiles");
    assert!(open_work_changes(before, before).is_empty());

    let plan_only = compile(&mutate(|s| {
        s["actions"][ACTION]["plan"]["effects"][0]["id"] = json!("relabelled");
        s["accessProfiles"]["operator"]["permissions"]["actions"][0]["results"] =
            json!(["relabelled"]);
    }));
    assert!(open_work_changes(before, compiled_action(&plan_only, ACTION).unwrap()).is_empty());

    let guarded = compile(&mutate(|s| {
        s["actions"][ACTION]["commitGuards"] = json!({"targets": [{
            "input": "item", "when": {"field": "label", "equals": "draft"},
            "reason": "item-not-draft", "label": "Only draft items can be renamed."
        }]});
    }));
    let changes = open_work_changes(before, compiled_action(&guarded, ACTION).unwrap());
    assert_eq!(
        changes.into_iter().collect::<Vec<_>>(),
        [OpenWorkChange::CommitGuards]
    );

    let immediate = compile(&as_immediate());
    let immediate = compiled_action(&immediate, ACTION).expect("the Action compiles");
    assert!(open_work_changes(before, immediate).is_empty());
    // An Immediate predecessor has no open Proposals to state anything for.
    assert!(open_work_changes(immediate, before).is_empty());
}

/// `decide_open_work` turns one Action's changes and its stated value into
/// the decision; the unchosen draft placeholder states nothing.
#[test]
fn decide_open_work_reads_the_stated_value() {
    let none = BTreeSet::new();
    assert_eq!(
        decide_open_work(&none, None),
        OpenWorkDecision::NoStatementNeeded
    );
    assert_eq!(
        decide_open_work(&none, Some(&statement(OpenWorkMode::Continue))),
        OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused)
    );
    let review = BTreeSet::from([OpenWorkChange::Review]);
    assert_eq!(
        decide_open_work(&review, Some(&statement(OpenWorkMode::Continue))),
        OpenWorkDecision::Continue
    );
    let revisions = vec![format!("sha256:{}", "a".repeat(64))];
    assert_eq!(
        decide_open_work(
            &review,
            Some(&OpenWorkStatement {
                revisions: Some(revisions.clone()),
                ..statement(OpenWorkMode::Resubmit)
            })
        ),
        OpenWorkDecision::Resubmit {
            revisions: Some(revisions)
        }
    );
    assert_eq!(
        decide_open_work(
            &review,
            Some(&statement(OpenWorkMode::ChooseContinueOrResubmit))
        ),
        decide_open_work(&review, None)
    );
}

/// A descriptor returns the statement it makes for an Action, and nothing
/// for an Action it does not name.
#[test]
fn a_descriptor_returns_its_statement_for_an_action() {
    let descriptor = super::super::ReviewedMigrationDescriptor {
        id: "repin-review".to_owned(),
        change_class: crate::package::CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers: Vec::new(),
        open_work: vec![statement(OpenWorkMode::Resubmit)],
        recovery: super::super::ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 1_000,
        statement_timeout_ms: 60_000,
        steps: Vec::new(),
        pre_assertions: Vec::new(),
        post_assertions: Vec::new(),
        rehearsal_receipt_path: "rehearsal.json".to_owned(),
        backup_binding_path: None,
        history: None,
    };
    assert_eq!(
        descriptor.open_work_for(ACTION),
        Some(&statement(OpenWorkMode::Resubmit))
    );
    assert_eq!(descriptor.open_work_for("another-action"), None);
}

/// The automatic executor's grant is derived from what the Plan writes and
/// the guards read, so a Plan change that writes another field is still a
/// Plan change, and a guard change is not also an application change.
#[test]
fn the_derived_executor_grant_is_no_application_change() {
    let with_note = |value: &mut Value| {
        value["recordTypes"]["item"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "note", "type": "string", "minimumLength": 3,
                "maximumLength": 40, "classification": "internal"}));
    };
    let base = mutate(with_note);
    let writes_note = mutate(|s| {
        with_note(s);
        s["actions"][ACTION]["plan"]["effects"][0]["set"]["note"] = json!({"fromInput": "label"});
    });
    assert_eq!(
        decision(&base, &writes_note, &[]),
        OpenWorkDecision::NoStatementNeeded,
        "a Plan change that writes another field"
    );

    let before = compile(&source());
    let guarded = compile(&mutate(|s| {
        s["actions"][ACTION]["commitGuards"] = json!({"targets": [{
            "input": "item", "when": {"field": "label", "equals": "draft"},
            "reason": "item-not-draft", "label": "Only draft items can be renamed."
        }]});
    }));
    assert_eq!(
        open_work_changes(
            compiled_action(&before, ACTION).unwrap(),
            compiled_action(&guarded, ACTION).unwrap()
        )
        .into_iter()
        .collect::<Vec<_>>(),
        [OpenWorkChange::CommitGuards]
    );
}

/// A guard compares a read input by its type, so retyping an input a commit
/// evidence rule reads is a guard change; retyping one nothing reads is not.
#[test]
fn retyping_an_input_a_guard_reads_needs_a_statement() {
    // The Plan writes the input to the `label` field, whose type it matches.
    let retype = |mut value: Value| {
        value["actions"][ACTION]["inputs"][1]["maximumLength"] = json!(50);
        value["recordTypes"]["item"]["fields"][0]["maximumLength"] = json!(50);
        value
    };
    let base = with_commit_evidence(source());
    assert_needs_statement(
        &base,
        &retype(base.clone()),
        &OpenWorkChange::CommitGuards,
        "a read input's type",
    );
    assert_eq!(
        decision(&source(), &retype(source()), &[]),
        OpenWorkDecision::NoStatementNeeded,
        "an input nothing reads"
    );
}

/// The Action's `category` reference, pointing at `target`.
fn with_category_reference(target: &str) -> Value {
    mutate(|s| {
        s["actions"][ACTION]["inputs"].as_array_mut().unwrap().push(
            json!({"id": "category", "apiName": "categoryId", "type": "reference",
                "target": target, "classification": "internal"}),
        );
        s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["readableInputs"] =
            json!(["item", "label", "category"]);
        if target != "item" {
            let grant = json!({"recordType": target, "rowBoundaries": "unrestricted"});
            for grants in ["actions", "proposals"] {
                s["accessProfiles"]["operator"]["permissions"][grants][0]["targets"]
                    .as_array_mut()
                    .unwrap()
                    .push(grant.clone());
            }
        }
    })
}

/// Frozen work keeps the Record a moved reference named, so nothing must be
/// stated, and `resubmit` can still end it. `continue` states nothing.
#[test]
fn a_moved_or_removed_reference_input_allows_resubmit_and_needs_no_statement() {
    let base = with_category_reference("category");
    for (case, after) in [
        ("moved", with_category_reference("item")),
        ("removed", source()),
    ] {
        assert_eq!(
            decision(&base, &after, &[]),
            OpenWorkDecision::NoStatementNeeded,
            "{case}"
        );
        assert_eq!(
            decision(&base, &after, &[statement(OpenWorkMode::Resubmit)]),
            OpenWorkDecision::Resubmit { revisions: None },
            "{case}"
        );
        assert_eq!(
            decision(&base, &after, &[statement(OpenWorkMode::Continue)]),
            OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused),
            "{case}"
        );
    }
}
