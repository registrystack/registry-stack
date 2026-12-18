// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};

use super::*;
use crate::contract::ModuleAssetSource;
use crate::package::compiled_registry_change_set;
use crate::{compile_project_with_assets, parse_project_json, CompileProfile};

const ACTION: &str = "rename-item";

fn source() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1", "kind": "BRegProject",
        "project": {"id": "in-flight", "version": "1", "defaultLanguage": "en",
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

fn with_commit_evidence(mut value: Value) -> Value {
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
        "requires": [{"output": "active", "equals": true}],
        "maximumObservationAgeSeconds": 60,
    }]});
    value
}

fn compile(value: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap();
    compile_project_with_assets(
        &project,
        &[],
        &[evidence_contract_asset()],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn statement(mode: InFlightMode) -> InFlightStatement {
    InFlightStatement {
        action: ACTION.to_owned(),
        mode,
        revisions: None,
    }
}

fn classify_with(
    before: &Value,
    after: &Value,
    statements: &[InFlightStatement],
) -> BTreeMap<String, InFlightDecision> {
    let before = compile(before);
    let after = compile(after);
    let changes = compiled_registry_change_set(&before, &after, "prior-package").changes;
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", &before);
    classify_in_flight(&baseline, &after, &changes, statements)
}

fn decision(before: &Value, after: &Value, statements: &[InFlightStatement]) -> InFlightDecision {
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
fn assert_needs_statement(before: &Value, after: &Value, expected: &InFlightChange, case: &str) {
    match decision(before, after, &[]) {
        InFlightDecision::Refused(InFlightRefusal::StatementRequired { changes }) => {
            assert!(changes.contains(expected), "{case}: {changes:?}");
        }
        other => panic!("{case}: {other:?}"),
    }
    assert_eq!(
        decision(
            before,
            after,
            &[statement(InFlightMode::ChooseCarryOrSupersede)]
        ),
        decision(before, after, &[]),
        "{case}: the draft placeholder states nothing"
    );
    assert_eq!(
        decision(before, after, &[statement(InFlightMode::Carry)]),
        InFlightDecision::Carry,
        "{case}"
    );
    assert_eq!(
        decision(before, after, &[statement(InFlightMode::Supersede)]),
        InFlightDecision::Supersede { revisions: None },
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
            .entry(format!("{:?}", in_flight_code_bucket(parsed)))
            .or_default()
            .push(code.as_str().unwrap().to_owned());
    }
    assert_eq!(
        buckets.values().map(Vec::len).sum::<usize>(),
        codes.len(),
        "each code lands in exactly one bucket"
    );
    assert_eq!(buckets["ActionParts"], ["action-changed"]);
    assert_eq!(buckets["ActionRemoved"], ["action-removed"]);
    assert_eq!(buckets["RecordTypeRemoved"], ["entity-removed"]);
    assert!(buckets["Carries"].contains(&"action-added".to_owned()));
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
            InFlightDecision::NoStatementNeeded,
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
            InFlightDecision::NoStatementNeeded,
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
        &InFlightChange::Other("execution.proposal.subject".to_owned()),
        "a subject change",
    );
}

#[test]
fn commit_guard_changes_need_a_statement() {
    let base = source();
    let guarded = mutate(|s| {
        s["actions"][ACTION]["commitGuards"] = json!({"targets": [{
            "input": "item", "field": "label", "equals": "draft",
            "reason": "item-not-draft", "label": "Only draft items can be renamed."
        }]});
    });
    assert_needs_statement(
        &base,
        &guarded,
        &InFlightChange::CommitGuards,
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
        value["actions"][ACTION]["commitGuards"]["evidence"][0]["requires"][0]["equals"] =
            json!(false);
        value
    };
    assert_needs_statement(
        &base,
        &changed,
        &InFlightChange::CommitEvidence,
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
    assert_needs_statement(&base, &pinned, &InFlightChange::Review, "a review pin");
}

#[test]
fn application_mode_changes_need_a_statement() {
    let base = source();
    let manual = mutate(|s| {
        s["actions"][ACTION]["execution"]["proposal"]["application"] = json!({"mode": "manual"});
    });
    assert_needs_statement(
        &base,
        &manual,
        &InFlightChange::Application,
        "an application mode",
    );
}

fn without_action(mut value: Value) -> Value {
    value["actions"] = json!({});
    value["accessProfiles"]["operator"]["permissions"] = json!({
        "records": [{"recordType": "item", "operations": ["get"],
            "rowBoundaries": "unrestricted", "readableFields": ["label"]}]
    });
    value
}

#[test]
fn action_removal_refuses_carry_and_passes_with_supersede() {
    let base = source();
    let removed = without_action(source());
    assert_eq!(
        decision(&base, &removed, &[]),
        InFlightDecision::Refused(InFlightRefusal::StatementRequired {
            changes: vec![InFlightChange::ActionRemoved]
        })
    );
    assert_eq!(
        decision(&base, &removed, &[statement(InFlightMode::Carry)]),
        InFlightDecision::Refused(InFlightRefusal::CarryRefused {
            change: InFlightChange::ActionRemoved
        })
    );
    let revision = format!("sha256:{}", "a".repeat(64));
    assert_eq!(
        decision(
            &base,
            &removed,
            &[InFlightStatement {
                revisions: Some(vec![revision.clone()]),
                ..statement(InFlightMode::Supersede)
            }]
        ),
        InFlightDecision::Supersede {
            revisions: Some(vec![revision])
        }
    );
    let refusal = InFlightRefusal::StatementRequired {
        changes: vec![InFlightChange::ActionRemoved],
    };
    let message = refusal.message(ACTION);
    assert!(message.contains("`inFlight: supersede`"), "{message}");
    assert!(!message.contains("`inFlight: carry`"), "{message}");
}

#[test]
fn leaving_proposal_mode_refuses_carry() {
    let base = source();
    let immediate = mutate(|s| {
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
    });
    assert_eq!(
        decision(&base, &immediate, &[statement(InFlightMode::Carry)]),
        InFlightDecision::Refused(InFlightRefusal::CarryRefused {
            change: InFlightChange::ProposalModeRemoved
        })
    );
    assert_eq!(
        decision(&base, &immediate, &[statement(InFlightMode::Supersede)]),
        InFlightDecision::Supersede { revisions: None }
    );
}

#[test]
fn a_removed_record_type_named_by_an_input_target_needs_supersede() {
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
    let removed = InFlightChange::TargetRecordTypeRemoved("category".to_owned());
    match decision(&with_category_input, &without_category, &[]) {
        InFlightDecision::Refused(InFlightRefusal::StatementRequired { changes }) => {
            assert!(changes.contains(&removed), "{changes:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        decision(
            &with_category_input,
            &without_category,
            &[statement(InFlightMode::Carry)]
        ),
        InFlightDecision::Refused(InFlightRefusal::CarryRefused { change: removed })
    );
    assert_eq!(
        decision(
            &with_category_input,
            &without_category,
            &[statement(InFlightMode::Supersede)]
        ),
        InFlightDecision::Supersede { revisions: None }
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
    let blocked = InFlightDecision::BlockReviewAuthorityAbsent {
        authority: "casework".to_owned(),
    };
    for statements in [
        vec![],
        vec![statement(InFlightMode::Carry)],
        vec![statement(InFlightMode::Supersede)],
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
            decision(&base, &after, &[statement(InFlightMode::Carry)]),
            InFlightDecision::Refused(InFlightRefusal::StatementUnused)
        );
    }
    let unknown = InFlightStatement {
        action: "no-such-action".to_owned(),
        ..statement(InFlightMode::Supersede)
    };
    assert_eq!(
        classify_with(&base, &base, &[unknown]).get("no-such-action"),
        Some(&InFlightDecision::Refused(InFlightRefusal::StatementUnused))
    );
}

#[test]
fn refusals_name_the_action_the_change_and_both_ways_forward() {
    let refusal = InFlightRefusal::StatementRequired {
        changes: vec![InFlightChange::Review],
    };
    assert_eq!(
        refusal.code(),
        "breg.migration.in-flight-statement-required"
    );
    let message = refusal.message(ACTION);
    assert!(message.contains("`rename-item`"), "{message}");
    assert!(message.contains("review requirement"), "{message}");
    assert!(message.contains(IN_FLIGHT_REMEDY), "{message}");
}
