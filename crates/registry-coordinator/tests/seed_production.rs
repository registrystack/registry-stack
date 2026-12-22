// SPDX-License-Identifier: Apache-2.0
//! Check the compiled production procedure and exercise its routes offline.
use registry_coordinator::{
    definition::{Definition, Step},
    protocol::Operation,
    scenarios::{self, Reply, Scenario, ScenarioReport, Wait},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::Command,
};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/seed-production")
}

fn certified() -> Scenario {
    scenarios::load(&project().join("fixtures/certified-in-one-run.yaml"))
        .unwrap()
        .cases
        .remove(0)
}

// Change one observation and stop at the expected ending. Never supply a
// synthetic success for a later call that should no longer be reached.
fn stop_at(case: &mut Scenario, step: &str, tail: &[&str], outcome: Option<&str>) {
    let path = &mut case.expect.path;
    path.truncate(path.iter().position(|id| id == step).unwrap() + 1);
    path.extend(tail.iter().map(|id| id.to_string()));
    case.replies.retain(|id, _| path.contains(id));
    case.waits.retain(|id, _| path.contains(id));
    case.expect.outcome = outcome.map(str::to_owned);
    case.expect.output = None;
    if outcome.is_none() {
        case.expect.state = "refused".into();
    }
}

fn success(case: &Scenario, step: &str) -> Value {
    let Reply::Success { success } = &case.replies[step][0] else {
        panic!("expected a successful {step}")
    };
    success.clone()
}

fn check_variant(
    definition: &Definition,
    case: &Scenario,
    step: &str,
    response: &str,
) -> ScenarioReport {
    scenarios::run(definition, case).unwrap_or_else(|error| panic!("{step} ({response}): {error}"))
}

fn check_unresolved_and_denied_lookups(definition: &Definition) -> Vec<ScenarioReport> {
    let mut reports = Vec::new();
    let mut reads = 0;
    for (id, step) in &definition.workflow.steps {
        let Step::Call {
            call,
            on_declared_refusal,
            on_failure,
            ..
        } = step
        else {
            continue;
        };
        if call.operation != Operation::LookupRecord {
            continue;
        }
        reads += 1;
        assert_eq!(on_declared_refusal.as_deref(), Some("unresolved"), "{id}");
        assert!(on_failure.is_none(), "{id}");
        let mut case = certified();
        stop_at(&mut case, id, &["unresolved"], Some("source-unresolved"));
        case.replies.insert(
            id.clone(),
            vec![Reply::DeclaredRefusal {
                declared_refusal: "unresolved".into(),
            }],
        );
        let report = check_variant(definition, &case, id, "unresolved");
        assert_eq!(report.output, Some(Value::Null), "{id}");
        assert_eq!(
            report.follow_up.as_deref(),
            Some("certification-office"),
            "{id}"
        );
        reports.push(report);
        stop_at(&mut case, id, &[], None);
        case.replies.insert(
            id.clone(),
            vec![Reply::Refused {
                refused: "product-forbidden".into(),
            }],
        );
        let report = check_variant(definition, &case, id, "access denied");
        assert!(report.output.is_none(), "{id}");
        assert_eq!(
            report.follow_up.as_deref(),
            Some("certification-office"),
            "{id}"
        );
        reports.push(report);
    }
    assert_eq!(reads, 14);
    reports
}

fn check_proposal_withdrawals_and_rejections(definition: &Definition) -> Vec<ScenarioReport> {
    let mut reports = Vec::new();
    let steps = &definition.workflow.steps;
    let mut withdrawals = BTreeSet::new();
    for phase in ["inspection", "lot", "labs", "review", "decision"] {
        let start = format!("start-{phase}");
        let wait = format!("{phase}-settled");
        let route = format!("{phase}-route");
        let Step::WaitFor {
            wait_for,
            timeout_seconds,
            ..
        } = &steps[&wait]
        else {
            panic!("missing wait for {phase}")
        };
        assert_eq!(wait_for.step, start, "{phase}");
        assert_eq!(wait_for.name, "proposal", "{phase}");
        assert_eq!(*timeout_seconds, Some(90 * 86400), "{phase}");
        for (event, suffix, end, outcome, elapsed) in [
            (
                Wait::Timeout,
                "late",
                "no-response",
                "no-response-in-time",
                90 * 86400,
            ),
            (
                Wait::Cancel,
                "cancelled",
                "run-cancelled",
                "run-cancelled",
                0,
            ),
        ] {
            let id = format!("withdraw-{phase}-{suffix}");
            let Step::Call { call, input, .. } = &steps[&id] else {
                panic!("missing withdrawal {id}")
            };
            assert_eq!(call.operation, Operation::CancelProposal, "{id}");
            assert_eq!(call.alias, format!("withdraw-{phase}"), "{id}");
            assert_eq!(
                json!(input),
                json!({"fields":{"proposalId":{"type":"step","step":start,"path":"/proposalId"}}}),
                "{id}"
            );
            let mut case = certified();
            stop_at(&mut case, &wait, &[&id, end], Some(outcome));
            case.waits.insert(wait.clone(), event);
            let mut receipt = success(&case, &start);
            receipt["state"] = json!("cancelled");
            case.replies
                .insert(id.clone(), vec![Reply::Success { success: receipt }]);
            let report = check_variant(definition, &case, &id, "confirmed");
            assert_eq!(report.elapsed_seconds, elapsed, "{id}");
            assert_eq!(report.call_attempts.get(&id), Some(&1), "{id}");
            reports.push(report);
            withdrawals.insert(id.clone());
            stop_at(&mut case, &id, &[], None);
            case.replies.insert(
                id.clone(),
                vec![Reply::Refused {
                    refused: "product-forbidden".into(),
                }],
            );
            reports.push(check_variant(definition, &case, &id, "refused"));
            case.replies.insert(
                id.clone(),
                vec![Reply::Uncertain {
                    uncertain: "response-lost".into(),
                }],
            );
            case.expect.state = "uncertain".into();
            reports.push(check_variant(definition, &case, &id, "uncertain"));
        }
        for (status, end) in [
            ("rejected", "step-rejected"),
            ("cancelled", "step-withdrawn"),
        ] {
            let mut case = certified();
            stop_at(&mut case, &route, &[end], Some(end));
            let Wait::Event { value } = case.waits.get_mut(&wait).unwrap() else {
                panic!("missing event for {wait}")
            };
            value["outcome"] = json!(status);
            let report = check_variant(definition, &case, &wait, status);
            assert!(
                !report
                    .call_attempts
                    .keys()
                    .any(|id| id.starts_with("withdraw-")),
                "{phase} {status}"
            );
            reports.push(report);
        }
    }
    assert_eq!(withdrawals.len(), 10);
    reports
}

#[test]
fn complete_production_graph_and_decision_evidence() {
    let definition = Definition::load(&project()).unwrap();
    let workflow = &definition.workflow;
    assert_eq!(workflow.start, "find-grower");
    assert_eq!(workflow.deadline.as_deref(), Some("31536000s"));
    assert_eq!(workflow.steps.len(), 63);
    let mut edges = BTreeSet::new();
    let mut endings = BTreeSet::new();
    for (id, step) in &workflow.steps {
        let targets: Vec<_> = match step {
            Step::Call {
                next,
                on_failure,
                on_declared_refusal,
                ..
            } => std::iter::once(next)
                .chain(on_failure)
                .chain(on_declared_refusal)
                .collect(),
            Step::WaitFor {
                next,
                on_timeout,
                on_cancel,
                ..
            } => std::iter::once(next)
                .chain(on_timeout)
                .chain(on_cancel)
                .collect(),
            Step::Choose { cases, .. } => cases.values().collect(),
            Step::Finish { finish, .. } => {
                endings.insert(finish.as_str());
                continue;
            }
            Step::WaitUntil { .. } => panic!("unexpected timer at {id}"),
        };
        for target in targets {
            assert!(
                edges.insert((id, target)),
                "scenario paths cannot distinguish parallel routes from {id} to {target}"
            );
        }
    }
    assert_eq!(edges.len(), 91);
    assert_eq!(endings.len(), 15);
    let cases = scenarios::load(&project().join("fixtures")).unwrap();
    assert_eq!(cases.cases.len(), 20);
    let reports = scenarios::check(&definition, &cases).unwrap();
    let lookups = check_unresolved_and_denied_lookups(&definition);
    let proposals = check_proposal_withdrawals_and_rejections(&definition);
    let covered: BTreeSet<_> = reports
        .iter()
        .chain(&lookups)
        .chain(&proposals)
        .flat_map(|report| report.path.windows(2))
        .map(|pair| (&pair[0], &pair[1]))
        .collect();
    assert!(
        covered == edges,
        "covered {} of {} edges, missing {:?}, unexpected {:?}",
        covered.len(),
        edges.len(),
        &edges - &covered,
        &covered - &edges
    );
    let report = |name: &str| reports.iter().find(|r| r.name == name).unwrap();
    let denied = report("grower-lookup-refused");
    assert_eq!(denied.state, "refused");
    assert_eq!(denied.path, ["find-grower"]);
    assert!(denied.outcome.is_none());
    assert_eq!(denied.follow_up.as_deref(), Some("certification-office"));
    let withdrawn = report("inspection-draft-withdrawn");
    assert_eq!(withdrawn.outcome.as_deref(), Some("step-withdrawn"));
    assert!(!withdrawn
        .call_attempts
        .contains_key("withdraw-inspection-cancelled"));
    let cancelled = report("operator-cancels-inspection");
    assert_eq!(cancelled.outcome.as_deref(), Some("run-cancelled"));
    assert_eq!(cancelled.call_attempts["withdraw-inspection-cancelled"], 1);
    for outcome in ["certified", "not-certified"] {
        let report = reports
            .iter()
            .find(|r| r.outcome.as_deref() == Some(outcome))
            .unwrap();
        let evidence = report.output.as_ref().unwrap().as_object().unwrap();
        assert_eq!(evidence.len(), 8);
        let case = certified();
        for source in [
            "grower",
            "crop",
            "inspection",
            "lot",
            "cleaning",
            "germination",
            "review",
            "decision",
        ] {
            assert_eq!(
                evidence[source],
                success(&case, &format!("find-{source}"))["provenance"]
            );
        }
    }
}

#[test]
fn operator_can_check_test_and_package_the_bpmn_project() {
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("package");
    for command in ["check", "test", "package"] {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        cli.args(["--format", "json", command]).arg(project());
        if command == "check" {
            cli.arg("--explain");
        }
        if command == "package" {
            cli.arg("--output").arg(&package);
        }
        let output = cli.output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(output.status.success(), "{command}: {report}");
        if command == "check" {
            assert_eq!(
                report["procedureProfile"],
                "https://id.registrystack.org/formats/coordinator/procedure/v1"
            );
            let steps = report["presentation"]["steps"].as_object().unwrap();
            assert_eq!(steps.len(), 63);
            for (id, step) in steps {
                if step["procedure"]["element"] == "serviceTask" {
                    assert!(
                        step["procedure"]["confirms"]
                            .as_str()
                            .is_some_and(|text| !text.trim().is_empty()),
                        "{id} must explain what its register reply confirms"
                    );
                }
            }
        }
    }
    assert!(package.is_dir());
}

#[test]
fn a_decision_wait_starting_on_day_350_cannot_claim_a_withdrawal_on_day_365() {
    let definition = Definition::load(&project()).unwrap();
    let mut case = certified();
    stop_at(&mut case, "decision-settled", &[], None);
    case.expect.state = "deadline-exceeded".into();
    case.expect.elapsed_seconds = Some(365 * 86400);
    for (step, day) in [
        ("inspection-settled", 88),
        ("lot-settled", 176),
        ("labs-settled", 264),
        ("review-settled", 350),
    ] {
        let Wait::Event { value } = case.waits.remove(step).unwrap() else {
            panic!("expected submission at {step}")
        };
        case.waits.insert(
            step.into(),
            Wait::Timed {
                at: Some(case.admitted_at + chrono::Duration::days(day)),
                final_read_at: None,
                value,
            },
        );
    }
    case.waits.insert("decision-settled".into(), Wait::Timeout);
    let report = scenarios::run(&definition, &case).unwrap();
    assert_eq!(report.follow_up.as_deref(), Some("certification-office"));
    assert!(!report.call_attempts.contains_key("withdraw-decision-late"));
}

#[test]
fn six_stages_group_only_the_five_proposal_lifecycles() {
    let definition = Definition::load(&project()).unwrap();
    let report = definition.explain().unwrap();
    let steps = report["presentation"]["steps"].as_object().unwrap();
    let mut stages = BTreeSet::new();
    let mut bound = BTreeSet::new();
    let mut proposals = 0;
    let mut groups = 0;
    for (id, step) in steps {
        let group = &step["procedure"]["group"];
        if group.is_null() {
            continue;
        }
        let elements = group["elements"].as_array().unwrap();
        if elements[0] != *id {
            continue;
        }
        groups += 1;
        stages.insert(group["stage"].as_str().unwrap());
        if let Some(phase) = id.strip_prefix("start-") {
            proposals += 1;
            assert_eq!(group["kind"], "prepare-proposal");
            assert_eq!(
                group["elements"],
                json!([id, format!("{phase}-settled"), format!("{phase}-route")])
            );
        } else {
            assert_eq!(elements.len(), 1);
        }
        for element in elements {
            assert!(bound.insert(element.as_str().unwrap()));
        }
    }
    assert_eq!(stages.len(), 6);
    assert_eq!((groups, proposals, bound.len()), (53, 5, 63));
}

#[test]
fn a_same_day_assignment_is_valid_but_an_unrelated_proposal_cannot_settle_it() {
    let definition = Definition::load(&project()).unwrap();
    let mut case = certified();
    let inspection = success(&case, "find-inspection");
    let Reply::Success { success: lot } = &mut case.replies.get_mut("find-lot").unwrap()[0] else {
        panic!("missing lot")
    };
    lot["domainData"]["assignedOn"] = inspection["domainData"]["inspectionDate"].clone();
    scenarios::run(&definition, &case).unwrap();

    let other = success(&case, "start-inspection");
    let Wait::Event { value } = case.waits.get_mut("lot-settled").unwrap() else {
        panic!("missing lot submission")
    };
    value["proposalId"] = other["proposalId"].clone();
    let error = scenarios::run(&definition, &case)
        .err()
        .expect("wrong proposal");
    assert_eq!(error.code, "scenario.wait-event");
}

#[test]
fn a_passing_result_and_matching_dates_cannot_substitute_another_context_or_inspection() {
    let definition = Definition::load(&project()).unwrap();
    for (step, field, other) in [
        (
            "find-inspection",
            "productionContextValue",
            "CESP-26/27Maha-002",
        ),
        ("find-inspection", "productionContextSourceRevision", "2"),
        (
            "find-lot",
            "productionContextId",
            "00000000-0000-4000-8000-000000000009",
        ),
        ("find-lot", "fieldInspectionValue", "FFIR-2026-0002"),
        ("find-lot", "fieldInspectionSourceRevision", "ffir-rev-2"),
        ("find-lot", "fieldInspectionResult", "failed"),
    ] {
        let mut case = certified();
        let Reply::Success { success } = &mut case.replies.get_mut(step).unwrap()[0] else {
            panic!("missing {step}")
        };
        success["domainData"][field] = json!(other);
        let error = scenarios::run(&definition, &case)
            .err()
            .unwrap_or_else(|| panic!("{step} accepted a conflicting {field}"));
        assert_eq!(error.code, "transform.execution", "{field}: {error}");
        let gate = if step == "find-inspection" {
            "steps.inspection-passed.choose"
        } else {
            "steps.lot-dates.choose"
        };
        assert_eq!(error.field.as_deref(), Some(gate), "{field}");
    }
}

// The certified case repeats revision 1 and one read time across its
// production records. Give each record its own, so a request that cites the
// wrong source cannot agree by coincidence.
fn revision(step: &str) -> String {
    format!("{step}@revision")
}

fn read_at(step: &str) -> String {
    format!("{step}@read")
}

fn outputs_with_distinct_sources(case: &Scenario) -> BTreeMap<String, Value> {
    let mut outputs = BTreeMap::new();
    for step in case.replies.keys() {
        let mut reply = success(case, step);
        if reply.get("provenance").is_some() {
            reply["revisionId"] = json!(revision(step));
            reply["provenance"]["observedAt"] = json!(read_at(step));
        }
        outputs.insert(step.clone(), reply);
    }
    for (step, wait) in &case.waits {
        let Wait::Event { value } = wait else {
            panic!("expected a submission at {step}")
        };
        outputs.insert(step.clone(), value.clone());
    }
    outputs
}

fn lookup(entity: &str, selector: &str, key: &str, value: &str) -> Value {
    json!({"entity": entity, "selector": selector, "values": {(key): value}})
}

// Offline replies are keyed by step. A read that asks for the wrong farmer,
// lot, observation or review still receives the expected record, and a draft
// that cites another record's revision still settles. Predict every read and
// every draft from this case's own identifiers instead.
#[test]
fn every_read_and_draft_names_this_case_and_the_source_revisions_it_relied_on() {
    let definition = Definition::load(&project()).unwrap();
    let case = certified();
    let outputs = outputs_with_distinct_sources(&case);
    let requests = [
        (
            "find-grower",
            "farmer",
            None,
            lookup(
                "farmer-registrations",
                "by-farmer-id",
                "farmerId",
                "FSN0000123",
            ),
        ),
        (
            "find-contract",
            "farmer",
            None,
            lookup(
                "farmer-registrations",
                "by-farmer-id",
                "farmerId",
                "FSN0000456",
            ),
        ),
        (
            "find-land",
            "paddy-master",
            None,
            lookup(
                "paddy-lands",
                "by-paddy-land-id",
                "paddyLandId",
                "4-2-09-020/005/P/79899",
            ),
        ),
        (
            "find-crop",
            "crop",
            None,
            lookup("crops", "by-crop-id", "cropId", "01/01/001"),
        ),
        (
            "find-variety",
            "crop",
            None,
            lookup(
                "crop-varieties",
                "by-crop-variety-id",
                "cropVarietyId",
                "01/01/001/BG-352",
            ),
        ),
        (
            "find-handler",
            "seed-stakeholders",
            None,
            lookup(
                "seed-handler-registrations",
                "by-seed-handler-id",
                "seedHandlerId",
                "SA/CMB/0001",
            ),
        ),
        (
            "find-farm",
            "seed-farms",
            None,
            lookup("seed-farms", "by-seed-farm-id", "seedFarmId", "SF/0500"),
        ),
        (
            "find-context",
            "seed-farms",
            None,
            lookup(
                "seed-production-contexts",
                "by-establishment-id",
                "establishmentId",
                "CESP-26/27Maha-001",
            ),
        ),
        (
            "start-inspection",
            "c02-certification",
            Some("propose-seed-field-inspection"),
            json!({"input": {
                "productionContextValue": "CESP-26/27Maha-001",
                "productionContextSourceRevision": revision("find-context"),
                "productionContextObservedAt": read_at("find-context"),
            }}),
        ),
        (
            "find-inspection",
            "c02-certification",
            None,
            lookup(
                "seed-field-inspection-observations",
                "by-ffir-id",
                "ffirId",
                "FFIR-2026-0001",
            ),
        ),
        (
            "start-lot",
            "c02-lot",
            Some("propose-seed-lot-assignment"),
            json!({"input": {
                "stewardAuthority": "SPMDC",
                "productionContextId": "00000000-0000-4000-8000-000000000008",
                "sourceAuthority": "SCS",
                "sourceRevision": "scs-lot-register-2026-1",
                "fieldInspectionAuthority": "SCS",
                "fieldInspectionRegistry": "seed-certification",
                "fieldInspectionScheme": "scs-ffir-id",
                "fieldInspectionValue": "FFIR-2026-0001",
                "fieldInspectionSourceRevision": revision("find-inspection"),
                "fieldInspectionObservedAt": read_at("find-inspection"),
                "fieldInspectionDate": "2026-11-02",
            }}),
        ),
        (
            "find-lot",
            "c02-lot",
            None,
            lookup("seed-lots", "by-lot-number", "lotNumber", "LOT-2026-0001"),
        ),
        (
            "start-labs",
            "c02-certification",
            Some("propose-seed-lab-observations"),
            json!({"input": {
                "seedLotValue": "LOT-2026-0001",
                "seedLotSourceRevision": revision("find-lot"),
            }}),
        ),
        (
            "find-cleaning",
            "c02-certification",
            None,
            lookup(
                "seed-lab-observations",
                "by-observation-id",
                "observationId",
                "OBS-CLEAN-0001",
            ),
        ),
        (
            "find-germination",
            "c02-certification",
            None,
            lookup(
                "seed-lab-observations",
                "by-observation-id",
                "observationId",
                "OBS-GERM-0001",
            ),
        ),
        (
            "start-review",
            "c02-certification",
            Some("propose-seed-certification-review"),
            json!({"input": {
                "seedLotValue": "LOT-2026-0001",
                "seedLotSourceRevision": revision("find-lot"),
                "cleaningObservationId": "00000000-0000-4000-8000-000000000303",
                "cleaningObservationRevision": revision("find-cleaning"),
                "cleaningObservationReadAt": read_at("find-cleaning"),
                "germinationObservationId": "00000000-0000-4000-8000-000000000304",
                "germinationObservationRevision": revision("find-germination"),
                "germinationObservationReadAt": read_at("find-germination"),
            }}),
        ),
        (
            "find-review",
            "c02-certification",
            None,
            lookup(
                "seed-certification-reviews",
                "by-review-id",
                "reviewId",
                "REV-2026-0001",
            ),
        ),
        (
            "start-decision",
            "c02-certification",
            Some("propose-seed-certification-decision"),
            json!({"input": {
                "fieldInspectionObservationId": "00000000-0000-4000-8000-000000000301",
                "fieldInspectionObservationRevision": revision("find-inspection"),
                "fieldInspectionObservationReadAt": read_at("find-inspection"),
                "seedHandlerValue": "SA/CMB/0001",
                "seedHandlerSourceRevision": revision("find-handler"),
                "seedFarmValue": "SF/0500",
                "seedFarmSourceRevision": revision("find-farm"),
                "productionContextValue": "CESP-26/27Maha-001",
                "productionContextSourceRevision": revision("find-context"),
                "seedLotValue": "LOT-2026-0001",
                "seedLotSourceRevision": revision("find-lot"),
                "cropValue": "01/01/001",
                "cropSourceRevision": revision("find-crop"),
                "cropVarietyValue": "01/01/001/BG-352",
                "cropVarietySourceRevision": revision("find-variety"),
                "reviewId": "00000000-0000-4000-8000-000000000305",
                "reviewRevision": revision("find-review"),
                "reviewReadAt": read_at("find-review"),
                "inputsObservedAt": read_at("find-context"),
            }}),
        ),
        (
            "find-decision",
            "c02-certification",
            None,
            lookup(
                "seed-certification-decisions",
                "by-decision-id",
                "decisionId",
                "DEC-2026-0001",
            ),
        ),
    ];
    let mut predicted = BTreeSet::new();
    for (step, connection, action, body) in &requests {
        let Step::Call { call, .. } = &definition.workflow.steps[*step] else {
            panic!("{step} sends no request")
        };
        assert_eq!(call.connection, *connection, "{step}");
        let bound = definition
            .workflow
            .operation(call)
            .action
            .as_ref()
            .map(|contract| contract.action_id.as_str());
        assert_eq!(bound, *action, "{step}");
        let sent = definition.evaluate(step, &case.input, &outputs).unwrap();
        assert_eq!(&sent, body, "{step}");
        predicted.insert(*step);
    }
    // A read or draft added later needs its own prediction here.
    let sent: BTreeSet<_> = definition
        .workflow
        .steps
        .iter()
        .filter_map(|(id, step)| match step {
            Step::Call { call, .. }
                if matches!(
                    call.operation,
                    Operation::LookupRecord | Operation::StartProposal
                ) =>
            {
                Some(id.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(predicted, sent);
}
